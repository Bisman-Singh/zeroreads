package opensearch

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// savedObject is one OpenSearch Dashboards saved object.
type savedObject struct {
	hit          hit
	Type         string `json:"type"`
	IndexPattern struct {
		Title string `json:"title"`
	} `json:"index-pattern"`
}

// queryTypes are the saved objects that run searches. One that names no index pattern may read every
// index.
var queryTypes = []string{"search", "visualization", "visualization-visbuilder", "augment-vis", "explore", "agentTraces"}

// savedGaps are the saved objects that decide only part of a query, so what they read is unknown.
var savedGaps = []struct{ key, reason string }{
	{"opensearch-saved-queries", "saved queries can be applied to any index pattern"},
	{"opensearch-correlations", "opening a trace searches the log datasets correlated with it, for any service the trace names"},
	{"opensearch-short-urls", "short links open a stored query that is not interpreted"},
}

// gapKey is the key of the gap the object belongs to, or "" when it is no such object.
func (o savedObject) gapKey() string {
	switch o.Type {
	case "query":
		return "opensearch-saved-queries"
	case "correlations":
		return "opensearch-correlations"
	case "url":
		if o.linksToQuery() {
			return "opensearch-short-urls"
		}
	}
	return ""
}

// linksToQuery reports whether a short link carries the state of a query. A link to a dashboard shows
// its panels, which are saved objects of their own.
func (o savedObject) linksToQuery() bool {
	var doc struct {
		URL struct {
			URL string `json:"url"`
		} `json:"url"`
	}
	if json.Unmarshal(o.hit.Source, &doc) != nil {
		return true
	}
	path, state, _ := strings.Cut(doc.URL.URL, "?")
	if strings.HasPrefix(strings.TrimPrefix(path, "/"), "app/dashboards") {
		return false
	}
	return containsAny(state, "_a=", "_q=", "_v=")
}

// mayRead reports whether the object is of a type that searches or names an index pattern. Every other
// object is dropped as it is listed, since an index can hold many.
func (o savedObject) mayRead() bool {
	return slices.Contains(queryTypes, o.Type) || o.Type == "map" ||
		bytes.Contains(o.hit.Source, []byte("index-pattern")) || bytes.Contains(o.hit.Source, []byte("indexPatternId"))
}

// indices are the index expressions the object's searches may read, nil for every index. reads is
// false for an object that runs no search: a dashboard, which only shows other objects and can refer to
// an index pattern in its filters, a map without a data layer, a query on Prometheus, and any object of
// another type that refers to no index pattern.
func (o savedObject) indices(patterns map[string]string) (names []string, reads bool) {
	var doc struct {
		References []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"references"`
	}
	if json.Unmarshal(o.hit.Source, &doc) != nil {
		return nil, o.Type != "dashboard"
	}
	var ids []string
	for _, ref := range doc.References {
		if ref.Type == "index-pattern" {
			ids = append(ids, ref.ID)
		}
	}
	search := o.searchSource()
	switch {
	case o.Type == "dashboard":
		return nil, false
	case o.Type == "map" && !o.layersReadable():
		return nil, true
	case !slices.Contains(queryTypes, o.Type):
		// A map names the index pattern of each layer in its layer list, not always in its references.
		ids = append(ids, layerPatterns(o.hit.Source)...)
		if len(ids) == 0 {
			return nil, false
		}
	case (o.Type == "explore" || o.Type == "agentTraces") && search.Query.Dataset.Type == "PROMETHEUS":
		return nil, false
	}
	dataset := search.Query.Dataset
	for _, id := range ids {
		title, ok := patterns[o.hit.Index+"\x00"+id]
		if !ok && o.Type == "explore" && id == dataset.ID && dataset.isIndex() {
			title, ok = dataset.Title, true
		}
		if !ok {
			return nil, true // a missing pattern
		}
		names = append(names, strings.Split(title, ",")...)
	}
	if len(ids) == 0 && o.Type == "explore" && dataset.isIndex() {
		names = append(names, strings.Split(dataset.Title, ",")...)
	}
	if len(names) == 0 {
		return nil, true // a specification may name indices itself
	}
	named, bounded := search.Query.sources()
	if !bounded {
		return nil, true
	}
	return append(names, named...), true
}

// dataset is what a saved search queries. One that is not a saved index pattern is named only here.
type dataset struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Type  string `json:"type"`
}

// isIndex reports whether the dataset's title is an index expression.
func (d dataset) isIndex() bool {
	return d.Title != "" && (d.Type == "INDEXES" || d.Type == "INDEX_PATTERN")
}

// searchSource is the query a saved search or visualization stores.
type searchSource struct {
	Query savedQuery `json:"query"`
}

type savedQuery struct {
	Query    any     `json:"query"`
	Language string  `json:"language"`
	Dataset  dataset `json:"dataset"`
}

// searchSource decodes the object's stored query; it is empty when there is none.
func (o savedObject) searchSource() searchSource {
	var doc map[string]json.RawMessage
	var attrs struct {
		Meta struct {
			SearchSourceJSON string `json:"searchSourceJSON"`
		} `json:"kibanaSavedObjectMeta"`
	}
	var s searchSource
	_ = json.Unmarshal(o.hit.Source, &doc)                      // checked by the caller
	_ = json.Unmarshal(doc[o.Type], &attrs)                     // an object without attributes stores no query
	_ = json.Unmarshal([]byte(attrs.Meta.SearchSourceJSON), &s) // its references still say what it reads
	return s
}

var (
	// namedSource finds the indices a PPL or SQL query names itself, which can be others than its dataset.
	namedSource = regexp.MustCompile("(?i)(?:\\b(?:source|index)\\s*=|\\bfrom\\s)\\s*([^\\s|,;()\\[\\]]+(?:\\s*,\\s*[^\\s|,;()\\[\\]]+)*)")
	quoted      = regexp.MustCompile(`'[^']*'|"[^"]*"`)
	// moreSources finds the commands that name further indices in other places.
	moreSources = regexp.MustCompile(`(?i)\b(?:join|lookup|graphlookup|multisearch|union|append|appendcols|appendpipe)\b`)
)

// sources are the indices the query names itself. bounded is false when it may read others.
func (q savedQuery) sources() (names []string, bounded bool) {
	text, _ := q.Query.(string)
	switch strings.ToLower(q.Language) {
	case "", "kuery", "lucene", "dql":
		return nil, true // these filter the index pattern's documents and name no index
	}
	if moreSources.MatchString(quoted.ReplaceAllString(text, " ")) {
		return nil, false
	}
	for _, m := range namedSource.FindAllStringSubmatch(text, -1) {
		for _, name := range strings.Split(m[1], ",") {
			names = append(names, strings.Trim(strings.TrimSpace(name), "`\"'"))
		}
	}
	return names, true
}

// layersReadable reports whether a map's layer list decodes.
func (o savedObject) layersReadable() bool {
	var doc struct {
		Map struct {
			LayerList string `json:"layerList"`
		} `json:"map"`
	}
	if json.Unmarshal(o.hit.Source, &doc) != nil {
		return false
	}
	var layers []map[string]any
	return doc.Map.LayerList == "" || json.Unmarshal([]byte(doc.Map.LayerList), &layers) == nil
}

// layerPatterns are the index patterns an object names in an indexPatternId field, at any depth and
// inside JSON kept as a string.
func layerPatterns(source []byte) []string {
	var doc any
	if json.Unmarshal(source, &doc) != nil {
		return nil
	}
	var ids []string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if id, ok := v["indexPatternId"].(string); ok && id != "" {
				ids = append(ids, id)
			}
			for _, e := range v {
				walk(e)
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		case string:
			if strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") {
				ids = append(ids, layerPatterns([]byte(v))...)
			}
		}
	}
	walk(doc)
	return ids
}
