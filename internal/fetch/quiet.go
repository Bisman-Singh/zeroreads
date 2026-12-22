package fetch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Quieter is an error that can say what failed without what a server answered.
type Quieter interface {
	Quiet() string
}

// Quiet is err's text without what a server answered or a request asked, for output that shows no
// log lines or query text: an answer's body, a URL's query and a value that did not decode can hold
// either. What failed, a status code and a server's address stay.
func Quiet(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	for e := err; e != nil; e = errors.Unwrap(e) {
		q, ok := quietText(e)
		if !ok {
			continue
		}
		if inner := e.Error(); strings.HasSuffix(text, inner) {
			return text[:len(text)-len(inner)] + q // the context wrapped around it is the program's own
		}
		return q
	}
	return text
}

// Quietf is fmt.Sprintf with each error argument as Quiet gives it, or "" when no argument is one.
func Quietf(format string, a ...any) string {
	quiet := make([]any, len(a))
	found := false
	for i, x := range a {
		quiet[i] = x
		if err, ok := x.(error); ok {
			quiet[i], found = Quiet(err), true
		}
	}
	if !found {
		return ""
	}
	return fmt.Sprintf(format, quiet...)
}

// Said is a message a server wrote inside an answer, such as why it could not convert an object.
type Said string

func (s Said) Error() string { return string(s) }

// Quiet leaves the message out: it can quote what the server stores.
func (Said) Quiet() string { return "its message is left out" }

func quietText(e error) (string, bool) {
	switch t := e.(type) {
	case Quieter:
		return t.Quiet(), true
	case *url.Error:
		if t.Op == "parse" {
			return "a URL does not parse", true // the URL and its error both quote it
		}
		where := "a URL that does not parse"
		if u, err := url.Parse(t.URL); err == nil {
			where = bareURL(u)
		}
		return t.Op + " " + where + ": " + quietCause(t.Err), true
	case *json.SyntaxError:
		return fmt.Sprintf("the answer is not valid JSON at byte %d", t.Offset), true
	case *json.UnmarshalTypeError:
		kind, _, _ := strings.Cut(t.Value, " ") // "number 42" holds the number
		return fmt.Sprintf("json: cannot unmarshal %s into field %q", kind, t.Field), true
	case *yaml.TypeError:
		return "yaml: the answer does not have the expected shape", true // each message quotes a value
	}
	return "", false
}

// bareURL is u without its query, fragment and password.
func bareURL(u *url.URL) string {
	bare := *u
	bare.RawQuery, bare.ForceQuery, bare.Fragment, bare.RawFragment = "", false, "", ""
	return bare.Redacted()
}
