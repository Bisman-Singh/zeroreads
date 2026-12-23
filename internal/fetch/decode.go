package fetch

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// undecodable is ErrUndecodable with why the answer could not be read.
type undecodable struct {
	why   string
	quiet string // why without any text the answer held
	err   error  // the decoder's own error, when a decoder failed
}

func (u *undecodable) Error() string        { return "the answer could not be read: " + u.why }
func (u *undecodable) Quiet() string        { return "the answer could not be read: " + u.quiet }
func (u *undecodable) Unwrap() error        { return u.err }
func (u *undecodable) Is(target error) bool { return target == ErrUndecodable }

// Decode reads a JSON answer into out. An answer that does not fit is ErrUndecodable.
func Decode(body []byte, out any) error { return Undecodable(json.Unmarshal(body, out)) }

// Undecodable marks a decoder's error for an answer as ErrUndecodable; nil stays nil. The message says
// what the answer held and where, without Go's type names, which mean nothing to whoever reads the
// report, and without the value, which can be log or query text.
func Undecodable(err error) error {
	if err == nil {
		return nil
	}
	why, quiet := decodeWhy(err)
	return &undecodable{why: why, quiet: quiet, err: err}
}

// Name is the name of an object in an answer, which output that shows no log lines and query text
// still shows.
type Name string

// hiddenValue stands for text an answer held.
const hiddenValue = "[left out]"

// Unexpected is ErrUndecodable for an answer that decoded and is not what was asked for. A time is
// written in RFC 3339. Text is taken to come from the answer, so Quiet leaves it out unless it is a Name.
func Unexpected(format string, a ...any) error {
	shown, quiet := slices.Clone(a), slices.Clone(a)
	for i, x := range a {
		switch x := x.(type) {
		case time.Time:
			at := x.Format(time.RFC3339Nano)
			shown[i], quiet[i] = at, at
		case string, json.Number:
			quiet[i] = hiddenValue
		}
	}
	return &undecodable{why: fmt.Sprintf(format, shown...), quiet: fmt.Sprintf(format, quiet...)}
}

// yamlLine is where yaml says a document stopped making sense.
var yamlLine = regexp.MustCompile(`\Ayaml: line [0-9]+`)

// decodeWhy is why a decoder failed, and the same without any text of the answer.
func decodeWhy(err error) (why, quiet string) {
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	var yamlTyp *yaml.TypeError
	switch {
	case errors.As(err, &syntax):
		return fmt.Sprintf("it is not JSON: %s at byte %d", syntax, syntax.Offset), fmt.Sprintf("it is not JSON at byte %d", syntax.Offset)
	case errors.As(err, &typ):
		at := "at the top level"
		if typ.Field != "" {
			at = "at " + typ.Field
		}
		why = fmt.Sprintf("it holds %s %s where %s belongs", jsonKind(typ.Value), at, kindOf(typ.Type))
		return why, why
	case errors.As(err, &yamlTyp):
		var each []string
		for _, e := range yamlTyp.Errors {
			each = append(each, yamlWhy(e))
		}
		why = "it does not have the expected shape: " + strings.Join(each, "; ")
		return why, why
	}
	if at := yamlLine.FindString(err.Error()); at != "" {
		return err.Error(), at + " does not parse"
	}
	return err.Error(), "it does not parse"
}

// jsonKind names a JSON value the way kindOf does; encoding/json says "number 1.5" for a number.
func jsonKind(value string) string {
	switch kind, _, _ := strings.Cut(value, " "); kind {
	case "object":
		return "an object"
	case "array":
		return "a list"
	case "string":
		return "a string"
	case "number":
		return "a number"
	case "bool":
		return "true or false"
	}
	return "a value"
}

var textUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()

// kindOf names the JSON value a Go type decodes from.
func kindOf(t reflect.Type) string {
	if t == nil {
		return "another value"
	}
	if reflect.PointerTo(t).Implements(textUnmarshaler) {
		return "a string"
	}
	switch t.Kind() {
	case reflect.Pointer:
		return kindOf(t.Elem())
	case reflect.Slice, reflect.Array:
		return "a list"
	case reflect.Map, reflect.Struct:
		return "an object"
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "true or false"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16,
		reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return "a number"
	}
	return "another value"
}

// yamlWhy rewrites one of yaml's "line 3: cannot unmarshal !!map into []struct {...}" in the words
// kindOf uses.
func yamlWhy(e string) string {
	line, rest, ok := strings.Cut(e, ": cannot unmarshal ")
	i := strings.LastIndex(rest, " into ")
	if !ok || i < 0 {
		return "a value of another kind"
	}
	tag, _, _ := strings.Cut(rest[:i], " ") // the tag, without the value yaml quotes after it
	return fmt.Sprintf("%s: %s where %s belongs", line, yamlKind(tag), goKind(rest[i+len(" into "):]))
}

func yamlKind(tag string) string {
	switch tag {
	case "!!seq":
		return "a list"
	case "!!map":
		return "an object"
	case "!!str":
		return "a string"
	case "!!int", "!!float":
		return "a number"
	case "!!bool":
		return "true or false"
	case "!!null":
		return "null"
	}
	return "a value"
}

// goKind is kindOf for a type yaml names in its message.
func goKind(t string) string {
	switch {
	case strings.HasPrefix(t, "*"):
		return goKind(t[1:])
	case strings.HasPrefix(t, "["):
		return "a list"
	case strings.HasPrefix(t, "map["), strings.HasPrefix(t, "struct"):
		return "an object"
	case t == "string":
		return "a string"
	case t == "bool":
		return "true or false"
	case strings.HasPrefix(t, "int"), strings.HasPrefix(t, "uint"), strings.HasPrefix(t, "float"):
		return "a number"
	}
	return "another value"
}
