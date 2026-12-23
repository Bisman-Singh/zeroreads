package app

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// fileSettings sets every setting of v whose YAML key names files to a path of its own, and returns
// the paths by key.
func fileSettings(v reflect.Value, at string, paths map[string]string) {
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			key := strings.Split(v.Type().Field(i).Tag.Get("yaml"), ",")[0]
			path := strings.TrimPrefix(at+"."+key, ".")
			f := v.Field(i)
			switch {
			case strings.HasSuffix(key, "_file"):
				paths[path] = path
				f.SetString(path)
			case strings.HasSuffix(key, "_files"):
				paths[path] = path
				f.Set(reflect.ValueOf([]string{path}))
			case f.CanSet():
				fileSettings(f, path, paths)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Struct {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			fileSettings(v.Index(0), at, paths)
		}
	}
}

// Every file the config can name is an input, so that no command writes over it. A new setting named
// *_file or *_files fails here until Inputs has it.
func TestInputsHoldEveryFileOfTheConfig(t *testing.T) {
	var c Config
	paths := map[string]string{}
	fileSettings(reflect.ValueOf(&c).Elem(), "", paths)
	for _, known := range []string{"collector.config_files", "vector.config_files", "fluentbit.config_files", "evidence.opensearch.ca_file"} {
		if paths[known] == "" {
			t.Fatalf("the walk over the config missed %s: %v", known, paths)
		}
	}
	inputs := c.Inputs("zeroreads.yaml", "rules.json")
	for _, p := range append([]string{"zeroreads.yaml", "rules.json"}, sortedValues(paths)...) {
		if !slices.Contains(inputs, p) {
			t.Errorf("%s is not among the inputs %q", p, inputs)
		}
	}
}

func sortedValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// Go reads the certificates SSL_CERT_FILE names.
func TestInputsHoldTheCertificatesOfTheEnvironment(t *testing.T) {
	p := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", p)
	if err := RefuseInput(p, (&Config{}).Inputs()); err == nil {
		t.Fatal("writing over the certificates was allowed")
	}
	t.Setenv("SSL_CERT_FILE", "")
	if err := RefuseInput(p, (&Config{}).Inputs()); err != nil {
		t.Fatal(err)
	}
}

// The refusal says what the file can be, and names it once when both paths are the same.
func TestRefusalSaysWhatTheFileIs(t *testing.T) {
	d := t.TempDir()
	in, link := filepath.Join(d, "collector.yaml"), filepath.Join(d, "link.yaml")
	if err := os.WriteFile(in, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(in, link); err != nil {
		t.Fatal(err)
	}
	const rest = " one of the files which this command reads: its config, the rules, or a pipeline config or certificate the config names. Writing there would replace it, so write to another file"
	for out, want := range map[string]string{in: in + " is" + rest, link: link + " is " + in + "," + rest} {
		if err := RefuseInput(out, []string{in}); err == nil || err.Error() != want {
			t.Errorf("got %v\nwant %s", err, want)
		}
	}
}
