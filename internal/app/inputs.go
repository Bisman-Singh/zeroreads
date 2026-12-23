package app

import (
	"fmt"
	"os"
)

// Inputs are the files a command reads: the given paths, such as the zeroreads config and the rules,
// every file the zeroreads config names, and the certificates SSL_CERT_FILE names for Go's TLS.
func (c *Config) Inputs(paths ...string) []string {
	out := append([]string(nil), paths...)
	out = append(out, c.Collector.ConfigFiles...)
	out = append(out, c.Vector.ConfigFiles...)
	out = append(out, c.FluentBit.ConfigFiles...)
	for _, o := range c.Evidence.OpenSearch {
		out = append(out, o.CAFile)
	}
	return append(out, os.Getenv("SSL_CERT_FILE"))
}

// RefuseInput is an error when writing path would replace one of the inputs, however either is
// written: relative or absolute, through a link, or by another name of the same file. emit -o with
// the pipeline config emit adds its rules to would replace the user's own config with the output.
// A path that does not exist yet is no input.
func RefuseInput(path string, inputs []string) error {
	out, err := os.Stat(path)
	if err != nil {
		return nil // nothing there to replace; writing reports any other problem
	}
	for _, in := range inputs {
		if in == "" {
			continue
		}
		if fi, err := os.Stat(in); err == nil && os.SameFile(out, fi) {
			also := ""
			if in != path {
				also = " " + in + ","
			}
			return fmt.Errorf("%s is%s one of the files which this command reads: its config, the rules, or a pipeline config or certificate the config names. "+
				"Writing there would replace it, so write to another file", path, also)
		}
	}
	return nil
}
