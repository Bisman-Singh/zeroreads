// Command zeroreads finds log lines nobody reads, proves it, and emits the pipeline configuration
// that removes them.
//
//	zeroreads analyze   -c zeroreads.yaml -o out/
//	zeroreads emit      -c zeroreads.yaml -rules out/rules.json -format collector|vector|fluentbit|policy -mode shadow|enforce -o FILE
//	zeroreads rewrite   -c zeroreads.yaml -rules out/rules.json -o DIR [-apply]
//	zeroreads verify    -c zeroreads.yaml -rules out/rules.json [-o KEEP.json] [-deployed FILE]
//	zeroreads reconcile -c zeroreads.yaml -rules out/rules.json -before START,END -after START,END
//	zeroreads version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/templating"
)

const usage = `usage:
  zeroreads analyze -c zeroreads.yaml -o DIR
  zeroreads emit    -c zeroreads.yaml -rules RULES.json [-format collector|vector|fluentbit|policy] [-mode shadow|enforce] [-allow-no-severity-guard] [-include-dated] -o FILE
  zeroreads verify  -c zeroreads.yaml -rules RULES.json [-o KEEP-RULES.json] [-deployed PIPELINE.yaml] [-drift=false] [-json OUT.json]
  zeroreads rewrite -c zeroreads.yaml -rules RULES.json -o DIR [-apply]
  zeroreads reconcile -c zeroreads.yaml -rules RULES.json -before START,END -after START,END [-tolerance 0.05] [-o OUT.json]
  zeroreads version

analyze only reads. emit, rewrite, verify and reconcile serve removal, which is experimental.

exit codes: 0 success, 1 error, or verify could not read some evidence and found no rule unsafe,
2 usage, 3 verify found a rule no longer safe or the deployed configuration differs, 4 reconcile
found a mismatch, 5 rewrite could not rewrite every object
`

// version is the release version, set when the release is built (-X main.version=...).
var version = "dev"

// versionString names the release and what its rules depend on: rules made by one drain version are
// re-analysed under another.
func versionString() string {
	drain, err := templating.DrainVersion()
	if err != nil {
		drain = "unknown"
	}
	info, ok := debug.ReadBuildInfo()
	return fmt.Sprintf("zeroreads %s (drain processor %s, %s)", releaseVersion(version, info, ok), drain, runtime.Version())
}

// releaseVersion is the version a binary reports. `go install ...@v0.1.1` does not set it, but Go
// records the module version in the binary, and that names the release just as well. A build in a git
// checkout records a pseudo-version with the commit, which a bug report needs too.
func releaseVersion(set string, info *debug.BuildInfo, ok bool) string {
	if set != "dev" || !ok {
		return set
	}
	v := info.Main.Version
	if v == "" || v == "(devel)" {
		return set
	}
	return strings.TrimPrefix(v, "v")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

// run runs one subcommand and returns the exit code.
func run(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprint(stderr, usage) // a failed write to stderr cannot be reported anywhere
		return 2
	}
	var err error
	code := 0
	switch args[0] {
	case "analyze":
		err = runAnalyze(ctx, args[1:])
	case "emit":
		err = runEmit(args[1:], stderr)
	case "verify":
		code, err = runVerify(ctx, args[1:])
	case "reconcile":
		code, err = runReconcile(ctx, args[1:])
	case "rewrite":
		code, err = runRewrite(ctx, args[1:])
	case "version", "-version", "--version":
		fmt.Println(versionString())
	case "help", "-h", "-help", "--help":
		fmt.Print(usage)
	default:
		_, _ = fmt.Fprint(stderr, usage) // a failed write to stderr cannot be reported anywhere
		return 2
	}
	var ue usageError
	switch {
	case errors.As(err, &ue):
		_, _ = fmt.Fprintln(stderr, "zeroreads:", app.Printable(err.Error())) // a failed write to stderr cannot be reported anywhere
		_, _ = fmt.Fprint(stderr, usage)                                      // a failed write to stderr cannot be reported anywhere
		return 2
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "zeroreads:", app.Printable(err.Error())) // a failed write to stderr cannot be reported anywhere
		return 1
	}
	return code
}

// modeUsage is emit's -mode help; every runtime format takes the flag.
const modeUsage = "shadow or enforce, for the collector, vector and fluentbit formats"

// usageError is a command line that cannot mean what was intended; it exits 2.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// parseFlags parses a subcommand's flags and refuses anything left over. A leftover argument is a flag
// written the wrong way, such as "-apply false", which sets -apply and stops at "false"; ignoring it
// would do what the flag was meant to prevent, or skip every flag after it.
func parseFlags(fs *flag.FlagSet, args []string) error {
	_ = fs.Parse(args) // every flag set exits 2 on a flag that does not parse
	if fs.NArg() > 0 {
		return usageError{fmt.Sprintf("%s: unexpected argument %q; write a flag's value as -name=value, such as -apply=false", fs.Name(), fs.Arg(0))}
	}
	return nil
}

func runAnalyze(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	cfgPath := fs.String("c", "zeroreads.yaml", "config file")
	out := fs.String("o", "zeroreads-out", "output directory")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	cfg, err := app.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if err := refuseInputs(cfg.Inputs(*cfgPath), filepath.Join(*out, "report.json"), filepath.Join(*out, "report.md"), filepath.Join(*out, "rules.json")); err != nil {
		return err
	}
	rep, err := app.Analyze(ctx, cfg, time.Now())
	if err != nil {
		return err
	}
	if err := app.WriteReport(*out, cfg, rep); err != nil {
		return err
	}
	acted, dated := 0, 0
	for _, r := range rep.Recommendations {
		if r.Action != "none" {
			acted++
		}
		if r.Action != "none" && r.Dated != "" {
			dated++
		}
	}
	fixed := ""
	if dated > 0 {
		fixed = fmt.Sprintf(" (%d with a fixed date, left out of the totals)", dated)
	}
	fmt.Printf("%d rules, %d act%s, %d evidence gaps; wrote %s/report.md, report.json, rules.json\n", len(rep.Recommendations), acted, fixed, len(rep.Gaps), *out)
	return nil
}

func runEmit(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("emit", flag.ExitOnError)
	cfgPath := fs.String("c", "zeroreads.yaml", "config file")
	rulesPath := fs.String("rules", "", "rules.json from analyze")
	mode := fs.String("mode", "shadow", modeUsage)
	format := fs.String("format", "collector", "collector (OpenTelemetry Collector config), vector (Vector config), fluentbit (Fluent Bit YAML) or policy (Telemetry Policy JSON)")
	out := fs.String("o", "", "output file (default stdout)")
	unguarded := fs.Bool("allow-no-severity-guard", false, "policy format only: emit although the format cannot keep warning and error records out of a rule")
	includeDated := fs.Bool("include-dated", false, "also emit rules whose language holds a fixed date, which match only lines of that date")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	switch *format {
	case "policy":
		// policy-go 1.12.1 treats a negated matcher on an absent field as no match, and the most
		// restrictive policy wins, so "unless the level is warning or worse" cannot be expressed.
		if !*unguarded {
			return fmt.Errorf("the Telemetry Policy format cannot express the severity guard: a warning or error record in a rule's language would be removed; pass -allow-no-severity-guard to emit anyway")
		}
	case "collector", "vector", "fluentbit":
		if *mode != string(emit.Shadow) && *mode != string(emit.Enforce) {
			return fmt.Errorf("-mode must be shadow or enforce")
		}
	default:
		return fmt.Errorf("-format must be collector, vector, fluentbit or policy")
	}
	cfg, err := app.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	rf, err := app.LoadRules(*rulesPath)
	if err != nil {
		return err
	}
	if err := refuseInputs(cfg.Inputs(*cfgPath, *rulesPath), *out); err != nil {
		return err
	}
	if !*includeDated {
		var notes []string
		rf, notes = rf.WithoutDated()
		for _, n := range notes {
			_, _ = fmt.Fprintf(stderr, "emit: %s\n", app.Printable(n)) // a failed write to stderr cannot be reported anywhere
		}
	}
	if err := app.CheckEmit(cfg, rf, *format); err != nil {
		return err
	}
	if *format == "policy" {
		return emitPolicies(rf, *out, stderr)
	}
	emitter := map[string]func(*app.Config, *app.RulesFile, emit.Mode) ([]byte, error){
		"collector": app.EmitCollector, "vector": app.EmitVector, "fluentbit": app.EmitFluentBit}[*format]
	b, err := emitter(cfg, rf, emit.Mode(*mode))
	if err != nil {
		return err
	}
	return writeOutput(*out, b)
}

// emitPolicies writes the rules as Telemetry Policies and says on stderr which could not be.
func emitPolicies(rf *app.RulesFile, out string, stderr io.Writer) error {
	scratch, err := os.MkdirTemp("", "zeroreads-policy")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(scratch) }() // a leftover temporary directory is harmless
	b, skips, err := app.EmitPolicies(rf, scratch)
	if err != nil {
		return err
	}
	for _, s := range skips {
		_, _ = fmt.Fprintf(stderr, "not emitted as a policy: %s: %s\n", s.RuleID, app.Printable(s.Reason)) // a failed write to stderr cannot be reported anywhere
	}
	_, _ = fmt.Fprintf(stderr, "policies verified against %s\n", emit.PolicyRuntime) // a failed write to stderr cannot be reported anywhere
	return writeOutput(out, b)
}

// refuseInputs refuses to write any of outputs that is one of the inputs; an empty output is none.
func refuseInputs(inputs []string, outputs ...string) error {
	for _, o := range outputs {
		if o == "" {
			continue
		}
		if err := app.RefuseInput(o, inputs); err != nil {
			return err
		}
	}
	return nil
}

// writeOutput writes an emitted runtime configuration to path, or to stdout when path is empty.
func writeOutput(path string, b []byte) error {
	if path == "" {
		_, err := os.Stdout.Write(b)
		return err
	}
	return app.WriteFile(path, b, app.PrivateFile)
}

// runRewrite exits 5 when any stored query could not be rewritten.
func runRewrite(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("rewrite", flag.ExitOnError)
	cfgPath := fs.String("c", "zeroreads.yaml", "config file")
	rulesPath := fs.String("rules", "", "rules.json from analyze")
	out := fs.String("o", "zeroreads-rewrites", "directory for the rewritten objects")
	apply := fs.Bool("apply", false, "write the rewritten objects back to Grafana and the Loki ruler")
	if err := parseFlags(fs, args); err != nil {
		return 0, err
	}
	cfg, err := app.LoadConfig(*cfgPath)
	if err != nil {
		return 0, err
	}
	rf, err := app.LoadRules(*rulesPath)
	if err != nil {
		return 0, err
	}
	if err := refuseInputs(cfg.Inputs(*cfgPath, *rulesPath), app.RewriteFiles(*out, rf)...); err != nil {
		return 0, err
	}
	res, err := app.Rewrites(ctx, cfg, rf, *out, *apply, time.Now())
	if err != nil {
		return 0, err
	}
	failed := 0
	for _, r := range res {
		state := "written for review"
		switch {
		case r.Err != "":
			state, failed = "FAILED: "+r.Err, failed+1
		case r.Applied && r.Replaced == 0:
			state = "already rewritten"
		case r.Applied:
			state = "applied"
		}
		queries := "queries"
		if r.Replaced == 1 {
			queries = "query"
		}
		fmt.Printf("rewrite %s %s: %d %s replaced, %s (%s)\n", r.Store, app.Printable(r.Target), r.Replaced, queries, app.Printable(state), r.File)
	}
	if *apply && failed == 0 {
		if err := app.SaveRules(*rulesPath, rf); err != nil {
			return 0, err
		}
		fmt.Printf("rewrite: %d objects applied; recorded in %s\n", len(res), *rulesPath)
	}
	if failed > 0 {
		return 5, nil
	}
	return 0, nil
}

// runVerify exits 3 when any enforced rule is no longer safe, and 1 when evidence could not be read
// and no rule is proven unsafe.
func runVerify(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	cfgPath := fs.String("c", "zeroreads.yaml", "config file")
	rulesPath := fs.String("rules", "", "rules.json being enforced")
	out := fs.String("o", "", "write the rules that are still safe here (the revert); - prints them after the report")
	deployed := fs.String("deployed", "", "the pipeline config actually deployed, checked against what emit produces")
	drift := fs.Bool("drift", true, "report template traffic each rule no longer covers")
	jsonOut := fs.String("json", "", "write the full verify result as JSON here")
	if err := parseFlags(fs, args); err != nil {
		return 0, err
	}
	cfg, err := app.LoadConfig(*cfgPath)
	if err != nil {
		return 0, err
	}
	rf, err := app.LoadRules(*rulesPath)
	if err != nil {
		return 0, err
	}
	written := []string{*jsonOut}
	if *out != "-" {
		written = append(written, *out)
	}
	if err := refuseInputs(cfg.Inputs(*cfgPath, *rulesPath, *deployed), written...); err != nil {
		return 0, err
	}
	opt := app.VerifyOptions{Drift: *drift}
	if *deployed != "" {
		if opt.Deployed, err = os.ReadFile(*deployed); err != nil {
			return 0, err
		}
	}
	res, err := app.Verify(ctx, cfg, rf, time.Now(), opt)
	if err != nil {
		return 0, err
	}
	if *out != "" && *out != "-" {
		if err := app.SaveRules(*out, res.Keep); err != nil {
			return 0, err
		}
	}
	shown := res.Shown(cfg.Output.ShowText)
	if *jsonOut != "" {
		if err := app.WriteJSON(*jsonOut, shown, app.SharedFile); err != nil {
			return 0, err
		}
	}
	if err := writeStepSummary(res, len(rf.Rules)); err != nil {
		return 0, err
	}
	printFindings(res)
	hidden := res.TextHidden
	defer func() {
		if hidden {
			fmt.Printf("verify: %s\n", app.HiddenTextNote)
		}
	}()
	if len(res.Violations) == 0 {
		if len(res.Unchecked) > 0 {
			fmt.Printf("verify: could not check the %d enforced rules; nothing is reverted, since none is proven unsafe, but a reader in the evidence that could not be read stays unknown until it can be\n", len(rf.Rules))
			return 1, nil
		}
		if res.DriftUnmeasured != "" {
			fmt.Printf("verify: the readers of all %d enforced rules were checked and none is unsafe, but drift could not be measured\n", len(rf.Rules))
			return 1, nil
		}
		fmt.Printf("verify: all %d enforced rules are still safe\n", len(rf.Rules))
		return 0, nil
	}
	for _, v := range res.Violations {
		fmt.Printf("verify: rule %s is no longer safe:\n", v.RuleID)
		for _, r := range v.Reasons {
			fmt.Printf("  - %s\n", app.Printable(r))
		}
	}
	if len(res.Unchecked) > 0 {
		fmt.Printf("verify: %d of %d rules must be reverted; the other %d could not be fully checked\n", len(res.Violations), len(rf.Rules), len(res.Keep.Rules))
	} else {
		fmt.Printf("verify: %d of %d rules must be reverted; %d remain safe\n", len(res.Violations), len(rf.Rules), len(res.Keep.Rules))
	}
	if err := printRevert(os.Stdout, res, *out); err != nil {
		return 0, err
	}
	if *out == "-" {
		if err := printKeep(os.Stdout, shown); err != nil {
			return 0, err
		}
		hidden = hidden || shown.Keep == nil
	}
	return 3, nil
}

// printFindings prints each rule's drift and what verify could not check.
func printFindings(res *app.VerifyResult) {
	for _, d := range res.Drift {
		if d.Status != "drifting" {
			continue
		}
		example := ""
		if len(d.Examples) > 0 { // the sample can come back empty when lines age out between queries
			example = fmt.Sprintf(", e.g. %q", d.Examples[0])
		}
		fmt.Printf("verify: rule %s drifts: %.0f of %.0f stored lines of its template are outside the rule (re-analyse to cover them)%s\n",
			d.RuleID, d.OutOfRule, d.TemplateLines, example)
	}
	for _, u := range res.Unchecked {
		fmt.Printf("verify: could not check: %s\n", app.Printable(u))
	}
	if res.DriftUnmeasured != "" {
		fmt.Printf("verify: drift could not be measured: %s\n", app.Printable(res.DriftUnmeasured))
	}
}

// printKeep prints the rules that remain safe, so a scheduled Job keeps them in its log: the rules
// file to emit and deploy to revert, or only its rule IDs when log lines and query text are left out.
func printKeep(w io.Writer, shown *app.VerifyResult) error {
	if shown.Keep != nil {
		b, err := json.MarshalIndent(shown.Keep, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "verify: rules that remain safe (emit and deploy these to revert):\n%s\n", b)
		return err
	}
	ids := "none"
	if len(shown.KeepIDs) > 0 {
		ids = strings.Join(shown.KeepIDs, ", ")
	}
	_, err := fmt.Fprintf(w, "verify: rules that remain safe: %s; to revert, emit and deploy the rules file without the rules above, which -o FILE writes\n", ids)
	return err
}

// writeStepSummary appends the verify result to $GITHUB_STEP_SUMMARY when running in GitHub Actions.
func writeStepSummary(res *app.VerifyResult, total int) error {
	path := os.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, app.PrivateFile)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(app.StepSummary(res, total)); err != nil {
		_ = f.Close() // the write error is the one to report
		return err
	}
	return f.Close()
}

func parseWindow(s string) (app.Window, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 2 {
		return app.Window{}, fmt.Errorf("window %q: want START,END in RFC3339", s)
	}
	a, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return app.Window{}, err
	}
	b, err := time.Parse(time.RFC3339Nano, parts[1])
	if err != nil {
		return app.Window{}, err
	}
	if !b.After(a) {
		return app.Window{}, fmt.Errorf("window %q ends before it starts", s)
	}
	return app.Window{Start: a, End: b}, nil
}

// runReconcile exits 4 when stored volume does not match what the enforced rules should leave.
func runReconcile(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("reconcile", flag.ExitOnError)
	cfgPath := fs.String("c", "zeroreads.yaml", "config file")
	rulesPath := fs.String("rules", "", "rules.json being enforced")
	beforeS := fs.String("before", "", "START,END of a window before enforcement (RFC3339)")
	afterS := fs.String("after", "", "START,END of a window after enforcement (RFC3339)")
	tol := fs.Float64("tolerance", 0.05, "allowed difference of a sample rule's kept share")
	out := fs.String("o", "", "write the result as JSON here")
	if err := parseFlags(fs, args); err != nil {
		return 0, err
	}
	cfg, err := app.LoadConfig(*cfgPath)
	if err != nil {
		return 0, err
	}
	rf, err := app.LoadRules(*rulesPath)
	if err != nil {
		return 0, err
	}
	if err := refuseInputs(cfg.Inputs(*cfgPath, *rulesPath), *out); err != nil {
		return 0, err
	}
	before, err := parseWindow(*beforeS)
	if err != nil {
		return 0, err
	}
	after, err := parseWindow(*afterS)
	if err != nil {
		return 0, err
	}
	res, err := app.Reconcile(ctx, cfg, rf, before, after, *tol)
	if err != nil {
		return 0, err
	}
	if *out != "" {
		if err := app.WriteJSON(*out, res, app.SharedFile); err != nil {
			return 0, err
		}
	}
	for _, r := range res.Rules {
		fmt.Printf("reconcile: %s %s (%s): before %.0f lines, after %.0f lines: %s, %s\n", r.RuleID, app.Printable(r.Service), r.Action, r.BeforeLines, r.AfterLines, r.Status, app.Printable(r.Detail))
	}
	for _, s := range res.Services {
		fmt.Printf("reconcile: service %s stored %.0f B/h before, %.0f B/h after\n", app.Printable(s.Service), s.BeforeBytesRate, s.AfterBytesRate)
	}
	if !res.OK {
		return 4, nil
	}
	return 0, nil
}
