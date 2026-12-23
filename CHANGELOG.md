# Changelog

## Unreleased

- The Helm chart is published as `oci://ghcr.io/bisman-singh/charts/zeroreads`, signed like the image. Its
  templates and values are those of 0.1.3.

## 0.1.3, 2026-12-24

The report only reads. Removing lines is experimental until a real cluster outside this project has run it.

### Upgrade

If you only run `analyze`, install 0.1.3 and run it again. New gaps can block every rule until you fix or
acknowledge them.

If you shadow or enforce rules, write and deploy the pipeline config again, because the runtime guard
changed. Start from the `rules.json` you deployed. A new analysis cannot find lines that are already
removed.

1. Keep a copy of `rules.json` and install 0.1.3. Leave the scheduled `verify` on 0.1.2 for now. Pause it
   if it compares the live config with `-deployed`. The Helm chart compares its own copy and can keep
   running.
2. For the Collector and Telemetry Policies, look at `scope` in `zeroreads.yaml`. If you changed only one
   of `loki_label` and `otel_attribute` from its default, set the other one to name the same thing. Until
   then `verify`, `emit` and `rewrite` exit 1.
3. Check the saved rules, without `-deployed`:

   ```sh
   zeroreads verify -c zeroreads.yaml -rules rules.json -o rules-013.json
   ```

   - **Exit 0.** Every rule is still safe.
   - **Exit 1.** Something could not be read, or `evaluation.deadline` ran out. Repeat this step later. If
     the deadline ran out, see "Busy query log" below first.
   - **Exit 3, evidence gap.** Do not revert. Fix the gap or acknowledge its key, and repeat this step. A
     tracing datasource that links to this Loki now gives a `grafana-tracestologs` gap. Acknowledge it if
     the removed lines may be missing when somebody opens a trace.
   - **Exit 3, "run analyze again".** The rules were made for another label or attribute, so none can be
     kept. Step 4 writes your config without them. Run `analyze` after a full discovery window.
   - **Exit 3, another reason.** Go on with `rules-013.json`, which holds the rules that are still safe.
     Rules over lines such as `[WRN] slow disk` are left out. So are rules over random mixed-case IDs,
     since an ID can spell an exception name. A `policy.error_pattern` of your own lets those through.
4. Write the config to a new file, in the mode you run. For Vector or Fluent Bit add `-format vector` or
   `-format fluentbit`:

   ```sh
   zeroreads emit -c zeroreads.yaml -rules rules-013.json -mode enforce -o pipeline-013.yaml
   ```

   Rules with a fixed date are left out here, unless you add `-include-dated`. Check the size. A Collector
   rule in enforce mode takes about 11 kB, so a 1 MiB ConfigMap holds about 90. The chart refuses values
   that are too large. Then leave `deployed` empty and run `verify -deployed` where you deploy the config.
5. Deploy `pipeline-013.yaml`.
6. Upgrade the scheduled `verify` last. In one `helm upgrade`, set `config` to your `zeroreads.yaml`,
   `rules` to `rules-013.json` and `deployed` to `pipeline-013.yaml`. For the GitHub Action, commit the
   files with the new tag. If you pin `image.digest`, `image.tag` or `docker://...@sha256`, change it to
   0.1.3 in the same upgrade. The 0.1.2 image calls every rule unsafe against the new config.

To go back, remove `output`, `evaluation` and `evidence.max_silence` from `zeroreads.yaml`. Then run 0.1.2
`emit` on your rules and deploy the result.

Also check these:

- **Alerts.** An outage now exits 1, not 3.
- **Acknowledged keys.** Some failed reads and silences have a [key of their
  own](docs/configuration.md#evidence-gap-keys) now, so your old acknowledgement no longer covers them.
- **Schedule.** The chart runs `verify` every hour by default, not every 15 minutes.
- **Quiet Loki.** A query log without a line for more than 6 hours is now a gap. Raise
  `evidence.max_silence` if nobody queries for longer.
- **Busy query log.** 0.1.2 had no deadline. Now `verify` ends at `evaluation.deadline`, 10 minutes by
  default, and exits 1 if it is not done. On a laptop, about 47,000 query-log lines in 30 days with hourly
  runs took about 3 minutes, and about 317,000 did not finish in time. If yours does not finish, set a longer
  `evaluation.deadline`. With the Helm chart also raise `activeDeadlineSeconds`, which is 900 by default. Or
  shorten `evidence.window`, which then says less.
- **Scripts.** `verify -o -` and the `-json` file name rules by ID and leave out templates, unless
  `output.show_text` is true. See [Verify output](docs/configuration.md#verify-output).
- **Totals.** Rules with a fixed date no longer count, and a line that two rules match counts once.

### Security

- Built with Go 1.27.5 and golang.org/x/net 0.65.0. They fix five published vulnerabilities that
  govulncheck finds reachable from zeroreads' code. These are GO-2026-6859, GO-2026-7038, GO-2026-7049,
  GO-2026-7051 and GO-2026-7052.
- Error messages hide credentials in more forms.
- `verify` leaves log lines and query text out of its output unless `output.show_text` is true.
- A client's query tags no longer replace what Loki itself wrote on a query-log line.
- Pattern size and the work per query are bounded. A query that reaches a bound counts as a reader.
- OpenTelemetry Go 1.47.0, go.yaml.in/yaml/v3 3.0.6 and a newer base image.

### Fixed

- Readers that were missed now count. These are links stored in Grafana objects, logs opened from a trace,
  more OpenSearch objects, and queries on datasources the credentials cannot see. What cannot be read is a
  gap.
- More lines count as warnings or errors, in the analysis and in the runtime guard. These are short levels
  such as WRN, klog prefixes, coloured levels, exception names, panics, crashes, error fields, and numeric
  levels of 0 to 4, 40 to 99, and 300 or more.
- All lines of a rule in the discovery window are counted by level in Loki, so one error there blocks it.
- When a rule is unsafe, `verify` names the rules to stop enforcing and the others to deploy. When only
  gaps fail the rules, it says so.
- A step summary that cannot be written no longer hides the verdict.
- A pipeline config zeroreads cannot follow is refused, and a later step that can change lines is a gap.
- `emit` refuses rules that the configuration no longer allows, and warns when they are old.
- No rule can remove the query-log lines used as evidence. No command writes over a file it reads.
- Reads fit Loki's default limits.
- `verify` no longer downloads the query-log lines its own earlier runs left, and it reads the query log past
  Loki's results cache, which can lack lines that arrived late.
- Lines that Loki counts in the query log but does not return are an error, not a silence that goes unseen.
- Long tokens and slow queries no longer stop or slow the whole run.

### Added

- `evaluation.deadline`, 10 minutes by default. Past it, analyze counts undecided queries as readers.
  `verify` stops reading evidence at four fifths of it. What it did not read or decide makes it exit 1, or 3
  when it found an unsafe rule.
- `evidence.max_silence`, for the query log and the OpenSearch audit log.
- The report names services without log lines, and marks the gaps you acknowledged.

## 0.1.2

### Security

- Built with Go 1.27.3, which fixes a published vulnerability that govulncheck finds zeroreads's code
  reaching: `crypto/x509` now rejects intermediate certificates known to be compromised
  (GO-2026-6809). Upgrade from 0.1.1.
- golang.org/x/net 0.62.0, with x/sys 0.49.0 and x/text 0.43.0, fixes two vulnerabilities in its
  `html` package (GO-2026-6860, GO-2026-6866). zeroreads does not call that package, but the module
  is in the binary, so scanners that read its module list reported them.
- The image is built on distroless static-debian13. Its certificate bundle no longer trusts the
  emSign ECC Root CA - G3 and Comodo AAA Certificate Services roots, which Debian removed after the
  same eMudhra compromise, and its tzdata is current. The Debian 12 base still carried both roots.

### Changed

- The image runs as the numeric user 65532, so a pod that only sets `runAsNonRoot` can check it.
- The Helm chart sets the group as well as the user, on the container as well as the pod, limits
  `/tmp` to 256Mi with `tmpSizeLimit`, and suggests pinning `image.digest` when it is not set.
- The release workflow accepts a tag only when `ci.yml` passed on a push of that commit to main; a
  pull request run no longer counts.
- CI checkouts no longer keep the GitHub token in the git config.
- Dependabot waits seven days before proposing a new version. Security updates are not delayed.

## 0.1.1

### Security

- Built with Go 1.27.2 and golang.org/x/net 0.60.0, which fix nine published vulnerabilities that
  govulncheck finds zeroreads's code reaching. Four are in the standard library's `crypto/tls`,
  `net/http` and `net/textproto` (GO-2026-6605, GO-2026-6607, GO-2026-6608, GO-2026-6613), and five
  are in the HTTP/2 code that the standard library and golang.org/x/net both carry (GO-2026-6603,
  GO-2026-6610, GO-2026-6611, GO-2026-6612, GO-2026-6617). Upgrade from 0.1.0.

### Fixed

- `zeroreads version` names the release in a binary installed with `go install ...@v0.1.1`, and the
  commit in one built from a git checkout; both printed `dev`.

### Documentation

- The README's error bound reads under 0.033%, since 3/9,114 is 0.0329%; it said below 0.03%.
- The README describes the demo as it ran: one dashboard, one alert and three ad-hoc queries, with 12
  of its services and its Collector sending logs. It said a small set of dashboards and 13 services.
- The README answers the common questions: incidents, sampling and tiers, retention duties, JSON logs,
  fixing logs at the source, billing, runtime cost and ad-hoc queries.
- `docs/safety.md` says which queries a Grafana that is not configured hides: only stored ones that did
  not run in the window, since any query that runs reaches Loki's query log.
- The full report from the OpenTelemetry demo run is in `docs/demo-report.md`.

## 0.1.0

The first release. Everything below is new.

### Decides

- Templates from Loki with the OpenTelemetry drain processor, and one exact, anchored removal pattern
  per rule.
- Usage evidence from Loki's query log (queries, live tails and pattern requests, each proven visible
  with a marker), the Loki ruler, every Grafana object that stores a Loki query, and OpenSearch (beta).
- Every evidence gap blocks every rule until fixed or acknowledged.
- Line-filter regexes are decided as Loki runs them: a regex Loki turns into substring filters with
  another meaning, such as `!~ "GET.*(healthz|readyz)"`, counts as reading every line.
- A Grafana Loki datasource that is not classified counts as the analysed Loki and is reported.
- Warning and error lines are never acted on: at analysis, and by a runtime guard in every Collector,
  Vector and Fluent Bit rule. Telemetry Policy output cannot carry the guard and needs
  `-allow-no-severity-guard`.
- A rule that would empty a stream is blocked.
- Every reader in the report is exact (a line it reads is shown) or assumed to read more than it may,
  with what was assumed; the report counts both, so over-blocking can be seen and fixed.

### Enforces

- OpenTelemetry Collector, Vector and Fluent Bit configuration, in shadow (measure only) and enforce
  mode, each checked against the real engine. Collector measurement runs where enforcement acts.
- Telemetry Policy files, only with `-allow-no-severity-guard`: the format cannot express the guard.
- Actions: archive (opt-in: the lines move to an archive you name and stay retrievable), aggregate,
  dedupe, sample, drop (opt-in), and rollup (experimental, opt-in with `policy.experimental_rollup`)
  with rewrites of the Grafana and Loki ruler queries that count the rolled-up lines.

### Guards

- `verify`: new readers, gaps, drain configuration changes, drift, and deployed-config differences;
  exit code 3 and the rules that remain safe, printed for the scheduled Job's log.
- `reconcile`: stored volume before and after enforcement, from Loki.
- Helm chart for a scheduled `verify`, and a GitHub Action running the released image.

### Hardened before the first release

- A panel on a Prometheus datasource variable was read
  as a Loki query and blocked every rule; datasource variables now resolve by their plugin type.
  Template variables naming a matcher's label parse.
- Grafana 13.2.2's dashboard list can answer empty with a success status right
  after writes. Every dashboard the search API finds is now listed, read on its own, or a gap, and
  short links are listed until two lists agree.
- With no rule to act, emit wrote a measurement step the Collector refuses
  at startup; the configuration now stays exactly the user's. And a Prometheus exporter restarts its
  totals at nearly every batch of the per-rule delta counts, so emit refuses it for measurement and
  aggregate counters; an exporter that accepts delta temporality is required.
- Rollup rewrites stay linear in size for any number of rules, and count each line once when two
  services share a language.
- Values from logs are written literally into every runtime's configuration (the Collector and Vector
  expand `${...}`, VRL reads `{{ }}`), and emitters refuse unsafe rule IDs and actions they cannot
  enforce.
- Default deny tightened: only the ruler's own 404 means no rules; credentials that cannot list
  Grafana organisations leave a `grafana-orgs:<grafana>` gap; OpenSearch requests on names the cluster no longer
  has count as reads, and cross-cluster reads are a gap; a gap about one Grafana object names that
  object, so acknowledging it accepts nothing else; configured level fields add to the defaults, so an
  empty list can never switch the severity guard off.
- `rules.json` is validated on load (a hand-edited rule no longer matches its ID) and written
  atomically; emitted runtime configurations are readable by their owner only.
- Configuration: credentials in URLs and empty secret variables are refused, durations are exact,
  names written into queries and pipeline programs are checked, and the query log has its own
  credentials.
- Robustness: every HTTP answer is bounded, transient failures of reads are retried, Loki paging always
  moves forward, query text is bounded at 256 KiB, and every regular-expression question is bounded in
  work as well as states.
- `zeroreads version`, documented exit codes, CI with lint and vulnerability scans, actions and base
  images pinned to digests.
- Money is reported only at your own prices (`pricing.per_gb`, `pricing.per_million_lines`,
  `pricing.currency`); no list prices are built in, since region, plan and discounts change them.
- Text from queries, logs and remote answers is escaped wherever it is printed: it cannot start a new
  line, a workflow command or a terminal sequence, nor change the Markdown of a report or step summary.
- A read follows redirects only on its own server and a write follows none, so credentials never go
  elsewhere and a redirected write is never taken for a success. Grafana datasource URLs are kept
  without their user and password.
- A server answering with pages without end is stopped and read as a gap. Output is written through a
  link only when the user running zeroreads owns it, and an existing file never gets wider permissions.
- Every Grafana gap key names its Grafana and, when it is about one organisation, that org.
- A Grafana v2 query that names its datasource by a variable or a name, as Grafana writes it when it
  converts an older panel, is read like the classic panel; it used to read nothing, so its dashboard
  was missed whenever the classic list lagged.
- Grafana template variables are read wherever Grafana fills them in: as whole matchers, a grouping
  label, a label filter's value or a whole pipeline stage. Such queries in public dashboards failed to
  parse and so blocked every rule; now each only widens what the query reads.
- A stream matcher's dot matches a newline in a label value, as Loki's does; a query that only
  mentions the liveness marker's prefix is a reader; a term added to a rewritten query needs its own
  rewrite before a rollup.
- Vector accepts rules for values of any observed length, and field paths with dotted quoted names.
- Releases: only a commit on main that passed CI is released, by the one job with write rights, with
  pinned and checked tools; the job verifies the signatures and image it published; archives carry
  every module's licence and notice files; every commit is scanned for secrets.

### Supported versions

See the table in the README. The test suites run against exactly those versions.
