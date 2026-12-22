# Changelog

## 0.1.3, 2026-12-22

The report is the product. It shows what no logged query, alert, dashboard or stored query reads, and what
it costs. Removing lines is experimental until a real cluster outside this project has run it.

### Upgrade

If you only run `analyze`, install 0.1.3 and run it again. That is all.

If you shadow or enforce rules, write and deploy the pipeline config again, because the runtime guard
changed. Start from the `rules.json` you deployed, not from a new analysis. Lines your rules remove are not
in Loki, so a new analysis cannot find those rules.

1. Keep a copy of `rules.json`. Install the 0.1.3 binary. Leave the scheduled `verify` on 0.1.2 for now. Pause it if it compares the live
   config with `-deployed`. The Helm chart compares its own copy and can keep running.
2. Check the saved rules, without `-deployed`:

   ```sh
   zeroreads verify -c zeroreads.yaml -rules rules.json -o rules-013.json
   ```

   On exit 0 every rule is still safe. On exit 3 `rules-013.json` holds only the rules that still are. A rule
   over lines that 0.1.3 now counts as warnings, such as `[WRN] slow disk`, is left out. If the
   reason is an evidence gap, fix or acknowledge it and repeat this step. On exit 1, repeat it once the
   source can be read.
3. Write the config to a new file, in the mode you run. For Vector or Fluent Bit add `-format vector` or
   `-format fluentbit`. Rules with a fixed date are left out unless you add `-include-dated`:

   ```sh
   zeroreads emit -c zeroreads.yaml -rules rules-013.json -mode enforce -o pipeline-013.yaml
   ```

4. Deploy `pipeline-013.yaml`.
5. Upgrade the scheduled `verify` last, with its files. In the chart, set `rules` to `rules-013.json` and
   `deployed` to `pipeline-013.yaml` in the same `helm upgrade`. For the GitHub Action, commit
   `rules-013.json` as the rules file together with the new tag.

A `verify -deployed` upgraded too early exits 3 until the new config is deployed. That difference alone asks
for no revert, only to emit and deploy again.

Also check these:

- **Alerts.** An outage now exits 1, not 3. An alert on any failed Job still fires. An alert on exit code 3
  alone does not.
- **Scripts.** `verify -o -` prints rule IDs. It prints the rules as JSON only with `output.show_text: true`,
  and `-o FILE` always writes them. In the `-json` file, `keep_ids` replaces `keep` in the same way, and a
  deployed config that differs is only in `deployed_diffs`.
- **Gaps.** 0.1.3 finds more of them, such as a pipeline step after the enforcement point that can change
  lines. A new gap blocks every rule until you fix or acknowledge it. If you acknowledged
  `opensearch-audit-window`, a silence in the audit log is now its own gap, `opensearch-audit-silent`.
- **Totals.** Rules with a fixed date no longer count, so the totals can be lower.
- **Loki.** The setting `frontend.log_queries_longer_than: -1ns` is not needed with Loki 3.7.8.

### Security

- Built with Go 1.27.5 and golang.org/x/net 0.65.0. They fix five published vulnerabilities that
  govulncheck finds reachable from zeroreads' code: GO-2026-6859, GO-2026-7038, GO-2026-7049, GO-2026-7051
  and GO-2026-7052. Upgrade from 0.1.2.
- Error messages hide credentials in more forms.
- `verify` leaves log lines and query text out of its output unless `output.show_text` is true.
- Pattern size and the work per query are bounded. A query that reaches a bound counts as a reader.
- The image and go.yaml.in/yaml/v3 are updated.

### Changed

- `verify` reverts nothing when a source could not be read. When a rule is unsafe, it names the rules to stop
  enforcing and the others to deploy, in the GitHub Action too.
- The report marks rules with a fixed date and leaves them out of its totals. `emit` leaves them out unless
  `-include-dated` is passed.
- `emit` refuses rules that the current configuration no longer allows, or whose lines can be errors.
- No command writes over a file it reads.
- An argument left after the flags exits 2. `rewrite -apply false` used to apply.

### Added

- `evaluation.deadline`, 10 minutes by default. Past it, analyze counts undecided queries as readers, and
  `verify` names them and exits 1.
- New gaps: `querylog-silent`, `querylog-tag-reused`, `opensearch-audit-silent` and `rewrite:<id>`. The
  [configuration](docs/configuration.md#evidence-gap-keys) explains each.

### Fixed

- Short levels such as WRN and FTL, prefixes such as klog's `W1221 10:02:11`, and numeric levels of 0 to 4 or
  40 and more count as warning or above. The runtime guard checks the rule's text for them too.
- No rule can remove the query-log lines zeroreads reads its evidence from.
- Grafana datasource UIDs are matched per organisation. A stored query on a datasource the credentials cannot
  see is a reader or a gap wherever it is stored.
- A Grafana datasource health check and an index volume request are no longer readers.
- An answer that cannot be decoded, comes from only some shards or timed out is a gap.
- A pipeline config zeroreads cannot follow is refused, such as Fluent Bit `includes`.
- Reads fit Loki's default limits, and zeroreads' own queries no longer fill the pages it reads.
- One service over Loki's series limit, or one very wide pattern, no longer stops the whole analysis.
- Long length ranges no longer slow down the emitted configurations.
- Ctrl-C ends a run.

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
  every module's licence and notice files and are the same bytes when a commit is rebuilt; every
  commit is scanned for secrets.

### Supported versions

See the table in the README. The test suites run against exactly those versions.
