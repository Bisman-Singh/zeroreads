# Changelog

## 0.1.3

The report is the product: what no logged query, alert, dashboard or stored query reads, and what it
costs. Removal through `emit`, `rewrite`, `verify` and the pipeline rules is experimental.

### Upgrade

- Emit your pipeline configuration again and deploy it. The runtime guard now also checks the rule's
  text, so a configuration emitted by 0.1.2 differs and `verify -deployed` exits 3 on it.
- Analyse again to pick up the rest. A rule whose pattern has a length range wider than 200 is now
  written in parts, so it gets a new pattern and a new ID.
- `verify` may now fail rules over klog lines or short level forms such as WRN, ERR and FTL, which the
  default error pattern now knows.
- `verify` exits 1, not 3, when evidence could not be read and no rule is proven unsafe. An alert on a
  failed Job still fires; one that waits for exit code 3 no longer fires for an outage.
- The Loki setting `frontend.log_queries_longer_than: -1ns` is not needed. Loki 3.7.8 ignores a value
  that is not above zero and logs every range and instant query at info level by default.

### Security

- Built with Go 1.27.5 and golang.org/x/net 0.65.0, which fix five published vulnerabilities that
  govulncheck finds zeroreads's code reaching: in `encoding/json` (GO-2026-7038), in `net/http`
  (GO-2026-6859, GO-2026-7049, GO-2026-7051) and in `net/http/httputil` (GO-2026-7052). Upgrade from
  0.1.2.
- go.yaml.in/yaml/v3 3.0.6.
- Error messages no longer show the credentials a request carried, even when a server or a proxy
  echoes them back in its answer.
- An error about an unset credential variable names the setting only, so a credential pasted where
  the variable's name belongs is not printed.
- `verify` leaves log lines and query text out of its output, step summary and `-json` file unless
  `output.show_text` is true, since CI logs can be public.
- Deciding a query has a time budget of ten seconds and a work limit that counts every state it
  steps. A query that runs out of either counts as reading the rule's lines.
- The image is built on the current distroless static-debian13 digest.

### Fixed

- A query that selects no stream, such as a Grafana datasource health check, is no longer a reader.
- Index volume requests count as metadata, like label, series and stats requests.
- Grafana datasource UIDs are matched per organisation. A UID found in one organisation said nothing
  about the same UID in another.
- A dashboard's datasource variables no longer apply to the links and alerts read after it.
- A classic annotation without a datasource runs on the organisation's default one.
- A classic panel on a datasource of unknown type reads Loki when its query selects log streams.
- An alert rule or correlation on a datasource the credentials cannot see is a reader or a gap for
  that object.
- A Logs Drilldown short link reads the streams its equality filters select, and is a gap without
  one.
- Level prefixes such as klog's `W1221 10:02:11`, `W!` and `E!`, and short level forms such as WRN,
  EROR, ERRO, FTL, FATA, PNC and PANI count as warning or above at analysis. The runtime guard on
  level fields also takes the short forms, a single W, E or F, `fail`, and a level in brackets.
- The runtime guard in the Collector, Vector and Fluent Bit also stops a rule when the first 64
  characters of its text name such a level.
- `verify` fails a rule whose lines can be error-like under the error pattern in force.
- The query-log lines zeroreads reads its evidence from count as read by zeroreads, so no rule can
  remove them.
- A stretch of more than six hours without a query-log line inside the window is the
  `querylog-silent` gap.
- Only a query-log line whose tag is exactly `source=zeroreads` is zeroreads's own. Its own lines are
  filtered out in Loki, so they no longer fill the pages it reads.
- Reads fit Loki's default limits. Pages are sized to about 1 MiB and at most 5,000 lines, and a page
  that is too large or too slow is asked again with half the lines.
- A service over Loki's series limit blocks only its own removing rules.
- A rule with a very wide length range, such as `{7,559}`, could not be checked, because Loki refused
  its pattern, and analyze stopped on it. Such ranges are now written in parts Loki parses, and a
  template whose pattern Loki still refuses is skipped with the reason.
- An OpenSearch answer from only some shards, or one that timed out, is a gap. So are six hours or
  more inside the window without an audit entry.
- A Vector transform, Fluent Bit filter or Collector processor after the enforcement point that can
  change records is the `rewrite:<id>` gap.
- A Fluent Bit configuration with `includes`, a Collector pipeline that is not expanded, a Collector
  connector nothing receives from and a Vector input with an environment variable are refused. A
  Fluent Bit match with an environment variable is taken to match every tag.
- An argument left after a command's flags is refused with exit code 2. `rewrite -apply false` took
  `-apply` as true and ignored the rest of the line.

### Changed

- `verify` exits 1 and reverts nothing when Loki, Grafana, OpenSearch or one of their objects could
  not be read and no rule is proven unsafe. It names what it could not check. Such a gap failed every
  rule with exit code 3, so the revert it printed dropped every rule.
- `emit` refuses rules the configuration given with `-c` no longer allows: an action taken out of
  `policy.actions`, a rule exempted since, a `-format` other than the configured runtime, or a
  pipeline with gaps the policy does not acknowledge. `emit -format policy` reads `-c` too.
- `report.json` marks each gap that is an outage with `"Outage": true`.
- The README and the docs lead with the report and mark removal experimental.
- CI checks main with govulncheck every week, retries Go tool installs, has job timeouts and cancels
  superseded pull request runs. It uses setup-go 7.1.0, login-action 4.8.0 and cosign-installer
  4.1.4 with cosign 2.6.6.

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

- Found by measuring the public dashboard corpus: a panel on a Prometheus datasource variable was read
  as a Loki query and blocked every rule; datasource variables now resolve by their plugin type.
  Template variables naming a matcher's label parse.
- Found while measuring: Grafana 13.2.2's dashboard list can answer empty with a success status right
  after writes. Every dashboard the search API finds is now listed, read on its own, or a gap, and
  short links are listed until two lists agree.
- Found on the realistic run: with no rule to act, emit wrote a measurement step the Collector refuses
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
