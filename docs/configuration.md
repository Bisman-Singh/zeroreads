# Configuration

`zeroreads.yaml` configures one analysis. Unknown keys are rejected.

Never put credentials in a URL. URLs appear in reports and verify output, so one with credentials is
refused. Name an environment variable in a `*_env` setting and set that variable. A named variable that
is empty is a gap that names the setting. zeroreads never sends an empty credential.

zeroreads checks the names it writes into queries and pipeline programs. Label and field names are plain
names, Vector paths are VRL paths and Fluent Bit keys are plain record keys.

A pipeline config is required under `collector`, `vector` or `fluentbit`, even for the report. Promtail and
Alloy are not supported.

The values below are examples. A comment names the default where there is one, and every on or off setting
is off unless you turn it on.

```yaml
loki:
  url: http://loki:3100          # the Loki that stores the logs being analysed
  org_id: ""                     # X-Scope-OrgID for multi-tenant Loki
  username: ""                   # basic auth
  password_env: ""               # environment variable holding the password
  bearer_token_env: ""           # environment variable holding a bearer token

scope:
  otel_attribute: service.name   # default; resource attribute naming a rule's scope in the pipeline
  loki_label: service_name       # default; how Loki stores it. Collector rules and Telemetry Policies
                                 # remove lines by otel_attribute, and readers are judged by loki_label,
                                 # so change both or neither. Vector and Fluent Bit remove by their own
                                 # scope_path and scope_key, which must name the same thing as loki_label
  services: []                   # empty: every value of the label. When Loki's own logs are in the same
                                 # Loki, list your services here and leave Loki's own out. List each once
  structured:                    # services whose records reach the pipeline as maps,
    orders: msg                  #   and the field their templates are built from
  severity_keys: []              # where a line's level is read, in Loki labels, structured metadata and
                                 # record fields, in addition to level, severity, lvl, loglevel,
                                 # log.level, severity_text, detected_level, levelname, log_level,
                                 # LogLevel, Level, LEVEL, @level, @l, SeverityText, PRIORITY, and s when
                                 # it holds W, E or F. Warning or above blocks the rule. A key added here
                                 # must be added under your runtime below too

discovery:                       # every value here is the default
  window: 24h                    # sample and measure over this window
  slices: 48                     # the window is counted in this many slices first,
  sample_lines_per_service: 20000 #  then this budget is spread over them by volume
  min_samples: 20                # fewest lines a template needs before it gets a rule

drain:
  masking_rules:                 # the same masking rules as the pipeline's drain processor
    - {name: ip, pattern: '\b(?:\d{1,3}\.){3}\d{1,3}\b'}
  seed_templates: []

evidence:
  window: 30d                    # default
  max_silence: 6h                # default, at least 1m; the longest stretch the query log may go without
                                 # a line, or an OpenSearch audit log without a request. Raise it if
                                 # nobody queries for longer, such as at night. It does not cover the
                                 # start of the window: a log whose first line comes too late there is
                                 # the querylog-window gap, whatever is set here
  query_log:
    enabled: true                # Loki's own logs, collected into a Loki; Loki 3.7.8 logs range and
                                 # instant queries at info level with its default settings
    url: ""                      # a Loki that stores Loki's own logs (default: loki.url)
    selector: '{service_name="loki"}'
    prove_live: true             # send a marker query and wait until it shows up
    org_id: ""                   # credentials for url, as under loki; when url is loki.url, loki's
    username: ""                 # are the default, and another Loki never receives them
    password_env: ""
    bearer_token_env: ""
  ruler: true
  grafana:
    - url: http://grafana:3000
      token_env: GRAFANA_TOKEN   # or username and password_env; see Grafana credentials below
      datasources: [loki]        # required: Grafana datasource UIDs, in every org, that point at loki.url
      other_datasources: []      # Loki datasources that point at a different Loki; any Loki datasource
                                 # in neither list counts as loki.url and is reported as a gap, and one
                                 # whose URL is exactly loki.url counts as it in its own org. A UID
                                 # here has no org, so it declares a datasource only when every org
                                 # that has the UID has it at the same URL
  opensearch:                    # clusters the pipeline also ships to, referenced by sinks
    - name: search
      url: https://opensearch:9200
      username: zeroreads
      password_env: OPENSEARCH_PASSWORD
      ca_file: ""                # or insecure_skip_verify: true for a self-signed test cluster
      audit_index: security-auditlog-*  # the security plugin's audit indices
      dashboards_index: .kibana*        # OpenSearch Dashboards saved objects
      prove_live: true           # send a marker search and wait until it is audited
      indices: ["logs-{service}*"]      # where a service's documents land; {service} is replaced
      service_field: service.name       # keyword field naming the service; "" to not rely on one

evaluation:
  deadline: 10m                  # default; when to stop deciding which queries read which rules.
                                 # analyze counts it from its first decision, after discovery and the
                                 # evidence, and then takes every undecided query as a reader. verify
                                 # counts it from its start, drift included. It stops reading evidence
                                 # at four fifths of it, 8 minutes by default. It says what it did not
                                 # read or decide, and exits 1, or 3 when it found a reader. Keep it
                                 # below the time limit of the job that runs verify. In the chart that
                                 # is activeDeadlineSeconds, 900 by default

runtime: collector               # default; collector, vector or fluentbit

collector:
  config_files: [collector.yaml] # merged in order, like repeated --config flags
  pipeline: logs
  after: transform/prep          # rules act after this processor; a later one that can change
                                 # records is a rewrite:<id> gap
  measure_exporters: [otlp_http/metrics] # receive the per-rule measurement metrics, as delta sums
  aggregate_exporters: [otlp_http/metrics] # receive the counters that replace aggregated lines
                                 # both must accept delta temporality (OTLP to a backend that does,
                                 # or file); a Prometheus exporter would restart its totals and is refused
  archive_exporters: []          # receive archived lines (the archive action); never the
                                 # pipeline's own exporters
  dedupe_interval: 10s           # default
  severity_keys: []              # log attributes and structured body fields holding a level, in
                                 # addition to the defaults under scope and the record's own severity. A
                                 # record at warning or above there is never measured as removable and
                                 # never removed. A key that holds a number is checked as its decimal text
  sinks:                         # every exporter downstream of the enforcement point
    otlp_http/loki: {loki: true}
    opensearch/logs: {opensearch: search}
    kafka/archive: {exempt: "archive only, never queried"}
  derived_exempt: {}             # connectors turning these logs into metrics, with the reason

vector:
  config_files: [vector.yaml]
  after: prep                    # rules act on this component's output
  scope_path: .service           # VRL path of the scope value
  text_path: .message            # VRL path of the plain text
  field_paths: {orders: .body.msg}
  dedupe_group_by: [kubernetes.pod_name]
  dedupe_ms: 10000
  measure_sink: {type: prometheus_exporter, address: "0.0.0.0:9598"}
  severity_paths: []             # VRL paths of level fields, checked in addition to the defaults at
                                 # the top level and beside every structured field, and severity_number
  archive_sinks: []              # sinks that receive archived events, besides what they read
  sinks: {loki: {loki: true}}
  derived_exempt: {}

fluentbit:
  config_files: [fluent-bit.yaml]
  match: kube.*                  # tag pattern of the records rules apply to
  after: prep                    # alias of the filter after which rules run
  scope_key: service
  text_key: [log]
  field_keys: {orders: [body, msg]}
  metrics_tag: zeroreads.metrics  # outputs matching this tag receive the measurement metrics
  severity_keys: []              # record paths of level fields, e.g. [[custom]], checked in addition
                                 # to the defaults at the top level and beside every structured field.
                                 # The defaults from severity_text on are read as text only: add one
                                 # here if yours holds a number. The guard uses temporary
                                 # zeroreads_level_* keys and removes them
  archive_outputs: []            # outputs (alias) receiving archived records; they, and no other
                                 # output, must match the tag zeroreads.archive
  sinks: {loki: {loki: true}}
  derived_exempt: {}

policy:
  actions: [aggregate, dedupe, sample]  # in order of preference; put archive first when you have
                                        # an archive, add drop to allow it, and rollup to allow
                                        # rewriting counting queries (Collector only)
  experimental_rollup: false     # rollup is experimental: it is refused unless this is true
  sample_percent: 10             # default
  acknowledge: []                # evidence gap keys accepted deliberately, from the report
  exempt: []                     # rule IDs (r-...) or template regexes never acted on
  error_pattern: ""              # default: error-like words, levels of warning or above in their short
                                 # forms, coloured or as a prefix such as klog's, [E] or <3>, exception
                                 # and error class names, panics, crashes, numeric levels in a JSON body
                                 # or as level=50, and a JSON level of W, E or F. A variable part of
                                 # mixed-case letters, such as a random ID, can spell an exception name,
                                 # so it blocks too. A pattern here replaces the default, and one of
                                 # whole words, such as (?i)\b(?:error|warn|fatal)\b, lets such IDs
                                 # through. verify and emit check every rule against the pattern in
                                 # force. The runtime guard is unchanged
  min_daily_bytes: 0

output:
  show_text: false               # default; true prints log lines and query text in verify's reasons,
                                 # errors and drift, in the rules `-o -` prints, in the -json file and
                                 # in emit's refusals. CI logs and step summaries can be public.
                                 # analyze's report always holds them

pricing:                         # what you pay your log service; the report shows volume only without it
  per_gb: 0                      # per gigabyte of 10^9 bytes ingested, from your own invoice or contract
  per_million_lines: 0           # per million lines (events) indexed, if you are billed for that
  currency: USD                  # printed beside every amount
```

## Archive

The archive action moves a rule's lines out of Loki into a destination you already run, such as an
object-storage exporter, a file, or a Loki with long retention, instead of removing them. It is
chosen under exactly the same evidence as every other action. Nothing known reads those lines in Loki.
If someone needs the lines during an incident, they are in the archive. Each carries the rule that moved
it, as `zeroreads.archive` in the Collector and `zeroreads_archive` in Vector and Fluent Bit.

- Collector: archived records leave the pipeline's exporters and go to `archive_exporters` only.
- Vector: archived events leave the rest of the chain and are added to each `archive_sinks` sink.
- Fluent Bit: archived records are re-tagged `zeroreads.archive` and leave their stream. Only the
  `archive_outputs` may match that tag, and `match` must not, or emit refuses.
- A record at warning or above is never archived, as it is never removed. Telemetry Policy files
  cannot express the action and skip it. An archive destination that is the analysed Loki is
  refused, since archiving there would remove nothing.

The saving shown is the Loki volume that moves. What the archive costs to keep is yours to weigh.

The saving is reported in money only at prices you give. List prices differ by region, plan, retention
and discount, so none is built in. Take the per-gigabyte price, and the per-event price if you are billed
for events, from your own invoice.

The monthly figure is 30 times the daily volume of `discovery.window`. A GB is 10^9 bytes. If you are
billed per GiB, divide your price by 1.074.

## Pipeline checks

analyze follows the pipeline from the enforcement point (`after`) to every destination. A removal
counts only when the lines that reach a destination are the lines the rules matched, so every step
after the enforcement point that can change a record is a `rewrite:<id>` gap. These steps pass:

- Collector: `batch`, `memory_limiter`, `filter`, `k8sattributes` and `drain` processors. `resource`
  passes when every action names a key other than `scope.otel_attribute`, with no `$` in it, and none uses
  a pattern. `resourcedetection` passes only with `override: false` written as a boolean, since it
  overrides by default. The check follows the pipelines of the same signal that the records reach through
  connectors.
- Vector: `filter`, `route`, `exclusive_route`, `throttle` and `dedupe` transforms, and a `remap` whose
  program is empty or only `.`. `sample` passes with `sample_rate_key: ""`, since by default it adds a
  `sample_rate` field. A `log_to_metric` transform is a `derived:<id>` gap.
- Fluent Bit: `grep` and `throttle` filters, and `expect` whose action is `warn` or `exit`, since
  `result_key` adds a field. A filter that cannot receive the records passes too. `rewrite_tag` and
  `log_to_metrics` are `derived:<id>` gaps, and an output with log processors is a
  `rewrite:<output> processors` gap.

Any other step, including one of a type zeroreads does not know, is a gap. Some configurations are
refused instead, because what they hide cannot be checked:

- a Fluent Bit configuration with `includes`, in any case such as `Includes`: give one configuration with
  the included files' contents in it
- a Fluent Bit name written in two cases in one map, such as `Match` and `match`: give it once
- a Vector input that names an environment variable: give the configuration with it expanded
- a Collector pipeline that is not written out, such as one from a `${file:...}` provider: give the
  expanded configuration
- a Collector connector that a pipeline exports to and no pipeline receives from: give the whole
  configuration

Section, list, processor and property names in a Fluent Bit configuration are read in any case, as Fluent
Bit reads them. A `match` or `match_regex` with an environment variable in it is taken to match every tag.

## Grafana credentials

What Grafana 13.2.2 lets each kind of credential read:

| Credential | Short links | Explore history | Organisations |
|---|---|---|---|
| service account token, Viewer role | refused | refused | its own |
| service account token, Editor role | refused | none of its own | its own |
| service account token, Admin role | read | none of its own | its own |
| server admin's login | read | that user's own | all |

Give the service account the Admin role in its organisation, or acknowledge the
`grafana-shorturls:<grafana>/org<n>` gap. No credential reads other users' Explore history, so
`grafana-queryhistory:<grafana>` is always there to acknowledge. Queries run in Explore still reach Loki's
query log.

Saved queries in Grafana Enterprise and Cloud, and searches Logs Drilldown saves in a browser, are not read
and raise no gap.

## Evidence gap keys

Acknowledging a key in `policy.acknowledge` accepts every gap with exactly that key. A gap about one
object names the object in its key, so acknowledging it never accepts another object's gap. Every
Grafana gap names its Grafana (`<grafana>` is the host and port of its URL) and, when it is about one
organisation, that org, so acknowledging it never accepts the same gap in another Grafana or org. Other
gaps about a whole source (a query log that is not proven, OpenSearch plugins) are accepted for every
instance of that source. Keys can hold colons, so quote them:
`acknowledge: ["grafana-queryhistory:grafana.example:3000"]`.

| Key | Meaning |
|---|---|
| `querylog-disabled` | the query log is not read |
| `querylog-not-live` | the marker query never appeared in the query log |
| `grafana-datasource-unmapped` | a Grafana Loki datasource is in neither `datasources` nor `other_datasources`, or a UID in `other_datasources` names datasources at different URLs in different orgs; the queries count as reading loki.url |
| `querylog-not-proven` | `prove_live` is off, so it is not proven that queries, tails and pattern requests are logged |
| `querylog-tail-not-visible` | a marker live tail never appeared in Loki's logs (tails need info-level querier logs) |
| `querylog-patterns-not-visible` | a marker pattern request never appeared (set `frontend.query_stats_enabled: true`) |
| `querylog-window` | the query log starts after the evidence window starts, or has no line in it |
| `querylog-silent` | the query log has a stretch longer than `evidence.max_silence` without any line inside the evidence window, the end of the window included, so queries run then are unknown. Also when no line begins as Loki writes it, so a silence could not be found: check what your shipper puts before each line |
| `querylog-tag-reused` | logged queries carry zeroreads' own query tag but are none zeroreads sends, so another client sends the tag and its reads are hidden |
| `querylog-unreadable`, `querylog-unparsed` | the query log could not be read, or not to its end, or lines did not parse; the Loki that stores it must answer line filters and range count queries |
| `ruler-not-checked`, `ruler-unreadable` | Loki ruler rules were not read |
| `grafana-not-configured`, `grafana-unreadable:<grafana>` | no Grafana, or that one could not be read |
| `grafana-queryhistory:<grafana>` | only the credentials' own Explore history is readable, or the credentials may not read any |
| `grafana-queryhistory-unreadable:<grafana>/org<n>` | the request for the Explore history failed |
| `grafana-tracestologs:<grafana>/org<n>/tracestologs:<uid>` | a tracing datasource opens the logs of a span, for whichever service the span names. Acknowledge it if reading such lines from a trace may stop. Under another Loki, or with a custom query that names its service, it is no gap |
| `grafana-shorturls-undecodable:<grafana>/org<n>`, `grafana-dashboards-undecodable:<grafana>/org<n>` | a listed short link or dashboard is not in a format zeroreads reads |
| `grafana-orgs:<grafana>` | the credentials cannot list organisations (a service account token never can), so only their own org was read |
| `grafana-<kind>:<grafana>/org<n>` | a kind of Grafana object (alert rules, library panels, ...) could not be listed in that org |
| `grafana-<kind>:<grafana>/org<n>/<object>` | one Grafana object could not be read; the key names it, so acknowledging it accepts only that object |
| `grafana-<kind>:<grafana>/org<n>/<object>/links` | links to Explore or Logs Drilldown stored in that object could not be read, or it holds more links than are read |
| `opensearch-unreadable` | the cluster, or its index catalog, could not be read |
| `opensearch-audit-config-unreadable` | the audit configuration could not be read |
| `opensearch-audit-disabled` | audit logging, REST auditing or the AUTHENTICATED category is off |
| `opensearch-audit-not-live` | the marker search never appeared in the audit log |
| `opensearch-audit-ignored-users`, `opensearch-audit-ignored-requests`, `opensearch-audit-ignored-headers` | the audit log skips these users, requests or headers |
| `opensearch-audit-window` | the audit log starts after the evidence window starts, or is empty |
| `opensearch-audit-silent` | the audit log has `evidence.max_silence` or more inside the window, its end included, without a successful REST request, measured between the entries. zeroreads' own requests count, so a `verify` that runs more often keeps the log from looking silent, if the log records its user |
| `opensearch-audit-unreadable`, `opensearch-audit-unparsed` | the audit log could not be read, answered only from some shards or timed out, or entries did not parse |
| `opensearch-monitors-unreadable`, `opensearch-monitors-unparsed` | alerting monitors could not be read, or only in part |
| `opensearch-dashboards-unreadable`, `opensearch-dashboards-unparsed` | Dashboards saved objects could not be read, or only in part |
| `opensearch-saved-queries` | Dashboards saved queries exist; they can be applied to any index pattern |
| `opensearch-search-pipelines` | search pipelines exist, which can rewrite a request after it is audited, or this user may not list them |
| `opensearch-search-pipelines-unreadable` | the request for the search pipelines failed |
| `opensearch-correlations` | correlations open the logs of a trace, for whichever service the trace names |
| `opensearch-short-urls` | shared Dashboards links carry queries that are not read |
| `opensearch-plugins` | queries stored by notebooks, reporting, anomaly detection and observability are not read |
| `opensearch-transport-reads` | searches from other clusters arrive over the transport layer, which the REST audit log does not record |
| `opensearch-scope-empty` | no document of the service is in its configured indices |
| `opensearch-scope-outside` | some of the service's documents are outside its configured indices |
| `opensearch-scope-unverified` | it could not be checked that the service's documents stay in its indices |
| `sink:<id>` | a destination downstream of the enforcement point has no evidence |
| `derived:<id>` | a connector or transform turns these logs into metrics |
| `rewrite:<id>` | a step after the enforcement point can change the lines; see Pipeline checks |

Some gaps are outages. A source, or one object in it, could not be read at all. A request failed, or the
answer was an error or came only in part. A query log that `verify` had no time to prove, or to read to its
end, is an outage too. `report.json` marks each outage with `"Outage": true`.

These are not outages:

- an answer that arrived but could not be decoded, shard counts and timeout flags included
- a gap about what is missing, such as `querylog-window`, `querylog-silent`, `querylog-tag-reused`,
  `opensearch-audit-silent`, `grafana-orgs:<grafana>`, `grafana-datasource-unmapped`, `sink:<id>` or
  `rewrite:<id>`

For analyze every gap blocks every rule alike. For `verify` the exit code differs. An unacknowledged
outage means the check could not run, so `verify` exits 1 and reverts nothing. Any other unacknowledged
gap fails every rule with exit code 3.

`policy.acknowledge` does not cover evidence that `verify` read only in part. That is when
`evaluation.deadline` ended the reading, or when Loki counts query-log lines that it does not return. `verify`
then exits 1 even if you acknowledged the gap, or 3 when it found a reader. analyze writes no rule when Loki
counts lines that it does not return, acknowledged or not.

## The report files

`analyze -o DIR` writes three files:

- `report.md` is for people.
- `report.json` holds the same and more. `removed_bytes_per_day` and `monthly_cost` leave out acting rules
  that hold a fixed date. `dated_bytes_per_day` is the volume of those rules, and each has its date in
  `Dated`. A rule that lists several dates names them there, such as `2026-11-30 or 2026-12-01`.
  `upper_bound_bytes_per_day` and `upper_bound_monthly_cost` are the parts of the two figures that come from
  dedupe and rollup rules, which may remove much less. Each such rule has `UpperBound`. A rule blocked
  because it overlaps an acting one names it in `Overlaps`. An accepted gap has `Acknowledged`. `no_lines`
  names the services without log lines, and `label_hint` the values of the scope label.
- `rules.json` holds the acting rules, for `emit`, `verify`, `rewrite` and `reconcile`.

`report.md`, `report.json` and `rules.json` quote log lines and queries. Treat them like the logs they
come from.

## Emit

`emit` writes the pipeline configuration for the rules in `rules.json`. `-format` is `collector`, `vector`,
`fluentbit` or `policy`. `-mode` is `shadow`, the default, or `enforce`, and applies to the first three.

A rule that holds a fixed date is left out, and named on stderr. Pass `-include-dated` to write it anyway.
A rule with rewrites is always written, since its rewritten queries count its rollup records.

No command writes over a file it reads, however the path is written. An output that is the zeroreads
config, the rules file, the `-deployed` file, a file in `config_files` or a `ca_file` is refused.

`emit` warns on stderr when the rules were decided longer ago than `evidence.window`, since a reader added
since is unknown to them. Run `verify` on them first.

The pipeline config grows with the rules. In a test, a Collector rule in enforce mode took about 11 kB. A
Kubernetes ConfigMap holds 1 MiB, so about 90 such rules fit in one. The Helm chart for `verify` keeps the
config, the rules, the files and the `deployed` value in one ConfigMap, so there fewer fit. The chart
refuses values that are too large. Then leave `deployed` empty and run `verify -deployed` where you deploy
the pipeline config. The Collector's own ConfigMap has the same limit. If its config does not fit, enforce
fewer rules.

`analyze` sees only lines that are still stored. Lines an enforced rule removes are not in Loki, so a new
analysis cannot find that rule again. Keep the `rules.json` you enforce.

## Verify output

`verify` prints a reason for every rule that is no longer safe, what it could not check, and drift. It
writes the same to the file `-json` names. In GitHub Actions it also writes a step summary, without drift.
On GitHub's hosted runners the image's user cannot write that file. `verify` then says so on stderr, and
the log and the exit code are the same.

A reason names the reader, where it is stored and how many parts of its query are not modelled. Unless
`output.show_text` is true, `verify` leaves out log lines, query text, what a source answered and the query
sent to it. A note says when something was left out.

**Exit 3, a rule is no longer safe.** One line says how to revert. It names the rules to stop enforcing,
and then one of these:

- the other rules to deploy, by ID
- the file they were written to, with `-o FILE`
- that they are printed below as a rules file, with `-o -` and `output.show_text: true`
- that no other rule is left, so the revert is your pipeline config without zeroreads rules

When gaps alone fail the rules, the last line says that no reader was found. Fix each gap or acknowledge it,
and run `verify` again before you revert anything.

**Exit 3, the deployed config differs.** With `-deployed`, a pipeline config that is not the one `emit`
writes fails the check. It is no reason to revert a rule. Emit and deploy again. If someone changed the
config by hand, that change is lost. When some rules must be reverted too, that revert settles both.

**Exit 1, something could not be checked.** Nothing is reverted, and `verify` says what it could not
check:

- A source or an object could not be read. A reader in it stays unknown until it can be read.
- Only drift could not be measured. The readers of every rule were checked and none is unsafe.
- `evaluation.deadline` ran out. `verify` says when it did not finish reading the evidence. It names the
  queries it did not decide by where they are stored and a short hash. Set a longer deadline, or shorten
  `evidence.window`, which then says less.
- "Loki counts lines from ... to ... but answers with none". Those query-log lines probably arrived late, and
  Loki has not stored them yet. Run `verify` again later, or wait for the next scheduled run.

**Rules with a fixed date.** `verify` checks them too. It names them, since `emit` leaves them out by
default and they may not be deployed. It then says "rules in the rules file" where it otherwise says
"enforced rules".

The `-json` file has these fields:

| Field | Holds |
|---|---|
| `violations` | the rules that are no longer safe, with the reasons |
| `gaps_only` | true when gaps alone fail the rules and no reader was found |
| `keep` | the other rules, whole, only with `output.show_text: true`; otherwise null |
| `keep_ids` | the IDs of the other rules, when `keep` is null; left out when there is none |
| `deployed_mode`, `deployed_diffs` | how the deployed config differs from the emitted one, and in which mode they were compared; the mode is left out when the config is equally far from both |
| `unchecked` | what could not be checked |
| `drift`, `drift_unmeasured` | drift per rule, or why it could not be measured; its `template` is empty unless `output.show_text` is true |
| `dated` | the rules that hold a fixed date and that `emit` leaves out by default |
| `text_hidden` | true when log lines or query text were left out |
