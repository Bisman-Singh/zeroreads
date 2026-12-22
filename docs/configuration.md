# Configuration

`zeroreads.yaml` configures one analysis. Unknown keys are rejected. Credentials never go in a URL
(URLs appear in reports and verify output): name an environment variable in a `*_env` setting, and
set it; a named variable that is empty is an error. Values that zeroreads writes into queries and
pipeline programs are checked: label and field names are plain names, Vector paths are VRL paths
and Fluent Bit keys are plain record keys.

```yaml
loki:
  url: http://loki:3100          # the Loki that stores the logs being analysed
  org_id: ""                     # X-Scope-OrgID for multi-tenant Loki
  username: ""                   # basic auth
  password_env: ""               # environment variable holding the password
  bearer_token_env: ""           # environment variable holding a bearer token

scope:
  otel_attribute: service.name   # resource attribute naming a rule's scope in the pipeline
  loki_label: service_name       # how Loki stores it
  services: []                   # empty: every value of the label
  structured:                    # services whose records reach the pipeline as maps,
    orders: msg                  #   and the field their templates are built from
  severity_keys: []              # where a sampled line's level is read (Loki labels and structured
                                 # metadata, and record fields), in addition to level, severity,
                                 # severity_text, detected_level, lvl, loglevel and log.level;
                                 # warning or above blocks the rule

discovery:
  window: 24h                    # sample and measure over this window
  slices: 48                     # the window is counted in this many slices first,
  sample_lines_per_service: 20000 #  then this budget is spread over them by volume
  min_samples: 20                # fewest lines a template needs before it gets a rule

drain:
  masking_rules:                 # the same masking rules as the pipeline's drain processor
    - {name: ip, pattern: '\b(?:\d{1,3}\.){3}\d{1,3}\b'}
  seed_templates: []

evidence:
  window: 30d
  query_log:
    enabled: true                # Loki's own logs, collected into a Loki; Loki 3.7.8 logs every range
                                 # and instant query at info level with its default settings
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
      token_env: GRAFANA_TOKEN   # or username + password_env
      datasources: [loki]        # required: Grafana datasource UIDs, in every org, that point at loki.url
      other_datasources: []      # Loki datasources that point at a different Loki; any Loki datasource
                                 # in neither list counts as loki.url and is reported as a gap, and one
                                 # whose URL is exactly loki.url counts as it in its own org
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

runtime: collector               # collector, vector or fluentbit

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
  dedupe_interval: 10s
  severity_keys: []              # log attributes (and structured body fields) holding a level, in
                                 # addition to level, severity, lvl, loglevel and log.level; a record
                                 # at warning or above there, or by severity_number/severity_text, is
                                 # never measured as removable and never removed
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
                                 # to the defaults at the top level and beside every structured field
  archive_outputs: []            # outputs (alias) receiving archived records; they, and no other
                                 # output, must match the tag zeroreads.archive
  sinks: {loki: {loki: true}}
  derived_exempt: {}

policy:
  actions: [aggregate, dedupe, sample]  # in order of preference; put archive first when you have
                                        # an archive, add drop to allow it, and rollup to allow
                                        # rewriting counting queries (Collector only)
  experimental_rollup: false     # rollup is experimental: it is refused unless this is true
  sample_percent: 10
  acknowledge: []                # evidence gap keys accepted deliberately, from the report
  exempt: []                     # rule IDs (r-...) or template regexes never acted on
  error_pattern: ""              # default: case-insensitive error-like words, levels of warning or
                                 # above in their short forms, and klog-style level prefixes; a
                                 # pattern here replaces it, and the runtime guard is unchanged
  min_daily_bytes: 0

output:
  show_text: false               # print log lines and query text in verify's reasons and drift; off
                                 # by default, since CI logs and step summaries can be public

pricing:                         # what you pay your log service; the report shows volume only without it
  per_gb: 0                      # per gigabyte ingested, from your own invoice or contract
  per_million_lines: 0           # per million lines (events) indexed, if you are billed for that
  currency: USD                  # printed beside every amount
```

## Archive

The archive action moves a rule's lines out of Loki into a destination you already run, such as an
object-storage exporter, a file, or a Loki with long retention, instead of removing them. It is
chosen under exactly the same evidence as every other action: nothing known reads those lines in
Loki. What it adds is recovery: if someone needs the lines during an incident, they are in the
archive, each carrying the rule that moved it (`zeroreads.archive` in the Collector,
`zeroreads_archive` in Vector and Fluent Bit).

- Collector: archived records leave the pipeline's exporters and go to `archive_exporters` only.
- Vector: archived events leave the rest of the chain and are added to each `archive_sinks` sink.
- Fluent Bit: archived records are re-tagged `zeroreads.archive` and leave their stream. Only the
  `archive_outputs` may match that tag, and `match` must not, or emit refuses.
- A record at warning or above is never archived, as it is never removed. Telemetry Policy files
  cannot express the action and skip it. An archive destination that is the analysed Loki is
  refused, since archiving there would remove nothing.

The saving shown is the Loki volume that moves; what the archive costs to keep is yours to weigh.

The saving is reported in money only at prices you give. List prices differ by region, plan,
retention and discount, so no price is built in: take the per-gigabyte (and, if billed, per-event)
price from your own invoice.

## Pipeline checks

analyze follows the pipeline from the enforcement point (`after`) to every destination. A removal
counts only when the lines that reach a destination are the lines the rules matched, so every step
after the enforcement point that can change a record is a `rewrite:<id>` gap. These steps pass:

- Collector: `batch`, `memory_limiter`, `k8sattributes` and `drain` processors; `resource` when every
  action names a key other than `scope.otel_attribute` and none uses a pattern; `resourcedetection`
  only with `override: false`, since it overrides by default. The check follows the pipelines of the
  same signal that the records reach through connectors.
- Vector: `filter`, `route`, `exclusive_route`, `sample`, `throttle` and `dedupe` transforms, and a
  `remap` whose program is empty or only `.`. A `log_to_metric` transform is a `derived:<id>` gap.
- Fluent Bit: `grep`, `throttle` and `expect` filters that can receive the records. `rewrite_tag` and
  `log_to_metrics` are `derived:<id>` gaps, and an output with log processors is a
  `rewrite:<output> processors` gap.

Any other step, including one of a type zeroreads does not know, is a gap. Some configurations are
refused instead, because what they hide cannot be checked:

- a Fluent Bit configuration with `includes`: give one configuration with the included files'
  contents in it
- a Vector input that names an environment variable: give the configuration with it expanded
- a Collector pipeline that is not written out, such as one from a `${file:...}` provider: give the
  expanded configuration
- a Collector connector that a pipeline exports to and no pipeline receives from: give the whole
  configuration

A Fluent Bit `match` or `match_regex` with an environment variable in it is taken to match every tag.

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
| `grafana-datasource-unmapped` | a Grafana Loki datasource is in neither `datasources` nor `other_datasources`; its queries count as reading loki.url |
| `querylog-not-proven` | `prove_live` is off, so it is not proven that queries, tails and pattern requests are logged |
| `querylog-tail-not-visible` | a marker live tail never appeared in Loki's logs (tails need info-level querier logs) |
| `querylog-patterns-not-visible` | a marker pattern request never appeared (set `frontend.query_stats_enabled: true`) |
| `querylog-window` | the query log starts after the evidence window starts |
| `querylog-silent` | the query log has a stretch of more than six hours without any line inside the evidence window, the end of the window included, so queries run then are unknown |
| `querylog-unreadable`, `querylog-unparsed` | the query log could not be read, or lines did not parse; the Loki that stores it must answer `\| logfmt --strict` and range count queries |
| `ruler-not-checked`, `ruler-unreadable` | Loki ruler rules were not read |
| `grafana-not-configured`, `grafana-unreadable:<grafana>` | no Grafana, or that one could not be read |
| `grafana-queryhistory:<grafana>` | only the credentials' own Explore history is readable |
| `grafana-orgs:<grafana>` | the credentials cannot list organisations (a service account token never can), so only their own org was read |
| `grafana-<kind>:<grafana>/org<n>` | a kind of Grafana object (alert rules, library panels, ...) could not be listed in that org |
| `grafana-<kind>:<grafana>/org<n>/<object>` | one Grafana object could not be read; the key names it, so acknowledging it accepts only that object |
| `opensearch-unreadable` | the cluster, or its index catalog, could not be read |
| `opensearch-audit-config-unreadable` | the audit configuration could not be read |
| `opensearch-audit-disabled` | audit logging, REST auditing or the AUTHENTICATED category is off |
| `opensearch-audit-not-live` | the marker search never appeared in the audit log |
| `opensearch-audit-ignored-users`, `-requests`, `-headers` | the audit log skips these users, requests or headers |
| `opensearch-audit-window` | the audit log starts after the evidence window starts, is empty, or has six hours or more inside the window without a successful REST request |
| `opensearch-audit-unreadable`, `opensearch-audit-unparsed` | the audit log could not be read, answered only from some shards or timed out, or entries did not parse |
| `opensearch-monitors-unreadable`, `opensearch-monitors-unparsed` | alerting monitors could not be read, or only in part |
| `opensearch-dashboards-unreadable`, `opensearch-dashboards-unparsed` | Dashboards saved objects could not be read, or only in part |
| `opensearch-saved-queries` | Dashboards saved queries exist; they can be applied to any index pattern |
| `opensearch-plugins` | queries stored by notebooks, reporting, anomaly detection and observability are not read |
| `opensearch-transport-reads` | searches from other clusters arrive over the transport layer, which the REST audit log does not record |
| `opensearch-scope-empty` | no document of the service is in its configured indices |
| `opensearch-scope-outside` | some of the service's documents are outside its configured indices |
| `opensearch-scope-unverified` | it could not be checked that the service's documents stay in its indices |
| `sink:<id>` | a destination downstream of the enforcement point has no evidence |
| `derived:<id>` | a connector or transform turns these logs into metrics |
| `rewrite:<id>` | a step after the enforcement point can change the lines; see Pipeline checks |

A gap that means a source, or one object in it, could not be read at all carries `"Outage": true` in
`report.json`: a request failed, or the answer was an error or came only in part. An answer that
arrived but could not be decoded is not an outage, and neither is a gap about what is missing, such as
`querylog-window`, `querylog-silent`, `grafana-orgs:<grafana>`, `grafana-datasource-unmapped`,
`sink:<id>` or `rewrite:<id>`. For analyze every gap blocks every rule alike. For `verify` the
difference is the exit code: an unacknowledged outage means the check could not run, so it exits 1 and
reverts nothing, while any other unacknowledged gap fails every enforced rule with exit code 3.

## Verify output

`verify` prints a reason for every rule that is no longer safe, what it could not check, and drift.
It writes the same to the step summary when it runs in GitHub Actions, and to the file `-json` names.
A reason names the reader, where it is stored and how many parts of its query are not modelled. Log
lines and query text are left out unless `output.show_text` is true, since CI logs and step summaries
can be public; a note says when something was left out. The rules written with `-o`, or printed with
`-o -` for a scheduled Job's log, are the revert and keep each rule's template and pattern.
