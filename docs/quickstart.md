# Quickstart

From nothing to a report of the log lines nobody reads. The report only reads. Removing lines comes after
it, and is experimental until a real cluster outside this project has run it.

Expect every rule to be blocked at first. A new query log does not cover the 30-day evidence window yet.
With Grafana configured, there is always the query history gap to acknowledge. A service account token
always adds the `grafana-orgs` gap. Each tracing datasource that links to this Loki adds one more. The
table at the end says how to clear each gap.

## 1. Install

Download a release binary, install it with Go, or use the image:

```sh
go install github.com/Bisman-Singh/zeroreads/cmd/zeroreads@v0.1.3
zeroreads version
docker run --rm ghcr.io/bisman-singh/zeroreads:0.1.3 version
```

Or build from source: `go build ./cmd/zeroreads` (Go 1.27.5).

## 2. Let Loki record what is read

The strongest evidence is Loki's own query log. With its default settings, Loki 3.7.8 logs range and
instant queries at info level, so there is nothing to switch on for them. Collect Loki's own logs, at info
level, into a Loki that zeroreads can query.

If Loki runs the pattern ingester, Logs Drilldown sends pattern requests. Loki logs those only with this
setting in its configuration:

```yaml
frontend:
  query_stats_enabled: true       # also log pattern requests (Grafana Logs Drilldown)
```

The Loki that stores Loki's own logs must answer line filters and range count queries. zeroreads reads the
query log with both.

zeroreads proves that this works. It sends marker queries and waits up to two minutes for each to show up
in the query log. The report says when one does not. Other Loki versions are not tested.

These logs have a cost of their own, because Loki logs every query zeroreads sends. See
[What does zeroreads itself cost?](../README.md#common-questions)

## 3. Write zeroreads.yaml

zeroreads needs the config of an OpenTelemetry Collector, Vector or Fluent Bit pipeline, even for the
report. Promtail and Alloy are not supported. A rule can act only when every destination after the
enforcement point is accounted for, so analyze reads the pipeline too.

This is the smallest useful configuration for a Collector pipeline:

```yaml
loki:
  url: http://loki:3100
scope:
  services: [checkout, search]     # the services to analyse; leave Loki's own logs out
evidence:
  window: 30d
  query_log: {enabled: true, selector: '{service_name="loki"}', prove_live: true}
  ruler: true
  grafana:
    - url: http://grafana:3000
      token_env: GRAFANA_TOKEN     # a service account token with the Admin role; see below
      datasources: [loki]          # the UIDs of every Grafana datasource that points at loki.url
collector:
  config_files: [collector.yaml]   # your collector config, unchanged
  pipeline: logs
  after: batch                     # rules act after this processor
  measure_exporters: [otlp_http/metrics]    # receive the per-rule measurements as delta sums
  aggregate_exporters: [otlp_http/metrics]  # receive the counters that replace aggregated lines
                                   # both must already be in collector.yaml and accept delta
                                   # temporality: OTLP to a backend that does, or a file exporter;
                                   # Prometheus is refused
  sinks:
    otlp_http/loki: {loki: true}   # every exporter after the enforcement point, accounted for
```

Leave out `scope.services` and zeroreads analyses every service it finds. Do that only when Loki's own logs
are in another Loki. Otherwise it also analyses the lines its own queries left there, which makes each run
slower and larger.

Without a Grafana, leave out the `grafana` block and acknowledge the `grafana-not-configured` gap.

The Grafana service account needs the Admin role in its organisation, because Grafana 13.2.2 lists short
links to no lower role. Its token reads that one organisation, and nobody's Explore history. A server
admin's login reads every organisation.

[configuration.md](configuration.md) documents every setting, including Vector and Fluent Bit.

## 4. Analyze

```sh
export GRAFANA_TOKEN=...           # the token itself; the config only names the variable
zeroreads analyze -c zeroreads.yaml -o out/
```

With the image, on Linux, run it as your own user so it can write `out/` in your directory:

```sh
docker run --rm --user "$(id -u):$(id -g)" -e GRAFANA_TOKEN -v "$PWD:/w" -w /w ghcr.io/bisman-singh/zeroreads:0.1.3 analyze -c zeroreads.yaml -o out/
```

The container must be able to reach the Loki and Grafana URLs in `zeroreads.yaml`.

Read `out/report.md`. Every template that got a rule has a section. It shows the exact pattern the rule
would remove and its volume. Then it shows an action, or the reasons the rule is blocked, with the query
that reads it and a sample line that query would return. Templates without a rule are listed at the end
with the reason. If a service has no log lines in the window, the report says so and lists the values of
the label in your Loki.

Expect few rules to act at first, even without gaps. Queries you run yourself, in Explore or against Loki's
API, count as readers in the next analysis. One broad query, such as `{namespace="prod"}`, counts as
reading every line it selects. If the report names many readers as `stream selector without the scope
label`, set `scope.loki_label` to the label your queries and dashboards select by, such as `container`,
when that label names your services. For a report that is all. Before you emit Collector rules, also set
`scope.otel_attribute` to the resource attribute Loki stores as that label.

A rule over lines with a date in them matches only that date. The report marks such a rule when it
recognises the date, and leaves it out of the totals. It does not recognise every form, such as `26/12/22`
or `logs-2026.12`, so check large rules for one.

The query-log lines zeroreads reads its evidence from are always kept. The report shows them read by
zeroreads `evidence.query_log`.

## 5. Shadow

Removing lines is experimental. To try it, start with a shadow configuration:

```sh
zeroreads emit -c zeroreads.yaml -rules out/rules.json -mode shadow -o collector-shadow.yaml
```

Write to a new file. zeroreads refuses to write over `collector.yaml`, because it reads that file.

Deploy `collector-shadow.yaml` in place of your collector config. It removes nothing. It adds the metrics
`zeroreads.rule.lines.<rule>` and `zeroreads.rule.bytes.<rule>`, which count what each rule would remove at
the point where enforcement would act.

Run `zeroreads verify` on a schedule and leave it for a period that covers your normal weekly traffic. The
[Helm chart](../charts/zeroreads/README.md) does this:

```sh
zeroreads verify -c zeroreads.yaml -rules out/rules.json -deployed collector-shadow.yaml
```

Only then consider `-mode enforce`, and keep `verify` running.

## Why is everything blocked?

zeroreads blocks every rule while any evidence is missing, because a reader may have gone unseen. Each
missing piece is an evidence gap with a stable key, listed near the top of the report. Fix it, or accept it
by adding its key to `policy.acknowledge`. The report then marks the gap as acknowledged. Acknowledging a
gap is a decision that the unseen readers do not exist or do not matter. Write down why.

| Gap key | What is missing | How to resolve it |
|---|---|---|
| `querylog-disabled` | the query log is not read | set `evidence.query_log.enabled: true` |
| `querylog-not-live` | the marker query never appeared | collect Loki's own logs at info level, and check the selector finds them |
| `querylog-not-proven` | `prove_live` is off | set `evidence.query_log.prove_live: true` |
| `querylog-tail-not-visible` | a marker live tail never appeared | Loki's queriers must log at info level, and their logs must be collected |
| `querylog-patterns-not-visible` | a marker pattern request never appeared | set `frontend.query_stats_enabled: true` in Loki |
| `querylog-window` | the query log is younger than the evidence window, or has no line in it | wait until it covers the window. A short `evidence.window` is only for trying the tool, since a query run before it is not seen |
| `querylog-silent` | the query log has no line for longer than `evidence.max_silence`, 6 hours by default | check that Loki's logs were collected the whole time. If nobody queries Loki at night or on weekends, schedule `verify` every hour, whose own queries keep the log from looking silent, or raise the setting |
| `querylog-tag-reused` | another client sends `X-Query-Tags: Source=zeroreads`, so its reads are hidden | remove that header from the client, such as a Grafana datasource; acknowledge only if its reads may be ignored |
| `querylog-unreadable`, `querylog-unparsed` | the query log could not be read or parsed | check the Loki URL and credentials in `evidence.query_log`. If the time ran out, or Loki did not return lines it counts, see [Verify output](configuration.md#verify-output) |
| `ruler-not-checked`, `ruler-unreadable` | Loki ruler rules were not read | set `evidence.ruler: true`, check ruler API access; a ruler on local storage answers HTTP 400 `no such file or directory` until the tenant's rule directory exists, so create it: `<rules_directory>/fake` for a single-tenant Loki |
| `grafana-not-configured` | no Grafana is configured | add every Grafana under `evidence.grafana`, or acknowledge if none reads this Loki |
| `grafana-unreadable:<grafana>` | that Grafana could not be read | check its URL and credentials |
| `grafana-datasource-unmapped` | a Grafana Loki datasource is in neither `datasources` nor `other_datasources`, or a UID in `other_datasources` names different Lokis in different orgs | list it in `datasources` if it points at `loki.url`, otherwise in `other_datasources`; for the second case rename one UID, or acknowledge knowing both count as reads |
| `grafana-queryhistory:<grafana>` | other users' Explore history is not readable through the API | acknowledge it; a query run in Explore against this Loki is in the query log |
| `grafana-tracestologs:<grafana>/org<n>/tracestologs:<uid>` | a tracing datasource opens the logs of whichever service a span names | acknowledge it if reading a rule's lines from a trace may stop; the query log shows the ones opened inside the window |
| `grafana-shorturls:<grafana>/org<n>` | short links could not be listed | give the service account the Admin role in that organisation |
| `grafana-orgs:<grafana>` | only the credentials' own organisation was read | use a server admin's login, or acknowledge if this Grafana has one organisation |
| `grafana-<kind>:<grafana>/org<n>` | another kind of Grafana object could not be listed in that org | grant the credentials access to it |
| `grafana-<kind>:<grafana>/org<n>/<object>` | one Grafana object could not be read, or with `/links` at the end, a link to Explore or Logs Drilldown stored in it, or too many links | fix the object, or acknowledge exactly this one; a later broken object is a new gap |
| `sink:<id>` | an exporter after the enforcement point has no evidence | map it under `collector.sinks` as `loki: true`, `opensearch: <name>`, or `exempt: <reason>` |
| `derived:<id>` | a connector turns these logs into metrics | removing lines changes that metric; exempt it only if that is acceptable |
| `rewrite:<id>` | a processor after the enforcement point can change the lines | move `after` past it, or acknowledge if it never changes the text |
| `opensearch-*` | an OpenSearch cluster's evidence is incomplete | see the OpenSearch keys in [configuration.md](configuration.md) |

When the gaps are resolved and a rule is still blocked, its section in the report names the query, dashboard
or alert that reads its lines. The reader is exact or assumed, and the report says which. An assumed reader
can block a rule that is in fact safe. The report names what was assumed.
