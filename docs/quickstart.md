# Quickstart

From nothing to a report of the log lines nobody reads. Nothing here removes a single log line.

Expect every rule to be blocked at first. A new query log does not cover the 30-day evidence window
yet, and with Grafana configured there is always the query history gap to acknowledge. The table at
the end says how to clear each gap.

## 1. Install

Download a release binary, install it with Go, or use the image:

```sh
go install github.com/Bisman-Singh/zeroreads/cmd/zeroreads@v0.1.3
zeroreads version
docker run --rm ghcr.io/bisman-singh/zeroreads:0.1.3 version
```

Or build from source: `go build ./cmd/zeroreads` (Go 1.27.5).

## 2. Let Loki record what is read

zeroreads's strongest evidence is Loki's own query log. With its default settings, Loki 3.7.8 logs
every range and instant query at info level, so there is nothing to switch on for them. Collect Loki's
own logs, at info level, into a Loki that zeroreads can query.

Logs Drilldown pattern requests are logged only with this setting in Loki's configuration:

```yaml
frontend:
  query_stats_enabled: true       # also log pattern requests (Grafana Logs Drilldown)
```

The Loki that stores Loki's own logs must answer `| logfmt --strict` and range count queries: the
query log is read with both. zeroreads proves all of this works by sending marker queries and waiting
until they show up. Other Loki versions are not tested; if a marker never shows up, the report says
so.

## 3. Write zeroreads.yaml

The smallest useful configuration, for an OpenTelemetry Collector pipeline. analyze reads the
pipeline too, because a rule can act only when every destination after the enforcement point is
accounted for:

```yaml
loki:
  url: http://loki:3100
evidence:
  window: 30d
  query_log: {enabled: true, selector: '{service_name="loki"}', prove_live: true}
  ruler: true
  grafana:
    - url: http://grafana:3000
      token_env: GRAFANA_TOKEN     # a token reads its own organisation; a server admin's login reads all
      datasources: [loki]          # the UIDs of every Grafana datasource that points at loki.url
collector:
  config_files: [collector.yaml]   # your collector config, unchanged
  pipeline: logs
  after: batch                     # rules act after this processor
  measure_exporters: [otlp_http/metrics]    # receive the per-rule measurements as delta sums
  aggregate_exporters: [otlp_http/metrics]  # receive the counters that replace aggregated lines
                                   # both need an exporter that accepts delta temporality: OTLP to a
                                   # backend that does, or a file exporter; Prometheus is refused
  sinks:
    otlp_http/loki: {loki: true}   # every exporter after the enforcement point, accounted for
```

[configuration.md](configuration.md) documents every setting, including Vector and Fluent Bit.

## 4. Analyze

```sh
zeroreads analyze -c zeroreads.yaml -o out/
```

With the image, on Linux, run it as your own user so it can write `out/` in your directory:

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w ghcr.io/bisman-singh/zeroreads:0.1.3 analyze -c zeroreads.yaml -o out/
```

Read `out/report.md`. Every template has a section: the exact pattern a rule would remove, its volume,
and either an action or the reasons it is blocked, with the query that reads it and a sample line that
query would return.

Queries you run yourself, in Explore or against Loki's API, are in the query log too, so they count as
readers in the next analysis. The query-log lines zeroreads reads its evidence from are always kept:
the report shows them read by zeroreads `evidence.query_log`.

## 5. Shadow

Removal is experimental. To try it, start with a shadow configuration:

```sh
zeroreads emit -c zeroreads.yaml -rules out/rules.json -mode shadow -o collector-shadow.yaml
```

Deploy `collector-shadow.yaml` in place of your collector config. It removes nothing: it adds metrics
`zeroreads.rule.lines.<rule>` and `zeroreads.rule.bytes.<rule>` with exactly what each rule would remove,
measured at the point where enforcement would act. Run `zeroreads verify` on a schedule (the Helm chart
in `charts/zeroreads` does this) and leave it for a period that covers your normal weekly traffic.

Only then consider `-mode enforce`, and keep `verify` running.

## Why is everything blocked?

zeroreads blocks every rule while any evidence is missing, because a rule can only be safe if nothing
that reads its lines went unseen. Each missing piece is an evidence gap with a stable key, listed at
the top of the report. For each one, either fix it, or accept it deliberately by adding its key to
`policy.acknowledge`. Acknowledging a gap is a decision that the unseen readers do not exist or do not
matter; write down why.

| Gap key | What is missing | How to resolve it |
|---|---|---|
| `querylog-disabled` | the query log is not read | set `evidence.query_log.enabled: true` |
| `querylog-not-live` | the marker query never appeared | collect Loki's own logs at info level, and check the selector finds them |
| `querylog-not-proven` | `prove_live` is off | set `evidence.query_log.prove_live: true` |
| `querylog-tail-not-visible` | a marker live tail never appeared | Loki's queriers must log at info level, and their logs must be collected |
| `querylog-patterns-not-visible` | a marker pattern request never appeared | set `frontend.query_stats_enabled: true` in Loki |
| `querylog-window` | the query log is younger than the evidence window | wait until it covers the window, or shorten `evidence.window` |
| `querylog-silent` | the query log has no line for more than six hours inside the window | check that Loki's logs were collected the whole time; acknowledge only if Loki really ran no query then |
| `querylog-unreadable`, `querylog-unparsed` | the query log could not be read or parsed | check the Loki URL and credentials in `evidence.query_log` |
| `ruler-not-checked`, `ruler-unreadable` | Loki ruler rules were not read | set `evidence.ruler: true`, check ruler API access; a ruler on local storage answers HTTP 400 `no such file or directory` until the tenant's rule directory exists, so create it |
| `grafana-not-configured` | no Grafana is configured | add every Grafana under `evidence.grafana`, or acknowledge if none reads this Loki |
| `grafana-unreadable:<grafana>` | that Grafana could not be read | check its URL and credentials |
| `grafana-datasource-unmapped` | a Grafana Loki datasource is in neither `datasources` nor `other_datasources` | list it in `datasources` if it points at `loki.url`, otherwise in `other_datasources` |
| `grafana-queryhistory:<grafana>` | only the credentials' own Explore history is readable | acknowledge, or accept that other users' history is invisible through the API |
| `grafana-orgs:<grafana>` | only the credentials' own organisation was read | use a server admin's login, or acknowledge if this Grafana has one organisation |
| `grafana-<kind>:<grafana>/org<n>` | one kind of Grafana object could not be listed in that org | grant the credentials access to it |
| `grafana-<kind>:<grafana>/org<n>/<object>` | one Grafana object could not be read | fix the object, or acknowledge exactly this one: the key names it, so a later broken object is a new gap |
| `sink:<id>` | an exporter after the enforcement point has no evidence | map it under `collector.sinks` as `loki: true`, `opensearch: <name>`, or `exempt: <reason>` |
| `derived:<id>` | a connector turns these logs into metrics | removing lines changes that metric; exempt it only if that is acceptable |
| `rewrite:<id>` | a processor after the enforcement point can change the lines | move `after` past it, or acknowledge if it never changes the text |
| `opensearch-*` | an OpenSearch cluster's evidence is incomplete | see the OpenSearch keys in [configuration.md](configuration.md) |

When the gaps are resolved and a rule is still blocked, its section in the report names the exact
query, dashboard or alert that reads its lines. The reader may be exact or assumed, and the report says
which. An assumed reader can block a rule that is in fact safe; the report names what was assumed.
