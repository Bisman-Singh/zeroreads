# zeroreads

zeroreads reports which of your Loki log lines no logged query, alert, dashboard or stored query
reads, and how many lines and bytes they are. At the prices you give it, it says what the lines it
can act on cost a month. It proves the answer for each rule from usage evidence and shows that
evidence.

It can also write the pipeline configuration that removes, shrinks or archives those lines in the
OpenTelemetry Collector, Vector or Fluent Bit. Removal is experimental: no production cluster has run
it yet.

## Limits

- No production cluster has been measured yet.
- zeroreads sees only the Loki, Grafana and OpenSearch you connect, and only the window you set.
- A line nobody read may still matter in an incident. Only the archive action keeps it.
- JSON logs rarely qualify.
- A rule over lines that carry a date keeps that date in its pattern, so it stops matching on later
  days. `verify` reports that as drift.

## What it is

- Open source. It runs on your infrastructure and sends nothing anywhere except to the Loki,
  Grafana and OpenSearch you configure: no telemetry, no update checks.
- Default deny: whatever it cannot model counts as reading everything, and missing evidence blocks
  every rule until it is fixed or deliberately acknowledged.

## What has been measured

Every number below except the demo's comes from the test suites run on the 0.1.3 code, against the
real engines listed under [Supported versions](#supported-versions).

- **"Nobody reads this" was never wrong.** 9,114 query and rule pairs, from 4,400 generated queries
  (random, fuzzed from real rules, and adversarial members of hard patterns), got that answer, and
  each was checked against what Loki actually returned: none was wrong. 144 OpenSearch answers were
  each confirmed by OpenSearch itself.
- **Over-blocking, the other side, is measured too.** Of the "reads" answers on the same query sets,
  38% were exact. 388 of the 2,717 exact answers were checked against Loki, and all 388 were right:
  the line shown was stored in Loki and the query returned it. The rest were assumed readers, which
  can block a rule that is in fact safe; the report names each assumption, so an install can see its
  own.
- **Real dashboards.** 374 public Loki dashboards (the Grafana dashboard directory and the Loki
  mixin, downloaded at test time, 372 of them imported), 2,496 Loki queries: 90.5% parse, and a
  query that does not parse blocks every rule. Of the 2,259 that parse, the line filters of 39.8% are
  modelled exactly, and with the scope label set to the label each query selects by, 29.8% are exact
  end to end. 50.5% pick their streams with template variables, which count as reading every service
  they could name.
- **A realistic app.** The OpenTelemetry demo and its load generator on a local kind cluster, logging
  through its own Collector into Loki (12 of its services and the Collector sent logs), with one
  dashboard, one alert and three ad-hoc queries written for it: 29 of 46 rules acted. In a 15-minute
  shadow window their lines were 42.7% of the stored lines (23.8% of the bytes), and the Collector's
  own measurement counted 2,328 lines where Loki stored 2,322 (the windows' edges differ by seconds);
  while enforcing, none of them was stored (reconcile: 29 ok), and verify passed. The evidence window
  was 10 minutes, and both of the run's Grafana gaps were acknowledged. This shows the loop works. It
  is not a savings estimate. The run predates 0.1.0, and its full report is in
  [docs/demo-report.md](docs/demo-report.md).
- **Scale.** 999,999 log lines and a query log of 300,000 executions of 20,000 distinct simple
  queries, all but one for services that hold no lines, analysed in 2m14s at 62 MB peak; a Grafana
  with 5,000 dashboards (20,008 queries) in 4m32s at 257 MB; 1,000,000 OpenSearch audit entries of two
  distinct searches read in 52s.
- **Removal is exact.** Each runtime's output, shadow and enforce, archive included, was compared
  record by record with the prediction on the real Collector, Vector and Fluent Bit.

Start with [docs/quickstart.md](docs/quickstart.md): from nothing to a first report, and what to do
when every rule is blocked.

## Common questions

**A line nobody reads today may be needed in an incident.** True, and nothing removes that risk. It is
why drop is off by default and the default actions are aggregate (a counter), dedupe (one line with a
count) and sample (a share of the lines), why a runtime guard in the Collector, Vector and Fluent Bit
keeps every record whose level field or text says warning or worse, and why there is an archive
action that moves lines to
storage you choose and keeps every one. `verify` catches a new reader after the fact, but it does not
bring removed lines back.

**Why not sample everything, or move logs to a cheaper tier?** Sampling everything cuts the lines your
alerts and dashboards read as much as the ones nobody reads, and a cheaper tier keeps paying to store
lines nobody reads. zeroreads acts only on templates that no known query, alert or dashboard reads (the
experimental rollup, off by default, is the one exception), and can sample those deterministically if
you want some kept. They combine: tiers and retention for what is read, zeroreads for what is not.

**Some logs must be kept by law or contract.** zeroreads does not know your obligations. Drop is off
unless you add it to `policy.actions`, `policy.exempt` lists rule IDs or template patterns that never
get an action, and the archive action keeps every line outside Loki.

**What about JSON logs?** They rarely qualify. A line filter on a JSON line can match any field, so a
query that selects a structured service counts as reading every line of it. Plain-text logs gain the
most.

**Why not fix the logging at the source?** Do that where you can. The report names the service, the
template and its volume, which is the evidence a team needs to delete a log statement. Much of the
volume comes from software you do not write: in the OpenTelemetry demo's 15-minute shadow window, 82%
of the lines the acting rules would remove came from Kafka and the demo's own Collector.

**Will it lower the bill?** Shadow mode measures, per rule, the lines and (where the runtime can count
them) the bytes that enforcement would remove. Measured bytes are not billed bytes, so compare with your
log service's own usage meters before and after enforcing.

**What does applying the rules cost in the Collector, Vector or Fluent Bit?** Not measured yet. The
scale numbers above are for the analysis, not for a runtime applying the rules.

**How does it see ad-hoc queries?** Through Loki's query log. With its default settings, Loki 3.7.8
logs every range and instant query it runs at info level, from Explore, dashboards or the API.
zeroreads reads those lines, so Loki's own logs must be collected into a Loki it can query (see the
quickstart). A query you run yourself to look at the logs is a reader like any other. It does not see
queries run before the evidence window or against a backend it does not read, nor queries stored in a
Grafana it is not connected to unless they ran in the window.
[docs/safety.md](docs/safety.md) lists every guarantee and limit.

## How it decides

1. **Templates.** It samples your logs from Loki and groups them into templates with the Drain
   algorithm, using the same drain processor code as the OpenTelemetry Collector.
2. **An exact language per rule.** For each template it infers a precise pattern of the lines a rule
   would remove: fixed words stay fixed, variable parts are limited to the values actually seen.
   A rule removes exactly the lines matching that pattern, never whatever else a template might absorb
   later.
3. **Usage evidence.** It reads everything that can read those lines:
   - Loki's query log: every query actually run, live tails and Logs Drilldown pattern requests, each
     proven visible with a marker first; more than six hours without a query-log line inside the
     window is a gap
   - Loki ruler alerts and recording rules
   - Grafana dashboards (both schemas), library panels, annotations, alert and recording rules,
     correlations, Explore and Logs Drilldown short links, and the Explore history of the user the
     credentials belong to, in every organisation those credentials can list; a service account
     token sees only its own organisation
   - OpenSearch (beta), when the pipeline also ships there: every search in the security audit log
     (proven live with a marker search first), alerting monitors, and Dashboards saved searches and
     visualizations in every tenant
4. **Proof, not guesses.** For every query it decides whether the query can select any line the rule
   would remove, and shows a sample line when it can. Anything it cannot model exactly counts as
   reading everything. An unparseable query blocks every rule. A request that reads only the index
   (labels, series, stats, volume) and a query that selects no stream, such as a datasource health
   check, read no line. Missing evidence is a gap that blocks every rule until fixed or deliberately
   acknowledged.
5. **Every destination.** It follows the pipeline from the enforcement point to every exporter. A
   removal counts only if every destination is the analysed Loki, a connected OpenSearch, or
   explicitly exempted, and only if nothing after the enforcement point can change the lines on the
   way.
6. **The least lossy action.** A rule nobody reads gets, in order of preference: aggregate (lines
   become a counter), dedupe (identical lines collapse into one with a count), or sample. Drop only
   when your policy allows it. With an archive, put archive first: the lines leave Loki for storage
   you choose and stay retrievable, each marked with the rule that moved it.
7. **Warnings and errors are kept.** A rule gets no action when its pattern could match an error-like
   word or a level of warning or above, in words, in short forms such as WRN, FTL and SEVERE, or as a
   klog or Telegraf prefix such as `W1221 10:02:11` or `E!`. Nor does it when its sampled lines carry
   a warning or error level. And every Collector, Vector and Fluent Bit rule carries a runtime guard:
   a record whose `severity_number`, `severity_text` or level field says warning or worse, or whose
   text names such a level in its first 64 characters, is never measured as removable and never
   removed, whatever the rule matched. A level written another way, such as a number in a JSON field,
   is not recognised: check such formats yourself. The one exception is Telemetry Policy output: the
   format cannot express the guard, so it is written only when you pass `-allow-no-severity-guard`
   (see below).
8. **Rollup (experimental).** When the only readers of a rule's lines are stored queries that count
   them, the lines can roll up into one record per interval carrying the count, and those queries
   are rewritten to return the same numbers before, during and after the switch. It is off unless
   `policy.experimental_rollup` is set.

## Where it enforces

Removal is experimental.

| Runtime | Output | Verified against |
|---|---|---|
| OpenTelemetry Collector | `filter`, `logdedup`, `transform`, `signal_to_metrics`, `forward` config | contrib 0.161.0, full loop on Kubernetes |
| Vector | VRL `remap`, `route`, `reduce`, `log_to_metric` config | Vector 0.58.0, full loop on Kubernetes, every event compared |
| Fluent Bit | `modify`, `grep`, `lua`, `log_to_metrics` config | Fluent Bit 5.1.2, full loop on Kubernetes, every record compared |
| Telemetry Policy | policy file for policy-go based runtimes | policy-go 1.12.1 with teroscan; no severity guard, emitted only with `-allow-no-severity-guard` |

The archive action, when chosen, sends a rule's lines to an archive destination you name in all three
runtimes instead of removing them. Every regular expression is rewritten for the target engine's dialect and checked against that engine
on thousands of generated strings, including Unicode traps. Sampling is deterministic: each runtime
keeps a line exactly when a SHA-256 of its text and timestamp falls under a threshold, so the kept
share is close to the percentage you set and every decision can be reproduced.

## Supported versions

These are the versions the test suites run against. Other versions may work; these are the ones
proven.

| Component | Version |
|---|---|
| Go (build) | 1.27.5 |
| Loki | 3.7.8 |
| Grafana | 13.2.2 |
| OpenTelemetry Collector contrib | 0.161.0 |
| Vector | 0.58.0 |
| Fluent Bit | 5.1.2 |
| OpenSearch and OpenSearch Dashboards (beta) | 3.8.0 |
| policy-go (Telemetry Policy) | 1.12.1, teroscan 1.10.3 |

## Use

The report only reads:

```sh
zeroreads analyze -c zeroreads.yaml -o out/          # report.md, report.json, rules.json
```

Removal is experimental. Deploy the shadow configuration first and let it run, with `zeroreads verify`
on a schedule, for a period that covers your normal weekly traffic and on-call usage. Shadow mode
removes nothing; it measures, per rule, exactly what enforcement would remove. Enforce only rules whose
shadow numbers and verify results you have looked at.

```sh
zeroreads emit -c zeroreads.yaml -rules out/rules.json -mode shadow  -o collector.yaml
# deploy the shadow config, run verify on a schedule, and read the numbers before going further
zeroreads emit -c zeroreads.yaml -rules out/rules.json -mode enforce -o collector.yaml
zeroreads rewrite -c zeroreads.yaml -rules out/rules.json -o rewrites/ -apply   # only for rollups
zeroreads verify -c zeroreads.yaml -rules out/rules.json -deployed collector.yaml
# exit code 3 when a rule is no longer safe or the deployed config is not the emitted one,
# 1 when some evidence could not be read and no rule is proven unsafe
```

`emit` refuses rules the configuration no longer allows: an action taken out of `policy.actions`, a
rule exempted since, a `-format` other than the configured `runtime`, or a pipeline with gaps the
policy does not acknowledge. Run analyze again after such a change.

Exit codes: 0 success; 1 error, or `verify` could not read some evidence and proved no rule unsafe, so
there is nothing to revert; 2 usage, including an argument left over after the flags, such as
`-apply false` written for `-apply=false`; 3 `verify` found a rule that is no longer safe or a
deployed configuration that differs from the emitted one; 4 `reconcile` found stored volume that does
not match the rules; 5 `rewrite` could not rewrite every object. `zeroreads version` prints the release
and the embedded drain version.

zeroreads sends nothing anywhere except to the Loki, Grafana and OpenSearch you configure: no
telemetry, no update checks.

Run `verify` on a schedule with the Helm chart in `charts/zeroreads`, or in CI with the GitHub Action in
this repository. When someone adds a dashboard or alert that reads removed lines, `verify` fails with
exit code 3, names the reader and where it is stored, and prints the rules that remain safe: emit and
deploy those to revert. An outage reverts nothing: when Loki, Grafana, OpenSearch or one of their
objects cannot be read and no rule is proven unsafe, `verify` exits 1. Its reasons and drift leave out
log lines and query text, because CI logs and step summaries can be public; set
`output.show_text: true` to print them. The rules it prints with `-o -` still hold each rule's
template and pattern. It also reports drift: lines of a
rule's template that the rule no longer covers. Those pass through untouched, so drift never fails
`verify`; it means the template is worth re-analysing.

Run the Action on pushes and on a schedule, not on pull requests with your credentials: the Action
reads `zeroreads.yaml` from the checkout, and a pull request can change where it sends them.

See [docs/configuration.md](docs/configuration.md) for every setting,
[docs/safety.md](docs/safety.md) for exactly what is guaranteed and what is not, and
[CHANGELOG.md](CHANGELOG.md) for what changed.

## Build

```sh
go build ./cmd/zeroreads
./scripts/check.sh            # formatting, vet, unit tests
./scripts/check-runtimes.sh   # dialect and runtime tests against real Vector, Fluent Bit and the Collector (docker)
./e2e/run.sh                  # on kind: Loki, Grafana, OpenSearch and Dashboards; the full loop through
                              # the Collector, Vector and Fluent Bit; rollups with rewrites; the Helm
                              # chart; a million-line scale run; a Grafana with thousands of dashboards
E2E_CORPUS=1 ./e2e/run.sh     # also measures the public Loki dashboard corpus (downloaded, not stored)
./e2e/demo/run.sh             # after e2e/run.sh: the OpenTelemetry demo as a realistic workload
```

## Verify a release

Each release's checksums and image are signed keylessly by the release workflow at the release's tag.
With cosign:

```sh
V=0.1.2
ID=https://github.com/Bisman-Singh/zeroreads/.github/workflows/release.yml@refs/tags/v$V
ISSUER=https://token.actions.githubusercontent.com
cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" checksums.txt
sha256sum -c checksums.txt --ignore-missing
cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" ghcr.io/bisman-singh/zeroreads:$V
```

The archives also hold `THIRD_PARTY_LICENSES`, and rebuilding a commit gives the same archive bytes. To
run exactly the verified image, set `image.digest` in the Helm chart,
and in a workflow use the image by digest (`uses: docker://ghcr.io/bisman-singh/zeroreads@sha256:...`
with the `verify` arguments) instead of the Action's tag.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
