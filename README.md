# zeroreads

zeroreads finds the lines in your Loki that no logged query, alert, dashboard or stored query reads. It
counts their lines and bytes. At your prices, it says what the lines its rules could remove cost a month.
It shows the evidence behind every answer.

The report only reads. zeroreads can also write OpenTelemetry Collector, Vector or Fluent Bit configuration
that removes, shrinks or archives those lines. **Removing lines is experimental.** It stays experimental
until a real cluster outside this project has run it. None has yet.

## Limits

- zeroreads needs the config of an OpenTelemetry Collector, Vector or Fluent Bit pipeline, even for the
  report. Promtail and Alloy are not supported.
- zeroreads sees only the Loki, Grafana and OpenSearch you connect, and only the window you set. Saved
  queries in Grafana Enterprise and Cloud are not read, nor are searches Logs Drilldown saves in a browser.
- Only templates with at least 20 sampled lines get a verdict. The report lists the others.
- A line nobody read may still matter in an incident. Only the archive action keeps it.
- Expect few rules at first. One broad query in the window, such as `{namespace="prod"}` in Explore,
  counts as reading every line it selects.
- JSON logs rarely qualify.
- A rule over dated lines stops matching once the date has passed. The totals and `emit` leave out the
  rules whose date zeroreads recognises. It does not recognise every form, so check large rules for one.

## What it is

- Open source. It runs on your infrastructure and sends nothing anywhere except to the Loki, Grafana and
  OpenSearch you configure. It has no telemetry and no update checks.
- Default deny. Whatever it cannot model is widened to read more, never less. A query that does not
  parse reads everything. Missing evidence blocks every rule until you fix it or acknowledge it.

```sh
go install github.com/Bisman-Singh/zeroreads/cmd/zeroreads@v0.1.3
```

Start with [docs/quickstart.md](docs/quickstart.md). It goes from nothing to a first report, and says
what to do when every rule is blocked.

## What has been measured

Every number in this section except the demo's comes from one run of this repository's test suites on the
code of 0.1.3, on a laptop, against the real engines under
[Supported versions](#supported-versions). The split of the 9,114 was recounted with the same generators.
Timings change with the machine and its load.

- **"Nobody reads this" was never wrong in 9,114 tests.** 4,400 generated queries gave 9,114 query and rule
  pairs that zeroreads called unread. For 6,233 of them the stream selector alone decides it, such as a
  query on another service. The other 2,881 depend on line filters. The queries were random, fuzzed from
  rules inferred over generated logs, or built to hit hard patterns. The tests ran each query on Loki, and
  none returned a line of its rule. OpenSearch confirmed another 144 answers.
- **Over-blocking is common.** zeroreads said "this query reads the rule" 7,084 times. 2,717 of those
  answers, 38%, were exact. The other 4,367 were assumed, because part of the query is not modelled. For
  3,320 of the assumed ones, 76%, Loki returned none of the rule's stored lines. Such a reader can block
  a rule that is safe. The report names each assumption.
- **Exact answers hold.** 388 of the 2,717 exact answers were checked on Loki, and all 388 were right.
- **Real dashboards are mostly assumed readers.** 374 public Loki dashboards were downloaded and 371
  imported. They hold 2,517 Loki queries, and 2,280 of them, 90.6%, parse. With the default scope label
  `service_name`, 36 of those 2,280, 1.6%, are exact. With the scope label set to whatever label each
  query selects by, 29.7% are. No single install can do that for every query. 51.0% pick their streams
  with a template variable, which counts as reading every service it could name.
- **A demo app.** The OpenTelemetry demo ran on a local kind cluster with one dashboard, one alert and
  three ad-hoc queries written for it. 29 of 46 rules acted. In a 15-minute shadow window their lines were
  42.7% of the stored lines and 23.8% of the bytes. 82% of those lines came from Kafka and the demo's own
  Collector, and 58% were the Collector's one-word `Traces` and `Metrics` lines. While enforcing, none of
  them was stored. The evidence window was 10 minutes, and both Grafana gaps were acknowledged. This shows
  the loop works. It is not a savings estimate. The run predates 0.1.0. Its report is in
  [docs/demo-report.md](docs/demo-report.md).
- **Scale.** 999,999 log lines, 12 rules and 300,000 executions of 20,000 distinct queries took 3m27s at a
  68 MB peak. All but one query named a service without logs, so this measures reading the query log, not
  hard decisions. A Grafana with 5,000 dashboards took 3m45s at 373 MB. 1,000,000 OpenSearch audit entries
  of two distinct searches took 50s to read.
- **Removal matches the prediction.** The tests compared every record that the real Collector, Vector and
  Fluent Bit delivered with what zeroreads predicted, in shadow and enforce, archive included.

## Common questions

**A line nobody reads today may be needed in an incident.** True, and nothing removes that risk. So drop
is off by default. The default actions are aggregate, which leaves a counter, dedupe, which leaves one
line with a count, and sample, which leaves a share of the lines. The archive action moves lines to
storage you choose and keeps every one. `verify` finds a new reader after the fact. It does not bring
removed lines back.

**Why not sample everything, or move logs to a cheaper tier?** Sampling everything also cuts the lines
your alerts and dashboards read. A cheaper tier still stores lines nobody reads. zeroreads acts only on
templates that no known query, alert or dashboard reads. The experimental rollup, off by default, is the
one exception. You can use both: tiers and retention for what is read, zeroreads for what is not.

**Some logs must be kept by law or contract.** zeroreads does not know your obligations. List rule IDs or
template patterns in `policy.exempt` and they never get an action. Drop is off unless you add it to
`policy.actions`. The archive action keeps every line outside Loki.

**What about JSON logs?** They rarely qualify. A line filter on a JSON line can match any field, so a
filtered query on a structured service counts as reading every line of it. Plain-text logs gain the most.

**Why not fix the logging at the source?** Do that where you can. The report names the service, the
template and its volume, which is what a team needs to delete a log statement. Some volume comes from
software you do not write.

**Will it lower the bill?** Shadow mode measures the lines each rule would remove, and the bytes where the
runtime can count them. The report's monthly cost is 30 times the daily volume of the window it sampled,
24 hours by default. Measured bytes are not billed bytes. Compare with your log service's own usage
meters before and after enforcing.

**What does zeroreads itself cost?** Loki's own logs must be collected, and Loki logs every query zeroreads
sends. Each `analyze` and `verify` run sends several queries per rule, and Loki writes the rule's pattern
into each log line. In local tests of earlier builds, one `verify` over 6 rules made Loki write about 1,000
log lines, 0.8 MB. Over 17 rules it was about 3,200 lines, 6.3 MB. Both used a 5-minute evidence window, and
a longer one was not measured. The chart runs `verify` every hour by default. By calculation, 17 rules would
then add about 150 MB a day, which can be more than they remove. Schedule it only as often as you need. The
query-log lines among them are zeroreads' evidence, so no rule removes those. What the rules cost inside
the Collector, Vector or Fluent Bit has not been measured.

**How long does a run take?** Longer the busier your query log is. On a laptop with a local Loki 3.7.8,
`verify` without drift took about 3 minutes. The log held about 47,000 lines of other queries in 30 days,
and the lines of hourly runs. With about 317,000 lines it did not finish within the default
`evaluation.deadline` of 10 minutes. Then set a longer one. With the Helm chart also raise
`activeDeadlineSeconds`, which is 900 by default. Or shorten `evidence.window`, which then says less.

**How does it see ad-hoc queries?** Through Loki's query log. With its default settings, Loki 3.7.8 logs
range and instant queries at info level, from Explore, dashboards or the API. There is one rare exception,
in [docs/safety.md](docs/safety.md). Loki's own logs must be collected into a Loki that zeroreads can
query. A query you run yourself is a reader like any other. zeroreads does not see queries from before the
evidence window or against a Loki it does not read. [docs/safety.md](docs/safety.md) lists every guarantee
and limit.

## How it decides

1. **Templates.** It samples your logs from Loki and groups them into templates with the Drain
   algorithm. It uses the OpenTelemetry Collector's own drain processor code.
2. **An exact pattern per rule.** Fixed words stay fixed. A variable part is limited to the values seen when
   they are few, and otherwise to their kind of characters and their lengths, such as `[0-9]{1,2}`. So a
   rule can match a value that was not in the sample. Every check runs against that same pattern, and a
   rule removes only lines that match it.
3. **Usage evidence.** It reads everything it can find that reads those lines:
   - Loki's query log, with live tails and Logs Drilldown pattern requests. A marker proves each is
     logged. A stretch without a line longer than `evidence.max_silence`, 6 hours by default, is a gap.
   - Loki ruler alerts and recording rules.
   - Grafana dashboards, library panels, annotations, alert and recording rules, correlations, and Explore
     and Logs Drilldown short links, in every organisation the credentials can list. It also reads links to
     Explore and Logs Drilldown stored in those objects and in datasource settings. A tracing datasource
     that opens logs from a trace is a reader or a gap. Listing short links needs the Admin role. A user's
     login also reads that user's Explore history, and nobody else's. A service account token reads no
     history and sees only its own organisation.
   - OpenSearch, in beta, when the pipeline also ships there. It reads the security audit log, alerting
     monitors, and Dashboards saved searches and visualizations in every tenant.
4. **A decision per query.** For every query it decides whether the query can select a line the rule
   would remove, and shows a sample line when it can. A request that reads only the index, such as
   labels or volume, reads no line. Neither does a query that selects no stream.
5. **Every destination.** It follows the pipeline from the enforcement point to every exporter. A removal
   counts only if each one is the analysed Loki, a connected OpenSearch or explicitly exempted. Nothing
   after the enforcement point may change the lines.
6. **The least lossy action.** The order is aggregate, then dedupe, then sample. You set it in
   `policy.actions`, and you can put archive first when you have an archive.
7. **Warnings and errors are kept.** A rule gets no action when its pattern could match an error-like word
   or a level of warning or above. That covers short forms such as WRN, prefixes such as klog's
   `W1221 10:02:11`, coloured levels, exception names such as `NullPointerException`, panics and crashes.
   Numeric levels of 0 to 4, 40 to 99 and 300 or more count too. 5 to 39 do not, so Python's levelno 30 is
   not recognised. Nor do 100 to 299, which are debug and info for Monolog and Google Cloud, and notice for
   Monolog. Loki counts the rule's lines by level over the discovery window, 24 hours by default, so one
   error in it blocks the rule. An older one does not. Loki cannot tell the level of every line. A line that
   names no level, exception or crash, such as a bare stack frame, is judged only by its readers.
8. **A runtime guard checks again.** The Collector, Vector and Fluent Bit rules never measure or remove a
   record whose level field says warning or worse, whose `error`, `err` or `exception` field holds an
   error, or whose text names such a level in its first 64 characters. A coloured level, an exception name,
   a crash and a JSON body's severe level, as a number or a single letter, count anywhere in the text.
   Telemetry Policy output cannot carry the guard, so it needs `-allow-no-severity-guard`.
   [docs/safety.md](docs/safety.md) has the details for each runtime.
9. **Rollup, experimental.** Some rules are read only by stored queries that count their lines. Such lines
   can become one record per interval that carries the count, and the queries are rewritten to return the
   same numbers. It is off unless `policy.experimental_rollup` is set.

## Where it enforces

Removing lines is experimental.

| Runtime | Output | Verified against |
|---|---|---|
| OpenTelemetry Collector | `filter`, `logdedup`, `transform`, `signal_to_metrics`, `forward` config | contrib 0.161.0, full loop on a local kind cluster |
| Vector | VRL `remap`, `route`, `reduce`, `log_to_metric` config | Vector 0.58.0, full loop on a local kind cluster, every event compared |
| Fluent Bit | `modify`, `grep`, `lua`, `log_to_metrics` config | Fluent Bit 5.1.2, full loop on a local kind cluster, every record compared |
| Telemetry Policy | policy file for policy-go based runtimes | policy-go 1.12.1 with teroscan; no severity guard, emitted only with `-allow-no-severity-guard` |

Every regular expression is rewritten for the target engine. The test suite checks the rewriting on each
real engine with generated strings, Unicode traps included. Sampling is reproducible. A runtime keeps a
line when a SHA-256 of its text and timestamp falls under a threshold, so the kept share is close to the
percentage you set.

## Supported versions

The test suites run against these versions. Others may work, but they are not tested.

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

Everything after this serves removal, which is experimental. Deploy the shadow configuration first. It
removes nothing and measures what each rule would remove. Let it run for a period that covers your normal
week and on-call use, with `verify` on a schedule. Enforce only rules whose shadow numbers and `verify`
results you have looked at.

```sh
zeroreads emit -c zeroreads.yaml -rules out/rules.json -mode shadow -o collector-shadow.yaml
# deploy collector-shadow.yaml, run verify on a schedule, and read the numbers before going further
zeroreads emit -c zeroreads.yaml -rules out/rules.json -mode enforce -o collector-enforce.yaml
zeroreads verify -c zeroreads.yaml -rules out/rules.json -deployed collector-enforce.yaml
```

With rollups, run `zeroreads rewrite -c zeroreads.yaml -rules out/rules.json -o rewrites/ -apply` before
or with enforcing.

`emit` adds the rules to your pipeline config and writes the result to a new file. No command writes over
a file it reads. An output that is your zeroreads config, the rules file, a file in `config_files` or a
`ca_file` is refused.

`emit` also refuses rules that no longer fit the configuration:

- an action taken out of `policy.actions`, or a rule exempted since
- a rule whose lines are error-like under the error pattern in force
- a `-format` other than the configured `runtime`
- a pipeline with gaps the policy does not acknowledge
- for the Collector and Telemetry Policy, a scope that changes only one of `scope.loki_label` and
  `scope.otel_attribute` from its default
- rules made for another label or attribute than the configuration names

`emit` names each rule with a fixed date that it leaves out, unless you pass `-include-dated`. It warns
when the rules are older than the evidence window. When no rule is left, it says so, and the output is your
pipeline config as you gave it.

### verify

Run `verify` on a schedule with the [Helm chart](charts/zeroreads/README.md),
`oci://ghcr.io/bisman-singh/charts/zeroreads`, or in CI with the GitHub Action in this repository. The Action
takes the config and the rules file. To check a deployed pipeline config too, run the command with
`-deployed`.

- **A rule is no longer safe.** It gained a reader, its lines can be error-like, or missing evidence can
  hide a reader. `verify` exits 3. It gives the reasons, and names the rules to stop enforcing and the
  other rules to deploy. The Action's log says the same. So does the step summary where the image's user
  can write it, which it cannot on GitHub's hosted runners. Rules are named by ID, and `-o FILE` writes the
  other rules as a rules file for `emit`. When only gaps fail the rules, the last line says that no reader
  was found. Fix or acknowledge the gaps and run `verify` again before you revert anything.
- **The deployed config is not what `emit` writes.** `verify` exits 3, but asks for no revert. Emit and
  deploy again. If someone changed the config by hand, that change is lost.
- **Something could not be read.** `verify` exits 1 and reverts nothing. A reader in the evidence it could
  not read stays unknown until it can be read. Exit 1 also covers drift that could not be measured, a run
  that ran out of `evaluation.deadline` before it found a reader, and a run that was stopped.
- **Drift.** Lines of a rule's template that the rule no longer covers pass through untouched. `verify`
  reports them, and drift never fails it.

`verify` leaves log lines and query text out of its output, because CI logs can be public. Set
`output.show_text: true` to print them. `-o -` then prints the other rules as a rules file.

Run the Action on pushes and on a schedule, not on pull requests with your credentials. It reads
`zeroreads.yaml` from the checkout, and a pull request can change where it sends them.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | an error, or `verify` could not check everything and proved no rule unsafe |
| 2 | wrong usage, including an argument left over after the flags, such as `-apply false` written for `-apply=false` |
| 3 | `verify` found a rule that is no longer safe, or a deployed config that is not the emitted one |
| 4 | `reconcile` found stored volume that does not match the rules |
| 5 | `rewrite` could not rewrite every object |

[docs/configuration.md](docs/configuration.md) covers every setting, [docs/safety.md](docs/safety.md)
every guarantee and limit, and [CHANGELOG.md](CHANGELOG.md) what changed and how to upgrade.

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

[CONTRIBUTING.md](CONTRIBUTING.md) says how to report a problem or send a change.

## Verify a release

The release workflow signs each release's checksums and image keylessly at the release's tag. Download
`checksums.txt`, `checksums.txt.sig`, `checksums.txt.pem` and the archive for your platform from the
release page into one directory. Then, with cosign:

```sh
V=0.1.3
ID=https://github.com/Bisman-Singh/zeroreads/.github/workflows/release.yml@refs/tags/v$V
ISSUER=https://token.actions.githubusercontent.com
cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" checksums.txt
sha256sum -c checksums.txt --ignore-missing
cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" ghcr.io/bisman-singh/zeroreads:$V
```

The archives also hold `THIRD_PARTY_LICENSES`. To run exactly the verified image, set `image.digest` in
the Helm chart. In a workflow, use the image by digest instead of the Action's tag:
`uses: docker://ghcr.io/bisman-singh/zeroreads@sha256:...` with the `verify` arguments. Change a pinned
digest whenever you upgrade.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
