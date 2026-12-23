# What zeroreads guarantees, and what it does not

The report only reads. Removing lines is experimental until a real cluster outside this project has run
it. The guarantees below are what the code is built to hold and what its tests check.

## Guarantees

**A rule removes only its own lines.** Every rule carries an exact, anchored pattern inferred from the
lines it was built from, scoped to one service. Enforcement matches that pattern and that service, and
nothing else. Lines of the same template that fall outside the pattern pass through untouched.

**No two rules overlap.** Before any configuration is written, every pair of rules in the same scope is
proven disjoint with an automaton intersection. analyze lets only one of two overlapping rules act, and
`emit` checks every pair again and refuses otherwise.

**A rule acts only when nothing known reads its lines.** Every query from every connected source is
checked against the rule's pattern. The check models Loki's real matching behaviour, including its
case-insensitive shortcut and its rewriting of regular expressions. Whatever cannot be modelled
exactly is treated as reading more, never less:

- a query that does not parse reads and counts every line
- a template variable reads every line it could stand for: in a filter or matcher value, as a
  matcher's label name or as whole matchers (which only narrow), as a grouping label, and as a whole
  pipeline stage, after which no line filter is trusted to exclude anything
- label filters and parsers never narrow what a query reads, and a filter after `line_format`,
  `decolorize` or `unpack` (which replace the line) is not used to exclude anything
- pattern (`|>`) and `ip()` filters, and case-insensitive negative regex filters, are ignored
- a regex filter that Loki turns into substring filters is ignored unless both mean the same. Loki 3.7.8
  rewrites some regexes into something else: `!~ "GET.*(healthz|readyz)"` keeps health checks. Two forms
  keep their meaning and are modelled: one literal, alone or between `.*`, and an alternation of plain
  literals
- a line filter on a structured (JSON) record reads every line of that service

OpenSearch requests and stored queries are modelled per service, more coarsely. A request reads every
line of a service unless its target indices provably cannot hold that service's documents (after
resolving aliases, data streams and wildcards against the cluster), or its DSL query provably selects
other services through an exact `term` or `terms` filter on the service field (in `filter`, `must`,
`constant_score`, or a `must_not` naming the service). That filter is only trusted after the cluster
confirms the field is a plain `keyword` everywhere in scope, with no normalizer, no document missing
it and no document holding several values. SQL, PPL, Lucene query strings, KQL, `_msearch` and every
unknown endpoint read everything. A request denied after authentication still counts as a read,
because the REST audit entry is written before the denial. A request naming an index or alias the
cluster no longer has reads every line too: it may have been an alias over the service's indices when
it ran.

The query log also shows live tails and the pattern requests Grafana Logs Drilldown sends. Loki logs these
on other lines and under other settings, so each is proven visible with its own marker or reported as a
gap. Label, series, stats and volume requests read only the index and are not readers. A rule that would
empty a stream is blocked instead. A query that selects no stream, such as a Grafana datasource health
check, reads no line.

Query-log lines from every Loki component count. Queriers log time-split copies of a frontend query, and
each side of a binary operation separately. A copy counts as part of the frontend query it came from. So
does one side of an operation, when it was logged within two minutes of the frontend query and reads
nothing that query does not. Any other is a reader of its own. When the ruler is read, its current rules
are the readers, and its past executions of rules changed or deleted since no longer count.

zeroreads tags its own queries with `X-Query-Tags: Source=zeroreads`, and Loki 3.7.8 logs the tag's value
as sent. Only a line with exactly `source=zeroreads` and no other source is zeroreads' own. A client that
sends `Source=ZeroReads` is a reader. A client's tags never replace what Loki itself wrote on the line.

zeroreads has Loki leave out the lines of its own queries, so it does not download what earlier runs left. A
line is left out only when all of it has the form Loki gives a query that zeroreads sends. Lines that only
repeat a query, such as `executing query`, are left out too, since the query has a line of its own. Every
other line of the query log is read, and past Loki's results cache, which can lack lines that arrived late.

A line with zeroreads' tag and a query zeroreads never sends came from another client, and is the
`querylog-tag-reused` gap. Some reads stay hidden: those of a client that sends exactly `Source=zeroreads`
on a query that selects by one label with `=`, or that reads the query log with zeroreads' own line filter.

The query-log lines zeroreads reads its evidence from count as read by zeroreads. No rule may remove them,
since they are the record of every read.

Grafana datasource UIDs are matched per organisation: a datasource whose URL is exactly `loki.url`
counts in its own organisation, and the UIDs listed in `datasources` count in every one.

Sometimes the credentials cannot see a datasource and its type is not given. One rule then holds for every
place Grafana stores a query:

- LogQL that selects streams counts as reading the analysed Loki
- a query that does not parse as LogQL but may still run on Loki is a gap for that object
- PromQL and other text read no Loki

A classic annotation without a datasource runs on the organisation's default one. A Logs Drilldown short
link reads every line of the streams its equality stream filters select. Its other filters are left out,
which can only widen what it reads. A link without such a filter is a gap for that link.

When a query can read a rule's lines, the report shows a sample line it would read. That line is
re-checked with the real regular expression engine before it is shown.

**Every reader is exact or says what it assumed.** A reader is exact when every part of the query was
modelled. The line shown is then a line the query would return. The e2e suite checks this on a part of the
exact answers: it stores the line in Loki and runs the query. Any other reader names the assumptions behind it:

- a label filter, or a filter after `line_format`
- a template variable
- a selector without the scope label
- a pattern or `ip()` filter
- a case-insensitive filter, modelled as both of Loki's readings
- a regex Loki turns into substring filters
- a selection whose regexes compile to more than 10,000 instructions, or hold more than about 100 classes as
  wide as `[^,]`
- a query that does not parse, or was not decided in time
- an OpenSearch request, which is decided per service

Each assumption only widens what the query reads. An assumed reader can block a rule that is in fact safe,
never the reverse. The report counts exact and assumed readers and names the assumptions. Setting
`scope.loki_label` to the label your dashboards select by removes one of the common ones. For a report that
is all. Before you emit Collector rules or Telemetry Policies, also set `scope.otel_attribute` to the
resource attribute Loki stores as that label. zeroreads judges readers by the label, and those rules remove
lines by the attribute, so the two must name the same thing.

**Missing evidence blocks everything.** Every rule is blocked until each gap is fixed or acknowledged in
`policy.acknowledge`. These are gaps:

- the query log is not enabled, not proven live, or does not cover the evidence window
- it has a stretch without any line longer than `evidence.max_silence`, 6 hours by default
- a source cannot be read
- a destination after the enforcement point has no evidence
- a step after the enforcement point can change the lines, or turns them into metrics
- a tracing datasource opens the logs of whichever service a span names

A silence is counted from the lines whose own `caller`, `msg` and `path` make them a query, a tail or a
pattern request. zeroreads' own lines count too, since they show the log was written and collected. A line
that only quotes a query in its text does not count. Loki writes these three before any text or tag of a
client, so the first of each in the line is the one that counts. Stream labels and structured metadata with
the same names are not looked at.

To find a silence, Loki counts these lines in steps of half of `evidence.max_silence`, and of 24 hours at
most. So the Loki that stores the query log must answer range count queries. zeroreads then reads the line on
each side of an empty stretch to time it exactly. A silence that runs to the end of the window is a gap too.
The stretch before the first line is the `querylog-window` gap.

**A rollup keeps every counting reader's numbers (experimental).** Rollup is refused unless
`policy.experimental_rollup` is set. A rule may roll up only when each of its readers
is a stored `sum [by (stream labels)] (count_over_time|rate(...))` whose line filters provably keep
every line of the rule, in a Grafana dashboard, library panel or alert rule, or a Loki ruler group.
Each is rewritten as the original minus the rule's lines, plus the rollup records' counts, plus any
of the rule's lines still stored, and the rewritten query is analysed again: it must not read the
rule's lines except through that last compensating term. The first term also excludes every rollup
record (`| zeroreads_rule=""`), because a record's marker text can pass the original filters
(`!= "/healthz"` does). An executed query counts only when it is the same query as one of those stored
queries, compared in a canonical form that ignores formatting and time-split offsets. Anything else
that reads the lines keeps blocking, and so does any other query that could select the rollup records
themselves (`!~ "DEBUG"` would count them once they appear); `verify` checks both again after
enforcing. Rollup
records carry the stream's labels but not the lines' structured metadata, so grouping by structured
metadata is not rewritten. A rollup record's timestamp is when its interval flushes, so a count over
a window can shift by up to one interval at the window's edges.

**No stream disappears.** A rule that would remove every line of some stream in the window is
blocked, because the stream would vanish from label, series and volume results. Dedupe and rollup
always leave a record, so they are not affected.

**Warnings and errors are kept, except in Telemetry Policy output.** A rule gets no action when any of
these holds:

- Its pattern can contain an error-like word or a level of warning or above. The default pattern knows level
  words and short forms such as WRN, FTL, EROR and DPANIC, coloured levels, prefixes such as klog's
  `W1221 10:02:11`, `[E]` and `<3>`, exception and error class names such as `NullPointerException` or
  `TypeError`, uncaught exceptions, tracebacks, Rust and Go panics, crashes and
  out-of-memory kills. A `policy.error_pattern` replaces it.
- A sampled line has a level of warning or above, in Loki's labels, structured metadata or record fields.
- A sampled record has a value in its `error`, `err`, `exception`, `exception.type` or `exception.message`
  field. Values such as null, false, 0 or an empty string are no error.
- Loki holds a line of the rule at a level of warning or above in the discovery window. All its lines there
  are counted, 24 hours by default, so one error blocks the rule even when no sampled line shows it. An
  older error does not. Loki cannot tell the level of every line. Where `detected_level` is missing or
  unknown, only the text, the sampled fields and the runtime guard protect it.

Every Collector, Vector and Fluent Bit rule also carries a runtime guard, whatever the analysis saw. A
record never matches a rule, so it is neither measured as removable nor removed, when:

- a level field says warning or worse, or `severity_number` is WARN or above
- one of the error fields above holds an error. On Fluent Bit an error field counts when it is text or an
  object with a message. A number or `true` there does not stop the rule, though the analysis counts it when
  it samples one
- its text has a level in the first 64 characters, or a coloured level, an exception name, a crash or a JSON
  body's severe level, as a number or a single letter, anywhere

The guard reads the text the rule matches. It does not stop at timeout, refused or deadline exceeded without
a level. The analysis does. The level fields are listed under `scope.severity_keys` in
[configuration.md](configuration.md) and are always checked. Fields you configure are added to them, so no
configuration can switch the guard off. Their names are case sensitive. Each check is tested against the
real engine.

Numeric levels count in both checks: 0 to 4, as syslog and GELF write warning and above, 40 to 99, as pino
and bunyan do, and 300 or more, as Monolog and Google Cloud do. They count in a level field, and anywhere in
the line as a JSON body's `level`, `lvl`, `severity`, `loglevel`, `log.level` or journald's `PRIORITY`. The
letters W, E and F count there too, and in MongoDB's `s`. 5 to 39 do not count, so Python's levelno 30 is not
recognised. 100 to 299 do not count either. They are debug and info for Monolog and Google Cloud, and notice
for Monolog. Google Cloud's notice is 300, so it counts as a warning. OpenTelemetry's `severityNumber` inside
a JSON line does not count, since its numbers mean something else. A level word such as `ERROR` in that line
counts as in any other line.

A line that names no level, exception or crash is judged only by its readers. A bare stack frame such as
`at com.example.Charge.run(Charge.java:42)` is one. If nobody reads it, a rule can remove it while the
exception's own line stays. Join multi-line entries in your shipper to keep a stack trace in one piece.

Telemetry Policy files cannot carry the guard. `emit -format policy` refuses unless
`-allow-no-severity-guard` is passed, and those files rely on the analysis-time check alone.

**Measure before removing.** Shadow mode adds only measurement: per rule, the lines (and, where the
runtime can count them, bytes) that enforcement would remove. In the Collector, measurement runs after
every processor that follows the enforcement point, on exactly the records enforcement acts on, so the
shadow numbers are what enforce removes. Enforce mode keeps measuring.

**Emit checks the configuration again.** For every format, `emit` refuses rules the configuration given
with `-c` no longer allows: an action taken out of `policy.actions`, a rule exempted since, or a rule whose
lines can be error-like under the error pattern in force. For a runtime it also refuses a `-format` other
than the configured `runtime`, whose destinations were never checked, and a pipeline that now has gaps the
policy does not acknowledge. It refuses rules made for another scope label or attribute too, and a scope
that changes only one of the two from its default where rules remove lines by the attribute. Rules with a
fixed date are left out unless `-include-dated` is passed.

**Removal is exact and reproducible.** Every runtime's output is checked against that runtime's real
engine: every event or record delivered, removed, sampled or collapsed is compared with the
prediction. Sampling keeps a line exactly when the SHA-256 of its text and timestamp falls below a
threshold, so the decision for any line can be recomputed. A Collector record without a timestamp is
keyed by its observed time, which is the time Loki stores for it.

**New readers are caught.** `verify` reads every source again. It exits 3, and names the rules to stop
enforcing and the other rules to deploy, when:

- a rule gains a reader
- a rule's lines can be error-like under the error pattern in force
- evidence is missing in a way that can hide a reader, such as query-log lines that do not parse, an
  unmapped datasource, a silence in the query log or a pipeline gap
- the drain version, masking rules, seed templates, scope label or scope attribute differ from the ones the
  rules were made under

Given `-deployed`, a deployed pipeline config that is not exactly what `emit` produces also fails with exit
code 3. That is no reason to revert a rule. Emitting and deploying again settles it. A change someone made
by hand is lost then.

A source, or one object in it, that cannot be read at all is an outage. It proves no rule unsafe, and
reverting on it would send every removed line back. So `verify` says what it could not check, exits 1 and
reverts nothing. A reader in that source stays unknown until it can be read. A rule proven unsafe in the
same run still fails with exit code 3, and only that rule is reverted.

analyze stops deciding at `evaluation.deadline`, and then counts the undecided queries as readers. Its
deadline does not cover discovery or reading the evidence.

`verify` counts the deadline from its start. It stops reading evidence at four fifths of it, and stops
deciding at its end. Evidence it had no time to read is a failed check, exit code 1, whether or not you
acknowledged the gap. So is a query it did not decide. A reader it found in time still fails its rule with
exit code 3. The query log is read beside the other sources, and stored queries, such as those in Grafana and
the ruler, are decided before logged ones. So a slow query log does not hide a dashboard that reads a rule's
lines. Drift is measured last.

## Limits

- **Evidence covers what is connected and what happened in the window.** A query run before the
  window or against a backend that is not analysed is not seen, and neither is a query stored in a
  Grafana that is not configured unless it ran in the window. Grafana only exposes the query history
  of the user the credentials belong to.
- **A line nobody reads today may matter in a future incident.** Severity floors and the preference for
  aggregation over dropping reduce this. Nothing removes it.
- **`verify` catches a new reader after the fact; it does not bring lines back.** If someone searches
  for removed lines during an incident, the next `verify` fails and names the rules to revert, but the
  lines removed before the revert are not in Loki. Aggregate, dedupe and rollup keep counts, not the
  lines themselves. Only the archive action keeps every line, in the archive you name.
- **Structured records rarely qualify.** Because a line filter on a JSON line can match any field,
  most queries against structured services count as reading every line.
- **Only the scope label can exclude a stream.** A query matching other labels (namespace, pod) is
  assumed to read the rule's service.
- **Drain has accuracy limits** on lines with many variable parts. Such templates get no rule or a
  narrow one.
- **A rule over dated lines goes stale.** A rule's pattern keeps the date its sampled lines carried, such
  as a klog prefix or an ISO timestamp, so it stops matching once that date has passed. When the report
  recognises the date, it names it and leaves the rule out of the daily and monthly figures. `emit` leaves
  it out unless `-include-dated` is passed. A rule with rewrites is still emitted, so its rewritten queries
  keep their numbers. Lines with a later date pass through untouched. Some forms are not recognised, so
  check large rules for a date. Among them are:
  - two-digit years such as `26/12/22`, and dates without a year or a day such as `22/12` and `2026-12`
  - epoch times in microseconds or nanoseconds, and week dates such as `2026W52`
  - `2026.12.22` or `20261222` as a plain word in a line, and `20261222081422`
  - hourly and monthly names such as `logs-2026.12.22.08` and `logs-2026.12`
  - a date with dots in a path, such as `/2026.12.22/`
  - month names in other languages

  With a discovery window longer than a week, an index name with an older date, such as `logs-2026.12.12`,
  may not be marked either. From 16 days on, nor may a rule that holds many dates.
- **analyze sees only what is still stored.** Lines an enforced rule removes are not in Loki, so a new
  analysis cannot find that rule again. Keep the `rules.json` you enforce.
- **Some stored queries cannot be seen.** Saved queries in Grafana Enterprise and Cloud, and searches Logs
  Drilldown saves in a browser, are not read and raise no gap. Grafana folders the credentials cannot see
  raise none either. The query log holds only the queries that ran inside the window.
- **The query log has blind spots.** The marker proves that one Loki replica logs its queries. Others may not.
  Loki writes no query line for some malformed `X-Query-Tags` headers, so such a client's queries are not
  seen.
- **Loki can leave lines out of a very busy query log.** When Loki splits a query into shards, its answer can
  lack lines, and zeroreads cannot see that. A reader in those lines is then missed. By Loki's default
  settings it splits when the selected streams hold more than about 600 MB in an hour. The settings are
  `tsdb_max_bytes_per_shard` and `split_queries_by_interval`. This was not tested at that size. A narrower
  `evidence.query_log.selector` makes it less likely.
- **Lines that arrive late can be missing for a while.** Loki may return them to nobody until it has stored
  them. A later run finds them. When Loki counts such lines next to a silence but does not return them,
  `verify` exits 1 and says so.
- **A measurement that times out skips its template.** The template gets no rule and is listed with the
  reason. Three timeouts in a row end the run.
- **Very large patterns are not decided.** A template whose pattern compiles to more than 100,000
  instructions gets no rule. It is listed with the reason.
- **zeroreads fills Loki's own log.** Loki logs every query zeroreads sends, with the rule's pattern in it.
  The query log therefore grows with the number of rules and with every run. Loki still looks through the
  lines of earlier runs, so a run takes longer as they add up. See the
  [README](../README.md#common-questions) for measured examples.
- **A template whose pattern Loki refuses gets no rule.** Every check of a rule queries Loki with its
  pattern, so such a template is listed with the reason and the others are analysed.
- **Reads keep to Loki's default limits.** A page starts at 500 lines and is then sized to about
  1 MiB from the lines read before it, at most 5,000 lines, Loki's default
  `max_entries_limit_per_query`. A page that times out or is refused for its size is asked again with
  half the lines; one that fails even at one line names `server.grpc_server_max_recv_msg_size`,
  `server.grpc_server_max_send_msg_size` and `limits_config.query_timeout`. A service with more
  streams than `limits_config.max_query_series`, 500 by default, has its removing rules blocked with
  the reason, since it cannot be checked that they leave every stream; other services are analysed
  as usual.
- **Fluent Bit has no built-in filter that collapses lines and keeps a count**, so dedupe is not offered
  there.
- **The Telemetry Policy format** can express only drop and sample on a plain body, and each policy is
  verified against policy-go with the teroscan engine only. It cannot express the severity guard
  (policy-go 1.12.1 treats a negated matcher on an absent field as no match, and the most restrictive
  policy wins), so `emit -format policy` refuses unless `-allow-no-severity-guard` is passed.
- **OpenSearch evidence is beta.** It is tested against OpenSearch and Dashboards 3.8.0 in kind, not yet
  across real clusters of other versions and layouts.
- **Measured bytes are not billed bytes.** Log services bill on their own encoding, and a money figure is
  only as right as the prices you give. Compare the measured removal with your service's own usage meters
  before and after enforcing. Structured metadata is not in the measured bytes, but Loki counts it as
  ingested. For logs that carry a lot of it, such as OTLP logs, the figure is lower than the meter.
- **OpenSearch evidence depends on the audit log.** The security plugin does not log successful requests by
  default, ignores `kibanaserver` by default, and keeps audit indices only as long as its retention allows.
  Each of these is a gap. So are:
  - `evidence.max_silence` or more, 6 hours by default, inside the window without a successful REST request,
    as `opensearch-audit-silent`
  - an answer from only some shards, or one that timed out
  - queries stored by notebooks, reporting, anomaly detection and observability, which are not read
  - saved queries, which can apply to any index pattern
  - trace-to-logs correlations, which open the logs of whichever service a trace names
  - shared Dashboards links that carry a query
  - searches from other clusters, which arrive over the transport layer and are not in the REST audit log

  OpenSearch keeps no alias history. A wildcard request that matched an alias removed since is judged
  against today's names.
- **rules.json is policy.** `emit`, `verify` and `rewrite -apply` act on what it says, and `rewrite
  -apply` writes the rewritten queries it holds with the credentials it is given. Review a change to it
  like a change to code.
- **Memory follows the largest answer.** One answer from Loki, Grafana or OpenSearch is read up to
  512 MiB, the size a single timestamp's page of Loki lines can reach, and reading one that large takes
  about twice that. The chart's 512Mi limit fits normal answers; raise it if a page that large is
  expected.
- **Other log services are not evidence sources:** only Loki and OpenSearch are read. A pipeline that
  also sends logs to another service reports it as a gap until it is exempted.
