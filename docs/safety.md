# What zeroreads guarantees, and what it does not

The report only reads. Removing lines is experimental until a real cluster outside this project has run
it. The guarantees below are what the code is built to hold and what its tests check.

## Guarantees

**A rule removes only its own lines.** Every rule carries an exact, anchored pattern inferred from the
lines it was built from, scoped to one service. Enforcement matches that pattern and that service, and
nothing else. Lines of the same template that fall outside the pattern pass through untouched.

**No two rules overlap.** Before any configuration is written, every pair of rules in the same scope
is proven disjoint with an automaton intersection. Output is refused otherwise.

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

zeroreads tags its own queries with `X-Query-Tags: Source=zeroreads`, and Loki 3.7.8 logs the tag's value as
sent. Only a line with exactly `source=zeroreads` is zeroreads' own. A client that sends `Source=ZeroReads`
is a reader.

zeroreads reads its own lines apart from the others. One with a query zeroreads never sends came from
another client, and is the `querylog-tag-reused` gap. Some reads stay hidden: those of a client that sends
exactly `Source=zeroreads` on a query that selects by one label with `=`, or that reads the query log with
zeroreads' own line filter.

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
modelled. The line shown is then a line the query would return. The e2e suite stores such lines in Loki and
checks that the query returns them. Any other reader names the assumptions behind it:

- a label filter, or a filter after `line_format`
- a template variable
- a selector without the scope label
- a pattern or `ip()` filter
- a case-insensitive filter, modelled as both of Loki's readings
- a regex Loki turns into substring filters
- a selection whose regexes compile to more than 10,000 instructions
- a query that does not parse, or was not decided in time
- an OpenSearch request, which is decided per service

Each assumption only widens what the query reads. An assumed reader can block a rule that is in fact safe,
never the reverse. The report counts exact and assumed readers and names the assumptions. Setting
`scope.loki_label` to the label your dashboards select by removes one of the common ones.

**Missing evidence blocks everything.** If the query log is not enabled, not proven live, or does not
cover the evidence window; if it has a stretch of more than six hours without any line inside the
window; if a source cannot be read; if a destination downstream of the enforcement point has no
evidence; if a step after the enforcement point can change the lines; or if a connector turns these
logs into metrics, every rule is blocked until the gap is fixed or explicitly acknowledged in
`policy.acknowledge`.

A silence is counted from the lines whose own logfmt fields make them a query, a tail or a pattern request.
zeroreads' own lines count too, since they show the log was written and collected. A line that only quotes
a query in its text does not count. A stream label or structured metadata may be named `caller`, `msg` or
`path` as well. Loki then names the line's own field `caller_extracted`, `msg_extracted` or
`path_extracted`, and that one is read.

Loki counts these lines in steps of three hours, so the Loki that stores the query log must answer range
count queries. zeroreads then reads the line on each side of an empty stretch to time it exactly. A
silence that runs to the end of the window is a gap too. The stretch before the first line is the
`querylog-window` gap.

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

**Warnings and errors are kept, except in Telemetry Policy output.** A rule gets no action when its
pattern can contain an error-like word or a level of warning or above, or when its sampled lines carry
a warning or error level (from Loki labels, structured metadata or record fields named in
`scope.severity_keys`). The default pattern knows level words, short forms such as WRN, ERR, FTL,
PNC, ERRO, FATA, PANI, EROR, CRIT, DPANIC and fail, and prefixes such as klog's `W1221 10:02:11` and
`W!` or `E!`; a `policy.error_pattern` replaces it. And every Collector, Vector and Fluent Bit rule
carries a runtime guard, whatever the analysis saw: a record whose `severity_number` is WARN or above,
whose `severity_text` says warning or worse, whose configured level field does, or whose text has such
a level in its first 64 characters, never matches a rule, so it is neither measured as removable nor
removed. The Collector checks `severity_number`, `severity_text`, log attributes, structured body
fields and the text the rule matches; Vector checks level paths, `severity_number` and the rule's
text; Fluent Bit checks level record keys and the rule's text. The default level fields are always
checked: configured ones are added to them, so no configuration can switch the guard off. Each is
tested against the real engine.

Numeric levels count in both checks: 0 to 4, as syslog and GELF write warning and above, and 40 or more, as
pino and bunyan do. They count in a level field, and anywhere in the line as a JSON body's `level`, `lvl`,
`severity`, `loglevel` or `log.level`. 5 to 39 do not count, so Python's levelno 30 is not recognised.

Telemetry Policy files cannot carry the guard. `emit -format policy` refuses unless
`-allow-no-severity-guard` is passed, and those files rely on the analysis-time check alone.

**Measure before removing.** Shadow mode adds only measurement: per rule, the lines (and, where the
runtime can count them, bytes) that enforcement would remove. In the Collector, measurement runs after
every processor that follows the enforcement point, on exactly the records enforcement acts on, so the
shadow numbers are what enforce removes. Enforce mode keeps measuring.

**Emit checks the configuration again.** For every format, `emit` refuses rules the configuration given with
`-c` no longer allows: an action taken out of `policy.actions`, a rule exempted since, or a rule whose lines
can be error-like under the error pattern in force. For a runtime it also refuses a `-format` other than
the configured `runtime`, whose destinations were never checked, and a pipeline that now has gaps the
policy does not acknowledge. Rules with a fixed date are left out unless `-include-dated` is passed.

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
- the drain version, masking rules or seed templates differ from the ones the rules were made under

Given `-deployed`, a deployed pipeline config that is not exactly what `emit` produces also fails with exit
code 3. That is no reason to revert a rule. Emitting and deploying again settles it. A change someone made
by hand is lost then.

A source, or one object in it, that cannot be read at all is an outage. It proves no rule unsafe, and
reverting on it would send every removed line back. So `verify` says what it could not check, exits 1 and
reverts nothing. A reader in that source stays unknown until it can be read. A rule proven unsafe in the
same run still fails with exit code 3, and only that rule is reverted.

A run stops deciding at `evaluation.deadline`. analyze then counts the undecided queries as readers.
`verify` names them and exits 1.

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
- **A rule over dated lines goes stale.** A rule's pattern keeps the date its sampled lines carried, such as
  a klog prefix or an ISO timestamp, so it stops matching once that date has passed. The report marks such
  a rule with its date and leaves it out of the daily and monthly figures. `emit` leaves it out unless
  `-include-dated` is passed. A rule with rewrites is still emitted, so its rewritten queries keep their
  numbers. Lines with a later date pass through untouched.
- **analyze sees only what is still stored.** Lines an enforced rule removes are not in Loki, so a new
  analysis cannot find that rule again. Keep the `rules.json` you enforce.
- **Very large patterns are not decided.** A template whose pattern compiles to more than 100,000
  instructions gets no rule. It is listed with the reason.
- **zeroreads fills Loki's own log.** Loki logs every query zeroreads sends, with the rule's pattern in it.
  The query log therefore grows with the number of rules and with every run. See the
  [README](../README.md#common-questions) for a measured example.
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
- **Fluent Bit cannot collapse lines while keeping a count**, so dedupe is not offered there.
- **The Telemetry Policy format** can express only drop and sample on a plain body, and each policy is
  verified against policy-go with the teroscan engine only. It cannot express the severity guard
  (policy-go 1.12.1 treats a negated matcher on an absent field as no match, and the most restrictive
  policy wins), so `emit -format policy` refuses unless `-allow-no-severity-guard` is passed.
- **OpenSearch evidence is beta.** It is tested against OpenSearch and Dashboards 3.8.0 in kind, not yet
  across real clusters of other versions and layouts.
- **Measured bytes are not billed bytes.** Log services bill on their own encoding, and a money figure
  is only as right as the prices you give. Compare the measured removal with your service's own usage
  meters before and after enforcing.
- **OpenSearch evidence depends on the audit log.** The security plugin does not log successful requests by
  default, ignores `kibanaserver` by default, and keeps audit indices only as long as its retention allows.
  Each of these is a gap. So are:
  - six hours or more inside the window without a successful REST request, as `opensearch-audit-silent`
  - an answer from only some shards, or one that timed out
  - queries stored by notebooks, reporting, anomaly detection and observability, which are not read
  - saved queries, which can apply to any index pattern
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
