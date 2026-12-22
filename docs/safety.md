# What zeroreads guarantees, and what it does not

## Guarantees

**A rule removes only its own lines.** Every rule carries an exact, anchored pattern inferred from the
lines it was built from, scoped to one service. Enforcement matches that pattern and that service,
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
- a regex filter that Loki turns into substring filters is ignored unless those mean the same: Loki
  3.7.8 rewrites a regex made only of literals, alternations, `.*`, `.+` and empty parts, and drops
  a `.*` before an alternation and an empty or `.*` alternative, so `!~ "GET.*(healthz|readyz)"`
  keeps health checks there; only one literal, alone or between `.*`, and an alternation of plain
  literals are modelled, as those rewrites keep the regex's meaning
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

Besides range and instant queries, the query log is read for live tails and for pattern requests
(Grafana Logs Drilldown), which Loki logs on other lines and under other settings; each is proven
visible with its own marker or reported as a gap. Label, series, stats and volume requests read only
the index and are not readers; a rule that would empty a stream is blocked instead. A query that
selects no stream, such as the sum of two constant vectors a Grafana datasource health check sends,
reads no line. Query-log lines from every Loki component count: the frontend, queriers (which log
time-split copies, or queries that bypassed the frontend) and the ruler; a copy folds into the
frontend query it came from, and so does a leg of it (each side of a binary operation is logged
separately) logged within two minutes of its execution,
but only when the frontend query reads everything the leg reads. The ruler's own executions are
covered by reading its rules directly: when the ruler is read, its current rules are the readers, and
executions of rules rewritten or deleted since no longer count.
Anything else is a reader of its own.

zeroreads tags its own queries with `X-Query-Tags: Source=zeroreads`, and Loki 3.7.8 logs the tag's
value as sent. Only a line with exactly `source=zeroreads` is zeroreads's own, so a client that tags
its queries `Source=ZeroReads` is a reader. zeroreads's own lines are filtered out in Loki, so they
never fill the pages it reads. The query-log lines zeroreads reads its evidence from, the
`evidence.query_log` selector with its line filter, count as read by zeroreads: no rule may remove
them, since that would remove the record of every read they hold.

Grafana datasource UIDs are matched per organisation: a datasource whose URL is exactly `loki.url`
counts in its own organisation, and the UIDs listed in `datasources` count in every one. A classic
panel whose datasource the credentials cannot list and whose type is not given counts as reading the
analysed Loki when its query selects log streams. An alert rule on a datasource the credentials
cannot see counts as reading the analysed Loki when its model names the Loki type, and is a gap for
that rule otherwise; a correlation on such a datasource is a gap for that correlation. A classic
annotation without a datasource runs on the organisation's default one. A Logs Drilldown short link
reads every line of the streams its equality stream filters select; its other filters are left out,
which can only widen what it reads. A link without such a filter is a gap for that link.

When a query can read a rule's lines, the report shows a sample line it would read. That line is
re-checked with the real regular expression engine before it is shown.

**Every reader is exact or says what it assumed.** A reader is exact when every part of the query was
modelled: the line shown is one the query really returns (the e2e suite stores each such line in Loki
and checks the query returns it). Any other reader carries the assumptions behind it: a label filter,
a filter after `line_format`, a template variable, a selector without the scope label, a pattern or
`ip()` filter, a case-insensitive filter modelled as both of Loki's readings, a regex Loki turns
into substring filters, a query that does not
parse, an OpenSearch request decided per service. Each assumption only widens what the query reads,
so an assumed reader can block a rule that is in fact safe, never the reverse. The report counts
exact and assumed readers and names the assumptions, so the over-blocking in an install can be seen
and fixed, for example by setting `scope.loki_label` to the label its dashboards select by.

**Missing evidence blocks everything.** If the query log is not enabled, not proven live, or does not
cover the evidence window; if it has a stretch of more than six hours without any line inside the
window; if a source cannot be read; if a destination downstream of the enforcement point has no
evidence; if a step after the enforcement point can change the lines; or if a connector turns these
logs into metrics, every rule is blocked until the gap is fixed or explicitly acknowledged in
`policy.acknowledge`.

Silences in the query log are found from counts of every query-log line, zeroreads's own included,
since its own queries show the log was written and collected as well as anyone's. Loki counts them in
steps of three hours, half the six hours a silence may last, so the Loki that stores the query log
must answer range count queries. The line on each side of a run of empty steps is then read on its
own, to time the silence exactly. The stretch before the first line is the window check's; a silence
that runs to the end of the window is a gap too.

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
tested against the real engine. A level written another way, such as a number in a JSON field, is not
recognised by either check. Telemetry Policy files cannot carry the guard (see Limits), so
`emit -format policy` refuses unless `-allow-no-severity-guard` is passed; those files rely on the
analysis-time check alone.

**Measure before removing.** Shadow mode adds only measurement: per rule, the lines (and, where the
runtime can count them, bytes) that enforcement would remove. In the Collector, measurement runs after
every processor that follows the enforcement point, on exactly the records enforcement acts on, so the
shadow numbers are what enforce removes. Enforce mode keeps measuring.

**Emit checks the configuration again.** `emit` refuses rules the configuration given with `-c` no
longer allows, for every format: an action taken out of `policy.actions`, or a rule exempted since.
For a runtime it also refuses a `-format` other than the configured `runtime`, whose destinations were
never checked, and a pipeline that now has gaps the policy does not acknowledge.

**Removal is exact and reproducible.** Every runtime's output is checked against that runtime's real
engine: every event or record delivered, removed, sampled or collapsed is compared with the
prediction. Sampling keeps a line exactly when the SHA-256 of its text and timestamp falls below a
threshold, so the decision for any line can be recomputed. A Collector record without a timestamp is
keyed by its observed time, which is the time Loki stores for it.

**New readers are caught.** `verify` re-reads every source and exits with code 3 when any enforced
rule gains a reader, when its lines can be error-like under the error pattern in force, or when
evidence goes missing in a way that can hide a reader, such as query-log lines that do not parse, an
unmapped datasource, a silence in the query log or a pipeline gap. It writes the rules that remain safe: the
revert. It also fails when the drain version, masking rules or seed templates differ from the ones the
rules were made under, and, given `-deployed`, when the deployed pipeline config is not exactly what
`emit` produces. When a source, or one object in it, cannot be read at all, that gap is an outage: it
proves no rule unsafe, and reverting on it would send every removed line back, so `verify` reports what
it could not check and exits 1. A rule proven unsafe in the same run still fails with exit code 3, and
only that rule is reverted.

## Limits

- **Evidence covers what is connected and what happened in the window.** A query run before the
  window or against a backend that is not analysed is not seen, and neither is a query stored in a
  Grafana that is not configured unless it ran in the window. Grafana only exposes the query history
  of the user the credentials belong to.
- **A line nobody reads today may matter in a future incident.** Severity floors and the preference for
  aggregation over dropping reduce this. Nothing removes it.
- **`verify` catches a new reader after the fact; it does not bring lines back.** If someone searches
  for removed lines during an incident, the next `verify` fails and prints the rules to revert, but the
  lines removed before the revert are not in Loki. Aggregate, dedupe and rollup keep counts, not the
  lines themselves. Only the archive action keeps every line, in the archive you name.
- **Structured records rarely qualify.** Because a line filter on a JSON line can match any field,
  most queries against structured services count as reading every line.
- **Only the scope label can exclude a stream.** A query matching other labels (namespace, pod) is
  assumed to read the rule's service.
- **Drain has accuracy limits** on lines with many variable parts. Such templates get no rule or a
  narrow one.
- **A rule over dated lines goes stale.** A rule's pattern keeps the dates its sampled lines carried,
  such as a klog prefix or an ISO timestamp, so it stops matching the same lines on later days.
  `verify` reports them as drift, and they pass through untouched.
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
- **OpenSearch evidence depends on the audit log.** The security plugin does not log successful
  requests by default, ignores `kibanaserver` by default, and keeps audit indices only as long as its
  retention allows. Each of these is reported as a gap, and so is a stretch of six hours or more inside
  the window without a successful REST request in the audit log. An answer from only some shards, or
  one that timed out, is a gap as well. Queries stored by notebooks, reporting, anomaly detection and
  observability are not read, and saved queries can apply to any index pattern; both are gaps too. Searches from other clusters (cross-cluster search and replication) arrive over
  the transport layer and are not in the REST audit log, which is a gap as well. OpenSearch keeps no
  alias history, so a wildcard request that matched an alias removed since is judged against today's
  names.
- **rules.json is policy.** `emit`, `verify` and `rewrite -apply` act on what it says, and `rewrite
  -apply` writes the rewritten queries it holds with the credentials it is given. Review a change to it
  like a change to code.
- **Memory follows the largest answer.** One answer from Loki, Grafana or OpenSearch is read up to
  512 MiB, the size a single timestamp's page of Loki lines can reach, and reading one that large takes
  about twice that. The chart's 512Mi limit fits normal answers; raise it if a page that large is
  expected.
- **Other log services are not evidence sources:** only Loki and OpenSearch are read. A pipeline that
  also sends logs to another service reports it as a gap until it is exempted.
