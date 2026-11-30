# Single-capture analysis

[Back to overview](../README.md) | [Setup](setup.md) | [Plotting](plotting.md)

## Loading a capture

```python
from harinsight import HarAnalyzer, RedactionPolicy

har = HarAnalyzer(
    r"C:\captures\session.har",
    validation="strict",
    redaction=RedactionPolicy(),
)
```

`HarAnalyzer(source, *, validation="strict", redaction=None, enrichment=None, normalizer=None)` accepts a filesystem path (`str` or path-like object), a JSON object string, or a decoded HAR mapping. The HAR must contain a `log` object with an `entries` list. Empty captures are supported by analysis reports.

| Option | Behavior |
| --- | --- |
| `validation` | `"strict"` raises on malformed entries/pages; `"report"` quarantines malformed entries and reports invalid pages |
| `redaction` | `None` retains raw-report behavior; pass `RedactionPolicy()` to minimize exposed data |
| `enrichment` | `EnrichmentConfig` enables explicitly selected query/header/payload fields |
| `normalizer` | `EndpointNormalizer` supplies explicit route identities; no route templates are guessed |

See [privacy and enrichment](privacy.md) and
[endpoint normalization](batches.md#endpoint-normalization) for configuration.
Invalid JSON, invalid log roots and I/O errors always raise, including in report mode. Missing measurements alone are not malformed entries.

## Measurement conventions

All reports return pandas DataFrames. Request rows follow HAR order and use stable integer `request_id` values equal to their original HAR entry positions.
Quarantining entry 1 does not renumber entry 2. Returned frames can be modified independently without changing the analyzer.

Durations are milliseconds, sizes are bytes, cache ages are seconds, and timestamps are normalized to UTC, including timezone offsets. Missing fields and HAR's `-1` measurements remain unknown (`NaN` or nullable booleans), not zero.
Aggregates sum known values; an entirely unknown measurement remains `NaN`.
Always check missing counts and coverage before treating a total as complete.

## `requests()`: the complete request table

```python
requests = har.requests()
slowest = requests.sort_values("duration_ms", ascending=False).head(10)
failures = requests.loc[
    requests["status"].eq(0) | requests["status"].between(400, 599)
]
```

Each row includes:

| Category | Main columns |
| --- | --- |
| Identity | `request_id`, `url`, `method`, `host`, `path`, `endpoint`, `normalized_endpoint`, `endpoint_rule` |
| Timing | `started_at`, `start_ms`, `duration_ms`, and individual `*_ms` phases |
| Response | `status`, `resource_type`, `mime_type` |
| Size | Request/response headers and bodies, transfer/decoded bytes, compression measurements |
| Cache | Policy, freshness estimates, validators and observed evidence |
| Provenance/enrichment | `transfer_size_source`, `compression_source`, selected `*_json` fields, `operation`, trace/correlation IDs, `initiator_type` |

`start_ms` is relative to the earliest retained request in this capture.
`endpoint` is origin plus path, without query strings, fragments or URL credentials. `/users/1` and `/users/2` remain distinct unless explicit normalization rules are provided; methods are separate grouping dimensions.
Browser-specific fields such as resource type may be unavailable.

## `summary()`: capture totals

Returns a single row containing request/input/rejection counts, warning count, duration count/coverage, wall time, total and mean duration, status-class counts, cache-hit/unknown/revalidation counts, and known byte totals with missing counts.

```python
print(har.summary().T)
```

`total_duration_ms` sums durations, including overlapping requests.
`wall_time_ms` is the latest known request end relative to the earliest request start, including gaps. Neither is automatically page load time.
`wall_time_is_partial` flags missing durations; `duration_coverage` reports the known fraction. An empty capture has zero requests and zero wall time, while entirely unknown measurement totals remain unknown.

## `timings()`: request duration and phases

Returns identity/start columns and `duration_ms`, `blocked_ms`, `dns_ms`, `connect_ms`, `send_ms`, `wait_ms`, `receive_ms`, `ssl_ms`.

```python
timings = har.timings()
waiting = timings.sort_values("wait_ms", ascending=False).head(10)
```

`wait_ms` is the HAR wait/TTFB phase, not the complete time from navigation to the first byte. SSL is already included in connect: do not add `ssl_ms` again when summing phases. Missing phases cannot be positioned reliably in a reconstructed timeline. See [waterfall interpretation](plotting.md#reading-a-waterfall).

## `statistics(group_by=None)`: descriptive statistics

Returns long-form rows, one per metric and group. Metrics cover total duration, all seven timing phases, and size/compression measurements. Each row has `metric`, `count`, `missing_count`, `mean`, `std`, `min`, `median`, `p90`, `p95`, `max`, and `sum`.

```python
overall = har.statistics()
per_endpoint = har.statistics("endpoint")
by_host_and_type = har.statistics(["host", "resource_type"])
latency = per_endpoint.loc[per_endpoint["metric"].eq("duration_ms")]
```

Allowed dimensions are `endpoint`, `normalized_endpoint`, `host`, `method`, `status`, `resource_type`, `page_id`, and `operation`. Supply a string or a sequence without duplicate names. Endpoint grouping automatically includes `method`, so GET and POST never merge. Missing dimension values are retained as groups. `operation` requires [payload enrichment](privacy.md#enrichmentconfig).

Statistics exclude unknown measurements from calculations and report their count separately. Standard deviation is sample standard deviation (`ddof=1`), so a single known value has unknown standard deviation. Statistical values use the unit of the named metric; not every sum (for example a sum of ratios) is a useful aggregate.

## `sizes()`: bytes and compression

Returns 
* `request_id`,
* `url`, 
* `request_headers_bytes`,
* `request_body_bytes`,
* `request_bytes`,
* `response_headers_bytes`,
* `response_body_bytes`,
* `response_transfer_bytes`,
* `decoded_body_bytes`,
* `compression_saved_bytes`,
* `compression_ratio`,
* `compression_savings_pct`,
* `content_encoding`,
* `is_compressed`,
* `transfer_size_source`,
* `compression_source`.

```python
sizes = har.sizes()
largest = sizes.sort_values("response_transfer_bytes", ascending=False).head(10)
```

Compression ratio is encoded body bytes divided by decoded body bytes, and savings percent is `(1 - ratio) * 100`. HAR `content.compression` takes precedence over decoded-minus-response-body-size. Source columns distinguish where the measurements came from.

Transfer bytes include headers and must not be used as compressed body size.
A cached zero-byte body does not imply 100% compression savings; negative savings are possible. HEAD, 1xx, 204, 205 and 304 responses have no body compression ratio.
Missing Content-Encoding is unknown, and HAR cannot reveal the encoder's gzip/Brotli quality setting.

## `caching()`: policy versus observed evidence

Returns request ID, URL, status and cache fields: 
* `cache_control`,
* `request_cache_control`,
* `cache_policy`,
* `cache_source`,
* `served_from_cache`,
* `revalidated`,
* `no_store`,
* `requires_revalidation`,
* `freshness_lifetime_seconds`,
* `age_seconds`,
* `freshness_remaining_seconds`,
* `is_fresh`,
* `etag`,
* `last_modified`,
* `expires`,
* `vary`.

```python
cache = har.caching()
known_hits = cache.loc[cache["served_from_cache"].fillna(False)]
revalidations = cache.loc[cache["revalidated"].fillna(False)]
```

This is a **private/browser-cache** interpretation, not a complete RFC cache simulator. `s-maxage` does not determine browser freshness. Freshness is estimated at response receipt using Date, Age and request duration; insufficient evidence stays unknown. `no-cache` permits storage but requires revalidation, whereas `no-store` forbids storage. Freshness does not guarantee a cache hit.

Only explicit browser cache flags establish observed hits. A 304 means revalidation rather than a direct hit. Zero transfer size and the HAR `cache` object alone are not proof of a hit. Unspecified policies may allow heuristic caching, which the library does not infer. Redaction suppresses ETags by default.

## `endpoints()`: endpoint-level measurements

Groups by method plus the original `endpoint`, ignoring query strings and fragments. For normalized endpoint aggregation with configurable dimensions, use [`HarBatch.endpoints()`](batches.md#batch-reports).

```python
endpoints = har.endpoints()
slow_endpoints = endpoints.sort_values("p95_duration_ms", ascending=False)
```

The report includes request/capture counts, request volume per capture, mean/median/p95 duration, response transfer bytes and volume per capture, HTTP/network errors, known cache-hit rate, and byte-weighted compression savings.
Associated measurement counts, distinct evidence-capture counts and coverage columns identify missing evidence. `capture_entry_coverage` also reflects quarantined entries.

Status 0 is a network failure; 4xx/5xx are HTTP errors. `error_rate` uses known statuses. `cache_hit_rate_known` uses only known cache outcomes; unknown outcomes are not misses. `compression_savings_pct_weighted` uses matched byte totals, not an average of request percentages. In a single capture, capture counts are one where evidence exists; multi-run volume analysis belongs in `HarBatch`.

## Validation diagnostics

```python
har = HarAnalyzer(
    r"C:\captures\session.har",
    validation="report",
    redaction=RedactionPolicy(),
)
issues = har.quality_report()
counts = har.quality_summary()
rejected = har.rejected_entries()
```

| Method | Output |
| --- | --- |
| `quality_report()` | `request_id`, `severity`, `code`, `field`, `message` |
| `quality_summary()` | Grouped counts by severity, diagnostic code and field |
| `rejected_entries()` | Original `request_id`, rejection `code`, and `message` |

Diagnostics do not contain raw rejected entries, header values or payload contents. Page-level issues may have no request ID. Rejected requests do not appear in analysis tables; review rejection counts as well as missing measurements to assess completeness.

## `pages()` and `journeys()`: navigation context

```python
pages = har.pages()
journeys = har.journeys()
```

`pages()` returns recorded `page_id`, `title`, UTC `started_at`, `on_content_load_ms`, and `on_load_ms`. Titles are suppressed by the default
redaction policy.

`journeys()` joins page definitions with requests using HAR `pageref`. It reports `page_id`, `request_count`, `first_request_delay_ms`, `wall_time_ms`, `duration_count`, `duration_coverage`, `peak_concurrency`, and recorded onContentLoad/onLoad milestones. Requests without a page definition still form groups; their timing reference is the first request. Recorded pages without requests are retained. For defined pages, delays and wall time are relative to page start rather than capture start.

These are HAR navigation measurements, **not Core Web Vitals**. Missing durations make wall-time and concurrency measurements partial; check duration coverage.

## `concurrency()`: overlapping known requests

Returns `time_ms` and `active_requests` at interval boundaries, relative to the first retained request. It uses positive known-duration `[start, end)` intervals; simultaneous starts and ends are processed together, and SSL is not added twice.
Zero or unknown durations contribute no interval.

```python
concurrency = har.concurrency()
```

## `patterns(*, window_ms=10000)`: repeated requests

```python
patterns = har.patterns(window_ms=5000)
possible_retries = patterns.loc[patterns["pattern"].eq("possible_retry")]
```

Compares method, original URL and postData with the preceding matching request within a start-time window. Different payloads are not considered identical.
`window_ms` must be finite and nonnegative. Results include `previous_request_id`, `request_id`, `pattern`, `gap_ms`, `previous_status`,
`inferred`, and `evidence`.

Patterns are `overlapping_duplicate`, `possible_retry` (following a failed non-overlapping request), or `repeated_request`. `gap_ms` measures the current start minus the previous end and is negative for overlap. Retry intent is **inferred**, never proven.

## `dependencies()`: inferred request links

Returns `parent_request_id`, `request_id`, `relationship`, `inferred`, and `evidence`. Relationships match preceding URLs to browser initiators or eligible redirect targets. These URL-based matches are not authoritative request-ID links, backend traces, or a proven critical path.

```python
links = har.dependencies()
```

Request fingerprints and link identities stay private and are not exported.
See [batches](batches.md) for capture-scoped versions of these reports and
[exports](exports.md) for persistence.
