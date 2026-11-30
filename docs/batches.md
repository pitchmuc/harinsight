# Batches, endpoint normalization and comparisons

[Back to overview](../README.md) | [Analysis](analysis.md) |
[Privacy](privacy.md) | [Exports](exports.md)

## Capture setup

Use `HarBatch` for repeated runs, capture provenance and descriptive before/after comparisons. Core batch analysis needs only pandas; see [setup](setup.md).

```python
from pathlib import Path

from harinsight import Capture, CaptureMetadata, HarBatch

metadata = CaptureMetadata(
    scenario="checkout",
    environment="staging",
    app_version="2",
    browser="Chrome",
    browser_version="132",
    network_condition="wifi",
    cache_condition="cold",
    tags={"team": "platform"},
)
candidate = HarBatch(
    [
        Capture(Path(r"C:\captures\after-1.har"), metadata=metadata),
        Capture(Path(r"C:\captures\after-2.har"), metadata=metadata),
    ],
    validation="report",
)
```

`Capture(source, capture_id=None, metadata=CaptureMetadata())` accepts the same source types as `HarAnalyzer`: a HAR path, JSON string or decoded mapping. An explicit ID must be a nonempty string. Otherwise a deterministic source-content digest supplies the ID.

`CaptureMetadata` accepts the seven optional string dimensions shown above; omitted dimensions are `None`. `tags` maps strings to strings and is stored as `tags_json`, not expanded into changing table columns.

`HarBatch(captures, *, validation="strict", redaction=RedactionPolicy(), enrichment=None, normalizer=None, duplicate_policy="error")` takes an iterableof `Capture` objects. Validation/enrichment/normalization behave as in [`HarAnalyzer`](analysis.md#loading-a-capture), but **redaction is enabled by default**. Pass `redaction=None` only when raw-report output is intentional.

### `HarBatch.from_files(paths, *, metadata=None, **options)`

Use this convenience constructor when paths share metadata. Other keyword options are forwarded to `HarBatch`:

```python
candidate = HarBatch.from_files(
    [r"C:\captures\after-1.har", r"C:\captures\after-2.har"],
    metadata=metadata,
    validation="report",
)
```

Use explicit `Capture` objects for per-capture metadata or caller-supplied IDs. 
Invalid files/log roots and I/O errors always raise rather than silently skip.

## Identity, duplicates and provenance

Each request key is `(capture_id, request_id)`. Request IDs retain original HAR entry positions even after quarantine, so `request_id` alone is not unique across captures.

Duplicate capture IDs always fail. Duplicate source content also fails by default. `duplicate_policy="allow"` permits duplicate content with a diagnostic, but the copies need distinct explicit IDs because auto-generated IDs would collide. Comparisons reject duplicated content within either batch: copies cannot count as independent evidence.

`captures()` returns one row per capture, including source/configuration hashes, metadata, browser/exporter information, captured time, input/retained/rejected counts, warning/error counts, browser transfer-size/cache-flag/resource-type availability, and redaction status. The batch's `configuration_id` identifies its redaction, enrichment and normalization configuration.

These hashes are identifiers, not anonymization guarantees. The library is in-memory, not distributed or streaming. For large collections, process bounded batches and export separate bundles for your warehouse, DuckDB, Spark, or orchestration pipeline.

## Batch reports

```python
requests = candidate.requests()
captures = candidate.captures()
quality = candidate.quality_report()
quality_counts = candidate.quality_summary()
rejected = candidate.rejected_entries()
endpoints = candidate.endpoints()
statistics = candidate.statistics(["scenario", "normalized_endpoint"])
```

| Method | Batch behavior |
| --- | --- |
| `requests()` | Request table with `capture_id` and all seven metadata dimensions |
| `captures()` | Provenance and completeness for every capture |
| `quality_report()` / `rejected_entries()` | Diagnostics/rejections tagged with capture IDs |
| `quality_summary()` | Counts grouped by severity, code and field across the batch |
| `statistics(group_by=None)` | Same long-form statistics as single-capture analysis, plus capture/metadata grouping |
| `endpoints(group_by=("method", "normalized_endpoint"))` | Configurable endpoint metrics, normalized by default |
| `pages()` / `journeys()` | Capture-tagged navigation definitions and measurements |
| `concurrency()` | Capture-tagged interval boundaries; not cross-capture concurrency |
| `patterns(window_ms=10000)` / `dependencies()` | Inferences computed independently within each capture |
| `compare(baseline, ...)` | Matched-cohort, per-metric before/after changes |
| `export_parquet(destination, ...)` | Versioned analytical bundle; see [exports](exports.md) |

`statistics()` and `endpoints()` allow single-capture dimensions (`endpoint`,
`normalized_endpoint`, `host`, `method`, `status`, `resource_type`, `page_id`,
`operation`), plus `capture_id` and all seven metadata dimensions. Endpoint
grouping automatically separates HTTP methods.

```python
per_run = candidate.endpoints(["capture_id", "normalized_endpoint"])
by_scenario = candidate.endpoints(["scenario", "normalized_endpoint"])
original_paths = candidate.endpoints(["method", "endpoint"])
```

Capture/metadata grouping defines the capture denominator for per-capture volumes. Captures without a particular endpoint still contribute zero requests to that endpoint's denominator. Measurement-specific capture counts separately show how many captures actually supply evidence. Entry coverage is conservative: it uses the lowest retained-entry fraction among captures in the cohort.

`HarBatch` has no `summary()`, `timings()`, `sizes()`, `caching()` or built-in plotting methods. Use `captures()`, select columns from `requests()`, or use `HarAnalyzer` for individual-capture reports/charts.

## Endpoint normalization

Rules preserve explicit route identities without guessing that arbitrary numbers
are IDs:

```python
from harinsight import EndpointNormalizer, EndpointRule

routes = EndpointNormalizer(
    [
        EndpointRule(
            r"/api/users/\d+",
            "/api/users/{id}",
            host="api.example.test",
            method="GET",
        ),
    ],
)
candidate = HarBatch.from_files(
    [r"C:\captures\after-1.har", r"C:\captures\after-2.har"],
    metadata=metadata,
    normalizer=routes,
)
```

`EndpointRule(pattern, replacement, host=None, method=None)` uses a full-path regular-expression match. The first matching rule wins; optional host/method restrictions are case-insensitive. Replacements use Python regex substitution semantics. `EndpointNormalizer(rules=(), *, query_dimensions=())` keeps origins separate and strips unselected query fields and fragments.

`normalize(url, method)` returns `(normalized_endpoint, matched_replacement)`; the second value is `None` if no rule matches. It does not apply a redaction policy on its own. Analyzers apply configured redaction to report output.
The original (possibly redacted) `endpoint` remains alongside `normalized_endpoint` and `endpoint_rule`.

To keep selected query values in normalized identities, pass `query_dimensions=("operation",)`. If redaction is enabled, those names must also be allowed by `RedactionPolicy.allowed_query_parameters`; see [privacy](privacy.md).

### `EndpointNormalizer.from_openapi()`

```python
openapi_dictionary = {
    "paths": {
        "/users/me": {"get": {}},
        "/users/{id}": {"get": {}, "delete": {}},
    },
}
routes = EndpointNormalizer.from_openapi(
    openapi_dictionary,
    host="api.example.test",
    base_path="/v1",
)
```

`from_openapi(spec, *, host=None, base_path="", query_dimensions=())` reads inline `paths` definitions. Literal paths take precedence over parameterized ones. Supply host and any server path prefix explicitly; server URL discovery, schema fetching and external `$ref` resolution do not occur.

## `compare()`: baseline versus candidate

Call the method on the candidate and pass the baseline.\
Both batches must use the same privacy/enrichment/normalization configuration:

```python
from harinsight import RegressionThreshold

baseline_metadata = CaptureMetadata(
    scenario="checkout",
    environment="staging",
    app_version="1",
    browser="Chrome",
    browser_version="132",
    network_condition="wifi",
    cache_condition="cold",
)
baseline = HarBatch.from_files(
    [r"C:\captures\before-1.har", r"C:\captures\before-2.har"],
    metadata=baseline_metadata,
    normalizer=routes,
)
candidate = HarBatch.from_files(
    [r"C:\captures\after-1.har", r"C:\captures\after-2.har"],
    metadata=metadata,
    normalizer=routes,
)
comparison = candidate.compare(
    baseline,
    match_on=[
        "scenario", "environment", "browser", "browser_version",
        "network_condition", "cache_condition",
    ],
    metrics=["p95_duration_ms", "error_rate"],
    thresholds={
        "p95_duration_ms": RegressionThreshold(relative_pct=10, absolute=20),
        "error_rate": RegressionThreshold(relative_pct=None, absolute=0.01),
    },
)
regressions = comparison.loc[comparison["is_regression"].fillna(False)]
```

### Matching and evidence options

| Keyword | Default and meaning |
| --- | --- |
| `match_on` | Scenario, environment, browser, network condition, cache condition |
| `group_by` | `("method", "normalized_endpoint")`; accepts single-capture request dimensions |
| `metrics` | Six default metrics marked below |
| `thresholds` | Mapping of selected metric names to `RegressionThreshold`; omitted metrics use the default threshold |
| `minimum_samples` | `20` known measurements per side |
| `minimum_captures` | `2` distinct captures supplying relevant evidence per side |
| `minimum_coverage` | `0.8` measurement and retained-entry coverage per side |

All requested matching labels must be present. Pin browser versions explicitly when available; application version is deliberately not a default match key.\
`match_on=[]` explicitly disables cohort matching; `None` is invalid.\
Minimum counts must be positive integers, and coverage must be between 0 and 1.

| Metric | Default selection | Worsens when |
| --- | --- | --- |
| `p95_duration_ms` | Yes | Higher |
| `median_duration_ms` | No | Higher |
| `mean_duration_ms` | No | Higher |
| `error_rate` | Yes | Higher |
| `response_bytes_per_capture` | Yes | Higher |
| `request_count_per_capture` | Yes | Higher |
| `cache_hit_rate_known` | Yes | Lower |
| `compression_savings_pct_weighted` | Yes | Lower |

Error rates include status 0 network failures as well as 4xx/5xx HTTP errors.
Cache hit rates exclude unknown outcomes, with coverage shown. Compression
savings use matched byte totals, not mean percentages.

### `RegressionThreshold()` and interpreting results

`RegressionThreshold(relative_pct=10.0, absolute=None, worse_when=None)` requires at least one finite, nonnegative limit. Both configured limits must be strictly exceeded. `absolute` uses the metric's units: `0.01` for an error-rate fraction is one percentage point. `relative_pct=10` means a 10% relative change.\
`worse_when` can override the default direction with `"higher"` or `"lower"`.

The comparison returns a row per group and metric, with baseline/candidate values,absolute/relative deltas, sample counts, evidence-capture counts, measurement coverage, retained-entry coverage, `status`, nullable `is_regression`, and `reason`.\
The relative delta is `100 * (candidate - baseline) / abs(baseline)`.

New/removed endpoints and unmatched cohorts are reported as `new_or_unmatched` or `removed_or_unmatched`, not scored. Insufficient evidence leaves regression unknown (`insufficient_data` or `incomplete_capture`). A changed zero baseline needs an absolute-only threshold, otherwise status is `undefined_relative_change`; unchanged zero values are comparable.

These checks are descriptive, **not statistical significance tests**. A missing regression flag is not a pass; review status, reason and coverage.
