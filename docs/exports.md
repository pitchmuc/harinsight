# Analytical exports

[Back to overview](../README.md) | [Batches](batches.md) |
[Privacy](privacy.md)

## CSV and ordinary DataFrame exports

Every report is a pandas DataFrame, so normal pandas export methods work:

```python
from harinsight import HarAnalyzer, RedactionPolicy

har = HarAnalyzer(
    r"C:\captures\session.har",
    redaction=RedactionPolicy(),
)
har.requests().to_csv("requests.csv", index=False)
har.statistics("endpoint").to_csv("endpoint-statistics.csv", index=False)
```

CSV does not preserve the typed schema and manifest guarantees of a Parquet bundle. Review the [privacy defaults](privacy.md) before sharing any output.

## Parquet setup

Install PyArrow through the optional extra:

```powershell
python -m pip install -e ".[parquet]"
```

For a published package, use `python -m pip install "harinsight[parquet]"`.\
Core analysis does not require PyArrow. Versioned bundles are a `HarBatch` feature; wrap one capture in a batch if needed.

## `HarBatch.export_parquet()`

```python
from harinsight import CaptureMetadata, HarBatch, read_parquet_bundle

candidate = HarBatch.from_files(
    [r"C:\captures\after-1.har", r"C:\captures\after-2.har"],
    metadata=CaptureMetadata(scenario="checkout", app_version="2"),
)
manifest = candidate.export_parquet(r"C:\reports\candidate-2")
tables = read_parquet_bundle(manifest.parent)
requests = tables["requests"]
```

`export_parquet(destination, *, tables=None, allow_unredacted=False)` returns the path to `manifest.json`, not the bundle directory. The destination must be a new directory; existing destinations are never overwritten. Parent directories are created as needed.

Exports are staged and published atomically only after every selected table and the manifest are written. Files use fixed nullable Arrow schemas, UTC nanosecond timestamps, Zstandard compression, and schema version `1.0`.

### Selecting tables

By default all supported tables are exported:

| Table name | Source |
| --- | --- |
| `requests` | Capture-tagged requests with metadata |
| `captures` | Provenance, configuration and completeness |
| `quality` | `quality_report()` diagnostics |
| `rejected` | `rejected_entries()` IDs and reasons, not raw entries |
| `pages` | Recorded navigation definitions |
| `endpoints` | Default method + normalized-endpoint metrics |
| `statistics` | Statistics grouped by method + normalized endpoint |
| `journeys` | Per-capture page measurements |
| `concurrency` | Per-capture interval boundaries |
| `patterns` | Inferred repetitions/possible retries |
| `dependencies` | Inferred initiator/redirect links |

Pass a nonempty sequence of unique supported names for a smaller bundle:

```python
manifest = candidate.export_parquet(
    r"C:\reports\candidate-2-minimal",
    tables=["requests", "captures", "quality", "endpoints"],
)
```

The selected tables use the fixed export groupings; custom report groupings and comparison results are not bundle tables. Export such DataFrames separately with pandas if needed.

The manifest records package/schema versions, configuration ID, redaction status, creation time, units/types, row counts and SHA-256 checksums. Long-form statistical values use the unit of the named metric.

### Unredacted batches

An unredacted batch requires explicit acknowledgement:

```python
raw = HarBatch.from_files([r"C:\captures\session.har"], redaction=None)
manifest = raw.export_parquet(
    r"C:\reports\private-raw-session",
    allow_unredacted=True,
)
```

This switch does not remove sensitive data. Use protected storage and do not share the resulting bundle without inspection.

## `read_parquet_bundle(directory)`

Pass the bundle directory, not the manifest file:

```python
tables = read_parquet_bundle(r"C:\reports\candidate-2")
captures = tables["captures"]
requests = tables["requests"]
```

Returns a dictionary of table names to DataFrames for the tables present.\
The reader verifies the supported format/schema version, safe file paths,checksums, Arrow schemas and row counts. Unsupported, missing or tampered data raises rather than being silently accepted. Checksums check integrity, not the authenticity of an untrusted bundle.

Keep capture metadata with request tables in a warehouse. `(capture_id,request_id)` is the request join key; join capture-level metadata on `capture_id`.\
Batch processing remains in-memory: use bounded collections and separate bundles for large datasets.
