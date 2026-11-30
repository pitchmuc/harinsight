"""Atomic, explicitly versioned Parquet bundles with integrity checks."""

from __future__ import annotations

import hashlib
import json
import tempfile
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING

import pandas as pd

from .analysis import STAT_METRICS
from .batch import BATCH_REQUEST_COLUMNS, CAPTURE_COLUMNS
from .journeys import (
    CONCURRENCY_COLUMNS,
    DEPENDENCY_COLUMNS,
    JOURNEY_COLUMNS,
    PAGE_COLUMNS,
    PATTERN_COLUMNS,
)
from .quality import ISSUE_COLUMNS, REJECTED_COLUMNS
from .reporting import ENDPOINT_COLUMNS, STAT_COLUMNS

if TYPE_CHECKING:
    import pyarrow as pa

    from .batch import HarBatch

SCHEMA_VERSION = "1.0"
TABLE_COLUMNS = {
    "requests": BATCH_REQUEST_COLUMNS,
    "captures": CAPTURE_COLUMNS,
    "quality": ("capture_id", *ISSUE_COLUMNS),
    "rejected": ("capture_id", *REJECTED_COLUMNS),
    "pages": ("capture_id", *PAGE_COLUMNS),
    "endpoints": ("method", "normalized_endpoint", *ENDPOINT_COLUMNS),
    "statistics": ("method", "normalized_endpoint", *STAT_COLUMNS),
    "journeys": ("capture_id", *JOURNEY_COLUMNS),
    "concurrency": ("capture_id", *CONCURRENCY_COLUMNS),
    "patterns": ("capture_id", *PATTERN_COLUMNS),
    "dependencies": ("capture_id", *DEPENDENCY_COLUMNS),
}
_INTEGER_FIELDS = {
    "request_id",
    "previous_request_id",
    "parent_request_id",
    "active_requests",
    "peak_concurrency",
    "count",
    "missing_count",
    *(
        column
        for column in (*CAPTURE_COLUMNS, *ENDPOINT_COLUMNS, *JOURNEY_COLUMNS)
        if column.endswith("_count")
    ),
}
_BOOLEAN_FIELDS = {
    "served_from_cache",
    "is_compressed",
    "is_fresh",
    "revalidated",
    "no_store",
    "requires_revalidation",
    "redacted",
    "inferred",
}
_FLOAT_FIELDS = {
    *STAT_METRICS,
    "start_ms",
    "freshness_lifetime_seconds",
    "age_seconds",
    "freshness_remaining_seconds",
    "mean",
    "std",
    "min",
    "median",
    "p90",
    "p95",
    "max",
    "sum",
    "previous_status",
    "time_ms",
    "gap_ms",
    "first_request_delay_ms",
    "wall_time_ms",
    "on_content_load_ms",
    "on_load_ms",
    "duration_coverage",
    *(column for column in ENDPOINT_COLUMNS if not column.endswith("_count")),
}


def _arrow() -> tuple[ModuleType, ModuleType]:
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as error:
        raise ImportError(
            'Parquet support requires pip install "harinsight[parquet]"'
        ) from error
    return pa, pq


def table_schema(name: str) -> pa.Schema:
    pa, _ = _arrow()
    if name not in TABLE_COLUMNS:
        raise ValueError("Unknown export table")
    fields = []
    for column in TABLE_COLUMNS[name]:
        if column in ("started_at", "captured_at"):
            dtype = pa.timestamp("ns", tz="UTC")
        elif column in _BOOLEAN_FIELDS:
            dtype = pa.bool_()
        elif column in _INTEGER_FIELDS or (name == "requests" and column == "status"):
            dtype = pa.int64()
        elif column in _FLOAT_FIELDS:
            dtype = pa.float64()
        else:
            dtype = pa.string()
        fields.append(pa.field(column, dtype))
    return pa.schema(fields)


def _units(column: str) -> str:
    if column in ("started_at", "captured_at"):
        return "UTC timestamp"
    if column.endswith("_ms"):
        return "milliseconds"
    if column.endswith("_seconds"):
        return "seconds"
    if "bytes" in column and "per_capture" not in column:
        return "bytes"
    if column == "response_bytes_per_capture":
        return "bytes per capture"
    if column == "request_count_per_capture":
        return "requests per capture"
    if "savings_pct" in column:
        return "percent"
    if "coverage" in column or "rate" in column or column == "compression_ratio":
        return "fraction"
    if column in _INTEGER_FIELDS:
        return "count"
    return "dimension" if column not in _FLOAT_FIELDS else "see metric"


def _file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def export_batch(
    batch: HarBatch,
    destination: str | Path,
    *,
    tables: Sequence[str] | None = None,
) -> Path:
    from . import __version__

    pa, pq = _arrow()
    selected = list(TABLE_COLUMNS) if tables is None else list(tables)
    if (
        not selected
        or len(set(selected)) != len(selected)
        or any(name not in TABLE_COLUMNS for name in selected)
    ):
        raise ValueError("tables must contain unique supported table names")
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(
            "Export destination already exists; choose a new bundle directory"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    methods = {
        "requests": batch.requests,
        "captures": batch.captures,
        "quality": batch.quality_report,
        "rejected": batch.rejected_entries,
        "pages": batch.pages,
        "endpoints": batch.endpoints,
        "statistics": lambda: batch.statistics(("method", "normalized_endpoint")),
        "journeys": batch.journeys,
        "concurrency": batch.concurrency,
        "patterns": batch.patterns,
        "dependencies": batch.dependencies,
    }
    manifest = {
        "format": "harinsight-parquet",
        "schema_version": SCHEMA_VERSION,
        "package_version": __version__,
        "configuration_id": batch.configuration_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "redacted": batch._redacted,
        "tables": {},
    }
    with tempfile.TemporaryDirectory(
        prefix=".harinsight-", dir=destination.parent
    ) as temporary:
        staging = Path(temporary) / "bundle"
        staging.mkdir()
        for name in selected:
            schema = table_schema(name).with_metadata(
                {
                    b"harinsight.schema_version": SCHEMA_VERSION.encode(),
                    b"harinsight.package_version": __version__.encode(),
                    b"harinsight.table": name.encode(),
                }
            )
            table = pa.Table.from_pandas(
                methods[name](),
                schema=schema,
                preserve_index=False,
                safe=True,
            )
            file = staging / f"{name}.parquet"
            pq.write_table(table, file, compression="zstd")
            manifest["tables"][name] = {
                "file": file.name,
                "row_count": table.num_rows,
                "sha256": _file_hash(file),
                "columns": [
                    {
                        "name": field.name,
                        "type": str(field.type),
                        "unit": _units(field.name),
                    }
                    for field in schema
                ],
            }
        (staging / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        # Only a completely written bundle becomes visible at the destination.
        staging.rename(destination)
    return destination / "manifest.json"


def read_parquet_bundle(directory: str | Path) -> dict[str, pd.DataFrame]:
    """Read a supported bundle after checking paths, checksums, schema and counts."""
    _, pq = _arrow()
    directory = Path(directory).resolve()
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("Bundle manifest must be an object")
    if (
        manifest.get("format") != "harinsight-parquet"
        or manifest.get("schema_version") != SCHEMA_VERSION
    ):
        raise ValueError("Unsupported Parquet bundle format or schema version")
    descriptions = manifest.get("tables")
    if not isinstance(descriptions, dict) or not descriptions:
        raise ValueError("Bundle manifest must describe its tables")
    frames = {}
    for name, description in descriptions.items():
        if (
            name not in TABLE_COLUMNS
            or not isinstance(description, dict)
            or description.get("file") != f"{name}.parquet"
        ):
            raise ValueError("Unsupported table name or unsafe bundle path")
        file = (directory / description["file"]).resolve()
        if file.parent != directory:
            raise ValueError("Bundle file resolves outside its directory")
        if _file_hash(file) != description.get("sha256"):
            raise ValueError(f"Checksum mismatch for table {name}")
        table = pq.read_table(file)
        if (
            not table.schema.equals(table_schema(name), check_metadata=False)
            or (table.schema.metadata or {}).get(b"harinsight.schema_version")
            != SCHEMA_VERSION.encode()
            or table.num_rows != description.get("row_count")
        ):
            raise ValueError(f"Schema or row-count mismatch for table {name}")
        frames[name] = table.to_pandas(types_mapper=pd.ArrowDtype)
    return frames
