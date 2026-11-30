import copy
import json
from datetime import datetime, timedelta, timezone

import matplotlib
import pandas as pd
import pytest

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from harinsight import (  # noqa: E402
    Capture,
    CaptureMetadata,
    EndpointNormalizer,
    EndpointRule,
    EnrichmentConfig,
    HarAnalyzer,
    HarBatch,
    RedactionPolicy,
    RegressionThreshold,
    read_parquet_bundle,
)
from harinsight.export import table_schema  # noqa: E402


def make_har(run=0, *, count=1, duration=100, status=200):
    start = datetime(2026, 11, 30, 8, tzinfo=timezone.utc) + timedelta(minutes=run)
    entries = []
    for index in range(count):
        entries.append(
            {
                "startedDateTime": (
                    start + timedelta(milliseconds=index * 200)
                ).isoformat(),
                "time": duration,
                "request": {
                    "method": "GET",
                    "url": "https://example.test/users/123",
                    "headers": [],
                    "headersSize": 20,
                    "bodySize": 0,
                },
                "response": {
                    "status": status,
                    "headers": [],
                    "headersSize": 20,
                    "bodySize": 50,
                    "content": {"size": 100, "mimeType": "application/json"},
                },
                "timings": {
                    "blocked": 0,
                    "dns": 0,
                    "connect": 0,
                    "ssl": 0,
                    "send": 0,
                    "wait": duration,
                    "receive": 0,
                },
            }
        )
    return {"log": {"entries": entries}}


def metadata(version="1", environment="test"):
    return CaptureMetadata(
        scenario="checkout",
        environment=environment,
        app_version=version,
        browser="Chrome",
        network_condition="wifi",
        cache_condition="cold",
        tags={"team": "data"},
    )


def sample_batch(run=0, *, count=20, duration=100, status=200, version="1"):
    return HarBatch(
        [
            Capture(
                make_har(run, count=count, duration=duration, status=status),
                f"run-{run}",
                metadata(version),
            ),
            Capture(
                make_har(run + 1, count=count, duration=duration, status=status),
                f"run-{run + 1}",
                metadata(version),
            ),
        ]
    )


def test_batch_keys_provenance_and_independent_reports():
    sources = [make_har(0), make_har(1)]
    original = copy.deepcopy(sources)
    batch = HarBatch(
        [Capture(source, f"run-{i}", metadata()) for i, source in enumerate(sources)]
    )
    frame = batch.requests()
    assert frame["request_id"].tolist() == [0, 0]
    assert not frame.duplicated(["capture_id", "request_id"]).any()
    assert frame["scenario"].tolist() == ["checkout", "checkout"]
    captures = batch.captures()
    assert captures["source_hash"].nunique() == 2
    assert json.loads(captures.loc[0, "tags_json"]) == {"team": "data"}
    frame.loc[0, "duration_ms"] = 999
    captures.loc[0, "scenario"] = "changed"
    assert batch.requests().loc[0, "duration_ms"] == 100
    assert batch.captures().loc[0, "scenario"] == "checkout"
    assert sources == original


def test_file_batch_and_duplicate_detection(tmp_path):
    path = tmp_path / "capture.har"
    path.write_text(json.dumps(make_har()), encoding="utf-8")
    batch = HarBatch.from_files([path], metadata=metadata())
    assert len(batch.requests()) == 1
    assert batch.captures().loc[0, "capture_id"].startswith("capture-")
    first = Capture(make_har(), "one", metadata())
    second = Capture(make_har(), "two", metadata())
    with pytest.raises(ValueError, match="Duplicate HAR"):
        HarBatch([first, second])
    allowed = HarBatch([first, second], duplicate_policy="allow")
    assert "duplicate_capture" in allowed.quality_report()["code"].tolist()
    with pytest.raises(ValueError, match="Duplicate HAR"):
        allowed.compare(sample_batch(2))
    with pytest.raises(ValueError, match="capture_id"):
        HarBatch([first, Capture(make_har(1), "one")])


def test_report_mode_keeps_original_ids_and_value_free_errors():
    source = make_har(count=3)
    source["log"]["entries"][0]["startedDateTime"] = "PRIVATE_MARKER"
    source["log"]["entries"][1]["response"]["headersSize"] = -1
    analyzer = HarAnalyzer(source, validation="report", redaction=RedactionPolicy())
    assert analyzer.requests()["request_id"].tolist() == [1, 2]
    assert analyzer.rejected_entries()["request_id"].tolist() == [0]
    assert "PRIVATE_MARKER" not in analyzer.quality_report().to_json()
    assert "unknown_measurement" in analyzer.quality_report()["code"].tolist()
    assert analyzer.summary().loc[0, "rejected_entry_count"] == 1
    ax = analyzer.plot_request(2)
    assert ax.get_yticklabels()[0].get_text().startswith("2:")
    plt.close(ax.figure)
    with pytest.raises(ValueError, match="entry 0"):
        HarAnalyzer(source)


@pytest.mark.parametrize("value", [-2, float("inf"), "PRIVATE_MARKER", True])
def test_invalid_measurements_are_rejected_not_defaulted(value):
    source = make_har()
    source["log"]["entries"][0]["time"] = value
    analyzer = HarAnalyzer(source, validation="report")
    assert analyzer.requests().empty
    assert len(analyzer.rejected_entries()) == 1
    assert "PRIVATE_MARKER" not in analyzer.rejected_entries().to_json()


def test_quality_reports_timing_inconsistency_and_missing_data():
    source = make_har()
    entry = source["log"]["entries"][0]
    entry["timings"]["ssl"] = 10
    entry["timings"]["wait"] = 80
    entry["response"]["content"]["compression"] = 200
    entry["response"]["bodySize"] = -1
    analyzer = HarAnalyzer(source)
    codes = set(analyzer.quality_report()["code"])
    assert {
        "ssl_exceeds_connect",
        "timing_sum_mismatch",
        "invalid_compression_sizes",
        "unknown_measurement",
    } <= codes
    assert analyzer.quality_summary()["count"].sum() == len(analyzer.quality_report())
    entry.pop("time")
    assert HarAnalyzer(source).summary().loc[0, "wall_time_is_partial"]


def test_default_batch_redaction_applies_to_all_report_urls():
    source = make_har()
    entry = source["log"]["entries"][0]
    entry["request"]["url"] = (
        "https://user:PRIVATE_MARKER@example.test/users/123?token=PRIVATE_MARKER#PRIVATE_MARKER"
    )
    entry["request"]["headers"] = [{"name": "Authorization", "value": "PRIVATE_MARKER"}]
    entry["request"]["postData"] = {"text": '{"password": "PRIVATE_MARKER"}'}
    entry["response"]["headers"] = [{"name": "ETag", "value": "PRIVATE_MARKER"}]
    batch = HarBatch([Capture(source)])
    assert batch.requests().loc[0, "url"] == "https://example.test/users/123"
    assert "PRIVATE_MARKER" not in batch.requests().to_json()
    assert "PRIVATE_MARKER" not in batch.endpoints().to_json()
    assert "fingerprint" not in batch.requests().columns
    assert pd.isna(batch.requests().loc[0, "etag"])
    assert HarAnalyzer(source).requests().loc[0, "etag"] == "PRIVATE_MARKER"


def test_opt_in_enrichment_and_path_redaction():
    source = make_har()
    entry = source["log"]["entries"][0]
    entry["request"].update(
        url="https://example.test/users/123?page=1&page=2&token=PRIVATE_MARKER",
        postData={
            "text": '{"event": {"type": "purchase"}, "password": "PRIVATE_MARKER"}'
        },
        headers=[
            {"name": "X-Request-ID", "value": "request-123"},
            {"name": "traceparent", "value": "00-" + "1" * 32 + "-" + "2" * 16 + "-01"},
            {"name": "Authorization", "value": "PRIVATE_MARKER"},
        ],
    )
    policy = RedactionPolicy(
        allowed_query_parameters=("page",),
        path_redactions=((r"/users/\d+", "/users/{id}"),),
    )
    normalizer = EndpointNormalizer(
        [EndpointRule(r"/users/\d+", "/users/{id}")],
        query_dimensions=("page",),
    )
    config = EnrichmentConfig(
        query_parameters=("page",),
        request_headers=("x-request-id",),
        payload_fields=("event.type",),
        operation_field="event.type",
        trace_context=True,
        correlation_header="x-request-id",
    )
    analyzer = HarAnalyzer(
        source, redaction=policy, enrichment=config, normalizer=normalizer
    )
    row = analyzer.requests().iloc[0]
    assert row["operation"] == "purchase"
    assert row["trace_id"] == "1" * 32
    assert row["span_id"] == "2" * 16
    assert row["correlation_id"] == "request-123"
    assert json.loads(row["query_parameters_json"]) == {"page": ["1", "2"]}
    assert json.loads(row["payload_fields_json"]) == {"event.type": "purchase"}
    assert row["endpoint_rule"] == "/users/{id}"
    assert "123" not in row["normalized_endpoint"]
    assert "PRIVATE_MARKER" not in analyzer.requests().to_json()
    with pytest.raises(ValueError, match="approved"):
        HarAnalyzer(source, redaction=RedactionPolicy(), enrichment=config)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"request_headers": ("authorization",)},
        {"payload_fields": ("user.password",)},
        {"query_parameters": ("access_token",)},
        {"correlation_header": "cookie"},
    ],
)
def test_secret_fields_cannot_be_enriched(kwargs):
    with pytest.raises(ValueError, match="Secret"):
        EnrichmentConfig(**kwargs)


def test_invalid_payload_and_trace_are_visible_quality_issues():
    source = make_har()
    entry = source["log"]["entries"][0]
    entry["request"]["postData"] = {"text": "not JSON"}
    entry["request"]["headers"] = [{"name": "traceparent", "value": "invalid"}]
    analyzer = HarAnalyzer(
        source,
        enrichment=EnrichmentConfig(payload_fields=("event.type",), trace_context=True),
    )
    assert {"invalid_json_payload", "invalid_traceparent"} <= set(
        analyzer.quality_report()["code"]
    )
    entry["request"]["postData"]["text"] = (
        '{"event": {"type": {"nested": "PRIVATE_MARKER"}}}'
    )
    assert (
        "non_scalar_payload_field"
        in HarAnalyzer(
            source,
            enrichment=EnrichmentConfig(payload_fields=("event.type",)),
        )
        .quality_report()["code"]
        .tolist()
    )


def test_openapi_rules_are_method_host_scoped_and_literal_first():
    spec = {"paths": {"/users/{id}": {"get": {}}, "/users/me": {"get": {}}}}
    normalizer = EndpointNormalizer.from_openapi(
        spec, host="example.test", base_path="/api"
    )
    assert normalizer.normalize("https://example.test/api/users/123", "GET")[
        0
    ].endswith("/api/users/{id}")
    assert (
        normalizer.normalize("https://example.test/api/users/me", "GET")[1]
        == "/api/users/me"
    )
    assert normalizer.normalize("https://example.test/api/users/123", "POST")[1] is None
    assert normalizer.normalize("https://other.test/api/users/123", "GET")[1] is None
    with pytest.raises(ValueError, match="paths"):
        EndpointNormalizer.from_openapi({})


def test_normalized_statistics_separate_methods_and_use_byte_weights():
    source = make_har(count=3)
    entries = source["log"]["entries"]
    entries[0]["_fromDiskCache"] = True
    entries[1]["response"].update(status=304, bodySize=0)
    entries[2]["response"].update(bodySize=900, content={"size": 1000})
    entries[2]["request"]["method"] = "POST"
    analyzer = HarAnalyzer(source)
    stats = analyzer.statistics(["normalized_endpoint"])
    assert set(stats["method"]) == {"GET", "POST"}
    # Compare two non-bodyless requests as one operation to exercise weighting.
    entries[1]["response"].update(status=200, bodySize=900, content={"size": 1000})
    entries[2]["response"]["status"] = 304
    entries[2]["request"]["method"] = "GET"
    metrics = HarBatch([Capture(source)]).endpoints().iloc[0]
    assert metrics["compression_savings_pct_weighted"] == pytest.approx(
        100 * 150 / 1100
    )
    assert metrics["compression_pair_count"] == 2
    assert metrics["unknown_cache_count"] == 1
    assert metrics["cache_hit_rate_known"] == 0.5
    assert metrics["cache_evidence_coverage"] == pytest.approx(2 / 3)


def test_per_capture_counts_include_captures_without_the_endpoint():
    batch = HarBatch(
        [
            Capture(make_har(), "one", metadata()),
            Capture({"log": {"entries": []}}, "empty", metadata()),
        ]
    )
    assert batch.endpoints().loc[0, "capture_count"] == 2
    assert batch.endpoints().loc[0, "request_count_per_capture"] == 0.5
    assert batch.endpoints().loc[0, "response_bytes_per_capture"] == 35


def test_release_comparison_matches_conditions_not_version():
    baseline = sample_batch()
    candidate = sample_batch(2, duration=150, version="2")
    comparison = candidate.compare(baseline, metrics=("p95_duration_ms",))
    row = comparison.iloc[0]
    assert row["baseline_value"] == 100
    assert row["candidate_value"] == 150
    assert row["relative_delta_pct"] == 50
    assert row["baseline_sample_count"] == 40
    assert row["baseline_capture_count"] == 2
    assert row["status"] == "comparable"
    assert row["is_regression"]
    with pytest.raises(ValueError, match="configurations"):
        HarBatch([Capture(make_har(5), metadata=metadata())], redaction=None).compare(
            baseline
        )


def test_comparison_sample_coverage_and_zero_baseline_gates():
    low_sample = sample_batch(2, count=1)
    row = low_sample.compare(sample_batch(), metrics=("p95_duration_ms",)).iloc[0]
    assert row["status"] == "insufficient_data"
    assert pd.isna(row["is_regression"])
    baseline, candidate = sample_batch(), sample_batch(2, status=500)
    row = candidate.compare(baseline, metrics=("error_rate",)).iloc[0]
    assert row["status"] == "undefined_relative_change"
    row = candidate.compare(
        baseline,
        metrics=("error_rate",),
        thresholds={
            "error_rate": RegressionThreshold(relative_pct=None, absolute=0.05)
        },
    ).iloc[0]
    assert row["is_regression"]
    row = sample_batch(4).compare(baseline, metrics=("error_rate",)).iloc[0]
    assert row["status"] == "comparable"
    assert not row["is_regression"]
    source = make_har(6, count=20)
    for entry in source["log"]["entries"][:10]:
        entry.pop("time")
    partial = HarBatch([Capture(source, metadata=metadata())])
    row = partial.compare(
        baseline,
        metrics=("p95_duration_ms",),
        minimum_samples=1,
        minimum_captures=1,
    ).iloc[0]
    assert row["status"] == "insufficient_data"
    assert row["candidate_coverage"] == 0.5


def test_unmatched_conditions_are_not_regressions():
    baseline = sample_batch()
    candidate = HarBatch(
        [Capture(make_har(5, count=20), metadata=metadata(environment="other"))]
    )
    comparison = candidate.compare(baseline, metrics=("p95_duration_ms",))
    assert set(comparison["status"]) == {"new_or_unmatched", "removed_or_unmatched"}
    assert comparison["is_regression"].isna().all()
    with pytest.raises(ValueError, match="metadata"):
        HarBatch([Capture(make_har(6))]).compare(baseline)


def test_pages_concurrency_and_inferred_request_relationships():
    source = make_har(count=3)
    entries = source["log"]["entries"]
    start = pd.Timestamp(entries[0]["startedDateTime"])
    source["log"]["pages"] = [
        {
            "id": "page-1",
            "title": "PRIVATE_MARKER",
            "startedDateTime": start.isoformat(),
            "pageTimings": {"onContentLoad": 120, "onLoad": 250},
        }
    ]
    for index, entry in enumerate(entries):
        entry["pageref"] = "page-1"
        entry["startedDateTime"] = (
            start + pd.Timedelta(milliseconds=index * 50)
        ).isoformat()
    analyzer = HarAnalyzer(source, redaction=RedactionPolicy())
    concurrency = analyzer.concurrency()
    assert concurrency["active_requests"].max() == 2
    assert concurrency["active_requests"].iloc[-1] == 0
    assert analyzer.journeys().loc[0, "wall_time_ms"] == 200
    assert analyzer.journeys().loc[0, "on_load_ms"] == 250
    assert "PRIVATE_MARKER" not in analyzer.pages().to_json()
    entries[0]["response"].update(status=302, redirectURL="/next")
    entries[0]["time"] = 20
    entries[1]["request"]["url"] = "https://example.test/next"
    entries[2]["_initiator"] = {"type": "script", "url": "https://example.test/next"}
    batch = HarBatch([Capture(source)])
    links = batch.dependencies()
    assert set(links["relationship"]) == {"redirect", "initiator"}
    assert links["inferred"].all()
    assert (
        batch.journeys().loc[0, "capture_id"] == batch.captures().loc[0, "capture_id"]
    )


def test_repeated_requests_are_inferred_and_payload_sensitive():
    source = make_har(count=3)
    entries = source["log"]["entries"]
    entries[0]["response"]["status"] = 500
    entries[2]["request"]["postData"] = {"text": '{"operation": "different"}'}
    patterns = HarAnalyzer(source).patterns(window_ms=1000)
    assert len(patterns) == 1
    assert patterns.loc[0, "pattern"] == "possible_retry"
    assert patterns.loc[0, "inferred"]
    assert patterns.loc[0, "gap_ms"] == 100
    assert HarAnalyzer(source).patterns(window_ms=1).empty
    with pytest.raises(ValueError, match="window"):
        HarAnalyzer(source).patterns(window_ms=-1)


def test_parquet_roundtrip_versioned_schemas_and_safe_contents(tmp_path):
    source = make_har()
    source["log"]["entries"][0]["request"]["url"] += "?token=PRIVATE_MARKER"
    batch = HarBatch([Capture(source, "run-1", metadata())])
    directory = tmp_path / "bundle"
    manifest_path = batch.export_parquet(directory)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "1.0"
    assert manifest["redacted"]
    frames = read_parquet_bundle(directory)
    assert {
        "requests",
        "captures",
        "quality",
        "rejected",
        "pages",
        "endpoints",
        "statistics",
        "journeys",
        "concurrency",
        "patterns",
        "dependencies",
    } == set(frames)
    assert frames["requests"].loc[0, "capture_id"] == "run-1"
    assert str(frames["requests"]["started_at"].dtype).startswith(
        "timestamp[ns, tz=UTC]"
    )
    assert all("PRIVATE_MARKER" not in frame.to_json() for frame in frames.values())
    assert manifest["tables"]["requests"]["row_count"] == len(frames["requests"])
    with pytest.raises(FileExistsError):
        batch.export_parquet(directory)
    manifest["schema_version"] = "999"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="schema version"):
        read_parquet_bundle(directory)


def test_empty_bundles_have_the_same_arrow_schema(tmp_path):
    import pyarrow.parquet as pq

    for name, batch in (("empty", HarBatch([])), ("full", sample_batch())):
        batch.export_parquet(
            tmp_path / name, tables=("requests", "captures", "endpoints")
        )
    for table in ("requests", "captures", "endpoints"):
        assert pq.read_schema(tmp_path / "empty" / f"{table}.parquet").equals(
            pq.read_schema(tmp_path / "full" / f"{table}.parquet"),
            check_metadata=False,
        )
        assert pq.read_schema(tmp_path / "empty" / f"{table}.parquet").equals(
            table_schema(table),
            check_metadata=False,
        )


def test_parquet_integrity_and_atomic_failure(tmp_path, monkeypatch):
    import pyarrow.parquet as pq

    batch = sample_batch()
    directory = tmp_path / "valid"
    batch.export_parquet(directory, tables=("requests",))
    with (directory / "requests.parquet").open("ab") as handle:
        handle.write(b"changed")
    with pytest.raises(ValueError, match="Checksum"):
        read_parquet_bundle(directory)
    original = pq.write_table
    calls = []

    def failing_write(*args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise OSError("simulated write failure")
        return original(*args, **kwargs)

    monkeypatch.setattr(pq, "write_table", failing_write)
    with pytest.raises(OSError, match="simulated"):
        batch.export_parquet(tmp_path / "failed")
    assert not (tmp_path / "failed").exists()
    assert not list(tmp_path.glob(".harinsight-*"))


def test_unredacted_export_requires_explicit_consent(tmp_path):
    batch = HarBatch([Capture(make_har())], redaction=None)
    with pytest.raises(ValueError, match="allow_unredacted"):
        batch.export_parquet(tmp_path / "blocked")
    assert not (tmp_path / "blocked").exists()
    batch.export_parquet(
        tmp_path / "approved", allow_unredacted=True, tables=("requests",)
    )


def test_latency_capture_evidence_excludes_empty_runs():
    candidate = HarBatch(
        [
            Capture(make_har(5, count=20), "measured", metadata()),
            Capture({"log": {"entries": []}}, "empty", metadata()),
        ]
    )
    row = candidate.compare(sample_batch(), metrics=("p95_duration_ms",)).iloc[0]
    assert row["candidate_sample_count"] == 20
    assert row["candidate_capture_count"] == 1
    assert row["status"] == "insufficient_data"


def test_rejected_entries_gate_comparison_and_are_exported(tmp_path):
    source = make_har(5, count=40)
    for entry in source["log"]["entries"][:20]:
        entry["response"]["status"] = "PRIVATE_MARKER"
    candidate = HarBatch(
        [Capture(source, "partial", metadata())],
        validation="report",
    )
    row = candidate.compare(
        sample_batch(),
        metrics=("p95_duration_ms",),
        minimum_captures=1,
    ).iloc[0]
    assert row["status"] == "incomplete_capture"
    assert row["candidate_entry_coverage"] == 0.5
    assert pd.isna(row["is_regression"])
    candidate.export_parquet(tmp_path / "partial")
    frames = read_parquet_bundle(tmp_path / "partial")
    assert len(frames["rejected"]) == 20
    assert "PRIVATE_MARKER" not in frames["rejected"].to_json()


def test_unknown_journey_measurements_do_not_become_zero(tmp_path):
    source = make_har()
    source["log"]["entries"][0].pop("time")
    batch = HarBatch([Capture(source)])
    journey = batch.journeys().iloc[0]
    assert pd.isna(journey["peak_concurrency"])
    assert pd.isna(journey["wall_time_ms"])
    batch.export_parquet(tmp_path / "unknown")
    assert pd.isna(
        read_parquet_bundle(tmp_path / "unknown")["journeys"].loc[0, "peak_concurrency"]
    )


def test_invalid_optional_browser_fields_do_not_create_false_evidence():
    source = make_har()
    entry = source["log"]["entries"][0]
    entry["_fromCache"] = "false"
    entry["_initiator"] = {"url": {"invalid": "PRIVATE_MARKER"}}
    analyzer = HarAnalyzer(source)
    assert pd.isna(analyzer.requests().loc[0, "served_from_cache"])
    assert analyzer.dependencies().empty
    assert {"invalid_initiator", "invalid_browser_cache_flag"} <= set(
        analyzer.quality_report()["code"]
    )
    assert "PRIVATE_MARKER" not in analyzer.quality_report().to_json()


def test_nonfinite_payload_is_a_visible_enrichment_issue():
    source = make_har()
    source["log"]["entries"][0]["request"]["postData"] = {"text": '{"value": NaN}'}
    analyzer = HarAnalyzer(
        source, enrichment=EnrichmentConfig(payload_fields=("value",))
    )
    assert len(analyzer.requests()) == 1
    assert "invalid_json_payload" in analyzer.quality_report()["code"].tolist()


def test_nanosecond_timestamps_remain_lossless_in_parquet(tmp_path):
    source = make_har()
    source["log"]["entries"][0]["startedDateTime"] = "2026-11-30T08:00:00.123456789Z"
    source["log"]["entries"][0]["response"]["headers"] = [
        {"name": "Date", "value": "Mon, 30 Nov 2026 08:00:00 GMT"},
        {"name": "Cache-Control", "value": "max-age=60"},
    ]
    batch = HarBatch([Capture(source)])
    batch.export_parquet(tmp_path / "precise", tables=("requests",))
    frame = read_parquet_bundle(tmp_path / "precise")["requests"]
    assert frame.loc[0, "started_at"] == pd.Timestamp("2026-11-30T08:00:00.123456789Z")


def test_optional_parquet_dependency_has_actionable_error(tmp_path, monkeypatch):
    import builtins

    original = builtins.__import__

    def without_arrow(name, *args, **kwargs):
        if name == "pyarrow" or name.startswith("pyarrow."):
            raise ImportError("optional engine unavailable")
        return original(name, *args, **kwargs)

    batch = sample_batch()
    monkeypatch.setattr(builtins, "__import__", without_arrow)
    assert len(batch.requests()) == 40
    with pytest.raises(ImportError, match=r"harinsight\[parquet\]"):
        batch.export_parquet(tmp_path / "missing-engine")
    assert not (tmp_path / "missing-engine").exists()


def test_response_payload_and_server_correlation_are_opt_in():
    import base64

    source = make_har()
    entry = source["log"]["entries"][0]
    entry["response"]["content"].update(
        text=base64.b64encode(
            b'{"result": {"code": "ok"}, "password": "PRIVATE_MARKER"}'
        ).decode(),
        encoding="base64",
    )
    entry["response"]["headers"] = [{"name": "X-Request-ID", "value": "server-id"}]
    config = EnrichmentConfig(
        response_payload_fields=("result.code",), correlation_header="x-request-id"
    )
    analyzer = HarAnalyzer(source, enrichment=config)
    row = analyzer.requests().iloc[0]
    assert json.loads(row["response_payload_fields_json"]) == {"result.code": "ok"}
    assert row["correlation_id"] == "server-id"
    assert "PRIVATE_MARKER" not in analyzer.requests().to_json()
    assert pd.isna(
        HarAnalyzer(source).requests().loc[0, "response_payload_fields_json"]
    )
    entry["response"]["content"]["text"] = "not base64"
    assert (
        "invalid_json_payload"
        in HarAnalyzer(source, enrichment=config).quality_report()["code"].tolist()
    )


def test_exporter_and_browser_version_provenance():
    source = make_har()
    source["log"].update(
        version="1.2",
        browser={"name": "Chrome", "version": "132"},
        creator={"name": "exporter", "version": "1"},
    )
    row = HarBatch([Capture(source)]).captures().iloc[0]
    assert row["browser"] == "Chrome"
    assert row["browser_version"] == "132"
    assert row["creator_name"] == "exporter"
    assert row["creator_version"] == "1"
    assert row["har_version"] == "1.2"


def test_non_http_urls_and_allowed_referrers_do_not_leak_credentials():
    source = make_har()
    entry = source["log"]["entries"][0]
    entry["request"]["url"] = "data:text/plain,PRIVATE_MARKER"
    entry["request"]["headers"] = [
        {
            "name": "Referer",
            "value": "https://user:PRIVATE_MARKER@example.test/?token=PRIVATE_MARKER",
        }
    ]
    row = (
        HarBatch(
            [Capture(source)], enrichment=EnrichmentConfig(request_headers=("referer",))
        )
        .requests()
        .iloc[0]
    )
    assert row["url"] == "data:redacted"
    assert json.loads(row["request_headers_json"]) == {
        "referer": "https://example.test/"
    }
    assert "PRIVATE_MARKER" not in row.to_json()


def test_empty_inputs_still_validate_options_and_are_comparable():
    with pytest.raises(ValueError, match="approved"):
        HarBatch([], enrichment=EnrichmentConfig(query_parameters=("page",)))
    with pytest.raises(ValueError, match="window"):
        HarBatch([]).patterns(window_ms=-1)
    with pytest.raises(TypeError, match="sequences"):
        EnrichmentConfig(payload_fields="event.type")
    empty = HarBatch([])
    assert empty.compare(empty, metrics=("p95_duration_ms",)).empty


def test_invalid_cache_headers_are_reported_not_assumed_fresh():
    source = make_har()
    source["log"]["entries"][0]["response"]["headers"] = [
        {"name": "Date", "value": "invalid"},
        {"name": "Age", "value": "invalid"},
        {"name": "Cache-Control", "value": "max-age=invalid"},
    ]
    analyzer = HarAnalyzer(source)
    assert {"invalid_http_date", "invalid_cache_age", "invalid_cache_directive"} <= set(
        analyzer.quality_report()["code"]
    )
    assert pd.isna(analyzer.caching().loc[0, "is_fresh"])


def test_privacy_switches_cannot_be_enabled_by_string_false(tmp_path):
    with pytest.raises(TypeError, match="booleans"):
        RedactionPolicy(include_etags="false")
    with pytest.raises(TypeError, match="boolean"):
        EnrichmentConfig(trace_context="false")
    batch = HarBatch([Capture(make_har())], redaction=None)
    with pytest.raises(TypeError, match="boolean"):
        batch.export_parquet(tmp_path / "unsafe", allow_unredacted="false")
    assert not (tmp_path / "unsafe").exists()


def test_invalid_analysis_configuration_fails_before_quarantine():
    with pytest.raises(TypeError, match="Endpoint"):
        EndpointRule(r"/users/\d+", "/users/{id}", method=42)
    with pytest.raises(TypeError, match="EndpointRule"):
        EndpointNormalizer(["invalid-rule"])
    with pytest.raises(TypeError, match="sequence"):
        HarBatch([]).statistics(False)
    with pytest.raises(TypeError, match="cohort"):
        sample_batch(2).compare(sample_batch(), match_on=None)
    with pytest.raises(ValueError, match="coverage"):
        sample_batch(2).compare(sample_batch(), minimum_coverage=False)


def test_repeated_allowlisted_headers_preserve_all_values():
    source = make_har()
    source["log"]["entries"][0]["response"]["headers"] = [
        {"name": "Server-Timing", "value": "db;dur=1"},
        {"name": "server-timing", "value": "app;dur=2"},
    ]
    row = (
        HarAnalyzer(
            source,
            enrichment=EnrichmentConfig(response_headers=("server-timing",)),
        )
        .requests()
        .iloc[0]
    )
    assert json.loads(row["response_headers_json"]) == {
        "server-timing": "db;dur=1, app;dur=2",
    }
