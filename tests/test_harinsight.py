import copy
import json

import matplotlib
import pandas as pd
import pytest

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from harinsight import HarAnalyzer  # noqa: E402


@pytest.fixture
def capture():
    first = {
        "startedDateTime": "2026-11-30T10:00:00+02:00",
        "time": 100,
        "request": {
            "method": "GET",
            "url": "https://example.test/assets/app.js?v=1#top",
            "headers": [],
            "headersSize": 80,
            "bodySize": 0,
        },
        "response": {
            "status": 200,
            "headers": [
                {"name": "Content-Encoding", "value": "gzip"},
                {"name": "Cache-Control", "value": "public"},
                {"name": "cache-control", "value": "max-age=60"},
                {"name": "Date", "value": "Mon, 30 Nov 2026 08:00:00 GMT"},
                {"name": "Age", "value": "10"},
                {"name": "ETag", "value": '"test"'},
            ],
            "headersSize": 100,
            "bodySize": 250,
            "content": {"size": 1000, "mimeType": "text/javascript"},
        },
        # Deliberately shuffled, with an extra nonstandard phase.
        "timings": {
            "receive": 20,
            "ssl": 5,
            "wait": 50,
            "dns": 5,
            "send": 5,
            "connect": 10,
            "blocked": 10,
            "_blocked_queueing": 2,
        },
    }
    second = copy.deepcopy(first)
    second["startedDateTime"] = "2026-11-30T08:00:00.050Z"
    second["time"] = 200
    second["request"]["url"] = "https://example.test/assets/app.js?v=2"
    second["request"]["headersSize"] = -1
    second["response"]["headersSize"] = -1
    second["response"]["bodySize"] = -1
    second["response"]["headers"] = []
    second["response"]["_transferSize"] = 0
    second["_fromDiskCache"] = True
    second["timings"] = {"wait": 200, "dns": -1}
    return {"log": {"entries": [first, second]}}


def test_input_forms_and_frame_isolation(capture, tmp_path):
    path = tmp_path / "session.har"
    path.write_text("\ufeff" + json.dumps(capture), encoding="utf-8")
    expected = HarAnalyzer(capture).requests()
    for source in (path, str(path), json.dumps(capture)):
        pd.testing.assert_frame_equal(HarAnalyzer(source).requests(), expected)
    analyzer = HarAnalyzer(capture)
    modified = analyzer.requests()
    modified.loc[0, "duration_ms"] = 1234
    assert analyzer.requests().loc[0, "duration_ms"] == 100
    assert capture["log"]["entries"][0]["time"] == 100


def test_timing_offsets_statistics_and_overlap(capture):
    analyzer = HarAnalyzer(capture)
    frame = analyzer.timings()
    assert str(frame["started_at"].dt.tz) == "UTC"
    assert frame["start_ms"].tolist() == [0, 50]
    assert frame.loc[0, "ssl_ms"] == 5
    assert frame.loc[0, "receive_ms"] == 20
    assert pd.isna(frame.loc[1, "dns_ms"])
    summary = analyzer.summary().iloc[0]
    assert summary["total_duration_ms"] == 300
    assert summary["wall_time_ms"] == 250
    stats = analyzer.statistics().set_index("metric")
    assert stats.loc["duration_ms", "mean"] == 150
    assert stats.loc["duration_ms", "p95"] == 195
    assert stats.loc["dns_ms", "count"] == 1
    assert stats.loc["dns_ms", "missing_count"] == 1
    assert pd.isna(stats.loc["dns_ms", "std"])
    assert len(analyzer.statistics("endpoint")["endpoint"].unique()) == 1
    with pytest.raises(ValueError, match="group_by"):
        analyzer.statistics("nonexistent")


def test_size_and_compression_measurements(capture):
    analyzer = HarAnalyzer(capture)
    sizes = analyzer.sizes()
    assert sizes.loc[0, "response_transfer_bytes"] == 350
    assert sizes.loc[0, "compression_saved_bytes"] == 750
    assert sizes.loc[0, "compression_ratio"] == 0.25
    assert sizes.loc[0, "compression_savings_pct"] == 75
    assert sizes.loc[0, "is_compressed"]
    assert pd.isna(sizes.loc[1, "request_bytes"])
    assert pd.isna(sizes.loc[1, "compression_ratio"])
    assert pd.isna(sizes.loc[1, "is_compressed"])
    assert sizes.loc[1, "response_transfer_bytes"] == 0
    assert analyzer.summary().loc[0, "missing_request_bytes_count"] == 1
    assert analyzer.summary().loc[0, "total_request_bytes"] == 80
    assert analyzer.summary().loc[0, "total_response_transfer_bytes"] == 350


def test_explicit_compression_and_negative_savings(capture):
    entry = capture["log"]["entries"][0]
    entry["response"]["content"]["compression"] = 500
    assert HarAnalyzer(capture).sizes().loc[0, "compression_ratio"] == 0.5
    entry["response"]["content"]["compression"] = -100
    assert HarAnalyzer(capture).sizes().loc[
        0, "compression_savings_pct"
    ] == pytest.approx(-10)
    entry["response"]["content"]["size"] = 0
    assert pd.isna(HarAnalyzer(capture).sizes().loc[0, "compression_ratio"])


def test_cached_zero_body_is_not_assumed_to_be_compression(capture):
    entry = capture["log"]["entries"][1]
    entry["response"]["bodySize"] = 0
    sizes = HarAnalyzer(capture).sizes()
    assert pd.isna(sizes.loc[1, "compression_saved_bytes"])
    assert pd.isna(sizes.loc[1, "compression_ratio"])


@pytest.mark.parametrize("status,method", [(304, "GET"), (204, "GET"), (200, "HEAD")])
def test_bodyless_responses_have_no_compression_ratio(capture, status, method):
    entry = capture["log"]["entries"][0]
    entry["response"]["status"] = status
    entry["request"]["method"] = method
    entry["response"]["bodySize"] = 0
    sizes = HarAnalyzer(capture).sizes()
    assert pd.isna(sizes.loc[0, "compression_ratio"])
    assert pd.isna(sizes.loc[0, "compression_saved_bytes"])


def test_cache_evidence_and_private_freshness(capture):
    analyzer = HarAnalyzer(capture)
    cache = analyzer.caching()
    assert cache.loc[0, "cache_control"] == "public, max-age=60"
    assert cache.loc[0, "cache_policy"] == "public"
    assert cache.loc[0, "freshness_remaining_seconds"] == pytest.approx(49.9)
    assert cache.loc[0, "is_fresh"]
    assert pd.isna(cache.loc[0, "served_from_cache"])
    assert cache.loc[1, "cache_source"] == "disk"
    assert cache.loc[1, "served_from_cache"]
    assert analyzer.summary().loc[0, "cache_hit_count"] == 1
    assert analyzer.summary().loc[0, "unknown_cache_count"] == 1
    capture["log"]["entries"][0]["response"]["headers"][1]["value"] = (
        'private="field1,field2", no-cache, s-maxage=300'
    )
    cache = HarAnalyzer(capture).caching()
    assert cache.loc[0, "requires_revalidation"]
    assert not cache.loc[0, "is_fresh"]
    assert cache.loc[0, "freshness_lifetime_seconds"] == 60


def test_cache_expiry_invalid_headers_and_revalidation(capture):
    entry = capture["log"]["entries"][0]
    entry["response"]["headers"] = [
        {"name": "Date", "value": "Mon, 30 Nov 2026 08:00:00 GMT"},
        {"name": "Expires", "value": "Mon, 30 Nov 2026 08:01:00 GMT"},
    ]
    assert HarAnalyzer(capture).caching().loc[0, "freshness_lifetime_seconds"] == 60
    entry["response"]["headers"][1]["value"] = "not-a-date"
    assert pd.isna(HarAnalyzer(capture).caching().loc[0, "is_fresh"])
    entry["response"]["status"] = 304
    cache = HarAnalyzer(capture).caching()
    assert cache.loc[0, "revalidated"]
    assert not cache.loc[0, "served_from_cache"]
    assert cache.loc[0, "cache_source"] == "revalidated"
    entry["request"]["headers"] = [{"name": "CACHE-CONTROL", "value": "no-store"}]
    assert HarAnalyzer(capture).caching().loc[0, "no_store"]


def test_age_without_date_and_smaxage_do_not_claim_browser_freshness(capture):
    entry = capture["log"]["entries"][0]
    entry["response"]["headers"] = [
        {"name": "Cache-Control", "value": "s-maxage=100"},
        {"name": "Age", "value": "0"},
    ]
    assert pd.isna(HarAnalyzer(capture).caching().loc[0, "freshness_lifetime_seconds"])
    entry["response"]["headers"][0]["value"] = "max-age=100"
    assert pd.isna(HarAnalyzer(capture).caching().loc[0, "is_fresh"])


def test_endpoint_grouping_preserves_method_host_and_path(capture):
    analyzer = HarAnalyzer(capture)
    endpoints = analyzer.endpoints()
    assert len(endpoints) == 1
    assert endpoints.loc[0, "endpoint"] == "https://example.test/assets/app.js"
    assert endpoints.loc[0, "request_count"] == 2
    assert endpoints.loc[0, "p95_duration_ms"] == 195
    assert endpoints.loc[0, "total_response_bytes"] == 350
    second = capture["log"]["entries"][1]
    for url, method in (
        ("https://other.test/assets/app.js", "GET"),
        ("https://example.test/assets/other.js", "GET"),
        ("https://example.test/assets/app.js", "POST"),
    ):
        second["request"].update(url=url, method=method)
        assert len(HarAnalyzer(capture).endpoints()) == 2
    second["request"].update(
        url="https://user:secret@EXAMPLE.test/assets/app.js", method="GET"
    )
    assert len(HarAnalyzer(capture).endpoints()) == 1


def test_empty_har_and_missing_optional_fields(capture):
    empty = HarAnalyzer({"log": {"entries": []}})
    assert empty.requests().empty
    assert empty.endpoints().empty
    assert empty.timings().empty
    assert empty.sizes().empty
    assert empty.caching().empty
    assert empty.summary().loc[0, "request_count"] == 0
    assert empty.summary().loc[0, "wall_time_ms"] == 0
    assert pd.isna(empty.summary().loc[0, "total_response_transfer_bytes"])
    assert empty.statistics().set_index("metric").loc["duration_ms", "count"] == 0
    assert empty.statistics("endpoint").empty
    entry = capture["log"]["entries"][0]
    entry.pop("timings")
    entry["response"] = {"status": 200}
    entry["request"] = {"url": "https://example.test/", "method": "GET"}
    analyzer = HarAnalyzer({"log": {"entries": [entry]}})
    assert pd.isna(analyzer.sizes().loc[0, "response_transfer_bytes"])
    assert pd.isna(analyzer.statistics().set_index("metric").loc["ssl_ms", "sum"])


@pytest.mark.parametrize(
    "source,exception",
    [
        ({}, ValueError),
        ({"log": {}}, ValueError),
        ({"log": {"entries": {}}}, ValueError),
        ({"log": {"entries": [{}]}}, ValueError),
        (42, TypeError),
    ],
)
def test_invalid_input_is_explicit(source, exception):
    with pytest.raises(exception):
        HarAnalyzer(source)


def test_invalid_measurement_and_timestamp_include_entry_index(capture):
    capture["log"]["entries"][1]["time"] = "fast"
    with pytest.raises(ValueError, match="entry 1"):
        HarAnalyzer(capture)
    capture["log"]["entries"][1]["time"] = 200
    capture["log"]["entries"][1]["startedDateTime"] = "yesterday"
    with pytest.raises(ValueError, match="entry 1"):
        HarAnalyzer(capture)


def test_plots_render_without_double_counting_ssl(capture, tmp_path):
    analyzer = HarAnalyzer(capture)
    ax = analyzer.plot_request(0)
    # Six additive phases plus the total-duration outline, never seven phases.
    assert len(ax.patches) == 7
    assert sum(patch.get_width() for patch in ax.patches[:-1]) == 100
    assert ax.patches[-1].get_width() == 100
    for name, plot in (
        ("request", ax),
        ("waterfall", analyzer.plot_waterfall()),
        ("endpoints", analyzer.plot_endpoints(top=1)),
    ):
        path = tmp_path / f"{name}.png"
        plot.figure.savefig(path, bbox_inches="tight")
        assert path.stat().st_size > 1000
        plt.close(plot.figure)
    fig, custom_ax = plt.subplots()
    assert analyzer.plot_request(1, ax=custom_ax) is custom_ax
    assert [label.get_text() for label in custom_ax.get_legend().get_texts()] == [
        "wait"
    ]
    plt.close(fig)
    for entry in capture["log"]["entries"]:
        entry.pop("timings")
    no_phases = HarAnalyzer(capture).plot_waterfall()
    assert no_phases.get_legend() is None
    plt.close(no_phases.figure)
    for ids in ([], [10], [True], ["0"]):
        with pytest.raises(ValueError, match="request_ids"):
            analyzer.plot_waterfall(ids)
    for top in (0, -1, True, 1.5):
        with pytest.raises(ValueError, match="top"):
            analyzer.plot_endpoints(top=top)
    empty = HarAnalyzer({"log": {"entries": []}})
    with pytest.raises(ValueError, match="empty"):
        empty.plot_waterfall()
    with pytest.raises(ValueError, match="durations"):
        empty.plot_endpoints()
