import pytest
from unittest.mock import patch, MagicMock
from datetime import UTC, datetime, timedelta, timezone

from cve2stix import main
from cve2stix.config import Config, FilterMode


@pytest.fixture(autouse=True)
def celery_always_eager(celery_eager):
    """
    Force Celery to run tasks synchronously in tests
    """
    yield


def test_main_runs_chord_flow(celery_always_eager, config):
    with (
        patch("cve2stix.main.clean_filesystem") as mock_clean,
        patch("cve2stix.main.cve_syncing_task.run") as mock_syncing,
        patch("cve2stix.main.preparing_results.run") as mock_prepare,
    ):
        # Arrange
        mock_result = MagicMock()
        mock_prepare.return_value = "prepared_result"
        start_date, end_date = datetime(2025, 7, 1, 0, 0, tzinfo=UTC), datetime(
            2025, 7, 12, 0, 0, tzinfo=UTC
        )
        # Act
        result = main.main(start_date, end_date, config=config)

        # Assert
        mock_clean.assert_called_once_with(config.file_system)
        assert mock_syncing.call_args[0][:2] == (
            start_date,
            end_date,
        )
        assert mock_prepare.called
        assert result == "prepared_result"


def test_parse_date_variants():
    # string
    s = main._parse_date("2025-07-01T12:00:00")
    assert s.year == 2025 and s.month == 7 and s.hour == 12

    # datetime
    d = datetime(2025, 7, 1, 12, 5, 1, tzinfo=timezone.utc)
    s2 = main._parse_date(d)
    assert s2 == d

    # date
    from datetime import date

    d3 = main._parse_date(date(2025, 7, 1))
    assert d3.year == 2025 and d3.month == 7


def test_fetch_data(config):
    with patch("cve2stix.main.fetch_url") as mock_fetch_url:
        config.filter_mode = FilterMode.MOD_DATE
        main.fetch_data(
            datetime(2025, 7, 1, tzinfo=timezone.utc),
            datetime(2025, 8, 1, tzinfo=timezone.utc),
            config,
        )
        mock_fetch_url.assert_called_once_with(
            "https://services.nvd.nist.gov/rest/json/cves/2.0/?lastModStartDate=2025-07-01T00%3A00%3A00Z&lastModEndDate=2025-08-01T00%3A00%3A00Z",
            config,
            main.parse_cve_api_response,
        )

        mock_fetch_url.reset_mock()
        config.filter_mode = FilterMode.PUB_DATE
        main.fetch_data(
            datetime(2025, 7, 1, tzinfo=timezone.utc),
            datetime(2025, 8, 1, tzinfo=timezone.utc),
            config,
        )
        mock_fetch_url.assert_called_once_with(
            "https://services.nvd.nist.gov/rest/json/cves/2.0/?pubStartDate=2025-07-01T00%3A00%3A00Z&pubEndDate=2025-08-01T00%3A00%3A00Z",
            config,
            main.parse_cve_api_response,
        )


@pytest.mark.parametrize("value", [
    "2026-12-20T23:59:59.999+00:00",
    "2026-12-20T23:59:59.999Z",
    "2026-12-21T01:59:59.999+02:00",
    datetime.fromisoformat("2026-12-20T18:59:59.999-05:00"),
])
def test_parse_date_normalizes_to_utc(value):
    parsed = main._parse_date(value)
    assert parsed.utcoffset() == timedelta(0)
    assert parsed == datetime(2026, 12, 20, 23, 59, 59, 999000, tzinfo=UTC)


def test_daily_recovery_uses_full_utc_day(monkeypatch, tmp_path, config):
    from urllib.parse import parse_qs, urlsplit

    monkeypatch.setenv("DAY_TO_PROCESS", "2026-12-20")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary"))
    with patch("boto3.client"):
        import daily_uploader as uploader

    ids = ["CVE-2026-12345"]
    with (
        patch.object(uploader, "Config", side_effect=lambda **kw: Config(
            file_system=config.file_system, **kw
        )),
        patch.object(uploader, "require_missing_manifest"),
        patch.object(uploader, "start_celery"),
        patch.object(main, "fetch_url", return_value=[
            {"vulnerabilities": [{"cve": {"id": ids[0]}}]}
        ]) as fetch,
        patch("cve2stix.celery.store_cve_in_bundle", return_value={"path": "output"}),
        patch.object(uploader, "publish_export") as publish,
    ):
        assert uploader.fetch(skip_existing=True) == 0

    fetch.assert_called_once()
    assert parse_qs(urlsplit(fetch.call_args.args[0]).query) == {
        "lastModStartDate": ["2026-12-20T00:00:00Z"],
        "lastModEndDate": ["2026-12-20T23:59:59.999Z"],
    }
    publish.assert_called_once_with(
        uploader.boto_client, uploader.bucket_name, "v2/2026-12/cves-20261220",
        "output", create_only=True, expected_ids=ids,
    )


def test_bad_timestamp_fails_before_cleanup(config):
    config.end_date = "2026-12-20T23:59:59.999+00:00junk"
    with patch.object(main, "clean_filesystem") as clean, pytest.raises(ValueError):
        main.main(config=config)
    clean.assert_not_called()
