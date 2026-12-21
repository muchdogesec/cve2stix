from unittest.mock import patch, MagicMock
import pytest
import requests

from cve2stix.nvd import fetch_nvd_api


def page(offset, ids, total=2):
    return MagicMock(json=lambda: {
        "startIndex": offset, "resultsPerPage": len(ids), "totalResults": total,
        "vulnerabilities": [{"cve": {"id": ident}} for ident in ids],
    })


@pytest.fixture
def get():
    with patch("requests.Session.get") as get, patch("time.sleep"):
        yield get


def fetch():
    return list(fetch_nvd_api("https://services.nvd.nist.gov/rest/json/cves/2.0/", {}))


def test_retry_same_offset_then_resume(get):
    get.side_effect = [page(0, ["A"]), requests.Timeout(), page(1, []), page(1, ["B"])]
    assert len(fetch()) == 2
    assert [call.kwargs["params"]["startIndex"] for call in get.call_args_list] == [0, 1, 1, 1]
    assert all(call.kwargs["timeout"] for call in get.call_args_list)


@pytest.mark.parametrize("bad", [page(1, []), page(0, ["B"]), page(1, ["A"]), page(1, ["B"], 3)])
def test_never_accept_partial_or_overlapping_pages(get, bad):
    get.side_effect = [page(0, ["A"])] + [bad] * 4
    with pytest.raises(RuntimeError, match="offset 1"):
        fetch()
    assert get.call_count == 5


def test_zero_cve_day_is_retried_and_rejected(get):
    get.return_value = page(0, [], 0)
    with pytest.raises(RuntimeError, match="offset 0"):
        fetch()
    assert get.call_count == 4
