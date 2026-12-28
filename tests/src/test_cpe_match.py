from datetime import datetime
import itertools
import random
from unittest.mock import patch

import pytest
from stix2 import Software, Indicator, Relationship
from pytz import timezone
from cve2stix import cpe_match


def test_unescape_cpe_string_returns_same_string():
    val = cpe_match.unescape_cpe_string(
        "cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*"
    )
    assert isinstance(val, str)
    assert "cpe:2.3:" in val


def test_get_matches_for_cve_id():
    criteria_matches = cpe_match.get_matches_for_cve("CVE-2010-1226")
    assert {c["matchCriteriaId"] for c in criteria_matches}.issuperset(
        [
            "B340EF28-D584-4A2B-B0BD-E2E99142C36D",
            "4926A18C-399F-490A-9CCD-F91C3062F278",
            "126EF22D-29BC-4366-97BC-B261311E6251",
            "51D3BE2B-5A01-4AD4-A436-0056B50A535D",
        ]
    )


def test_parse_cpe_matches(indicator_with_cpes):
    groupings, softwares, relationships, deprecations = cpe_match.parse_cpe_matches(
        indicator_with_cpes
    )
    assert {grouping["name"] for grouping in groupings} == {
        "cpe:2.3:o:apple:iphone_os:3.1.3:*:*:*:*:*:*:*",
        "cpe:2.3:o:apple:iphone_os:3.1:*:*:*:*:*:*:*",
        "cpe:2.3:h:apple:iphone:3gs:*:*:*:*:*:*:*",
        "cpe:2.3:h:apple:iphone:2g:*:*:*:*:*:*:*",
    }
    assert set(
        itertools.chain(*(grouping["object_refs"] for grouping in groupings))
    ).difference(["software--11111111-1111-4111-8111-111111111111"]) == {
        software["id"] for software in softwares
    }, "all software must appear in group.object_refs"
    assert (
        len(relationships) == 4
    ), "4 groups, 2 vulnerable and 2 non-vulnerable relationships expected"
    assert {r["id"] for r in relationships} == {
        "relationship--92a10487-063f-51b5-a9e3-b705df6dc962",
        "relationship--d1922af7-8ee0-5681-94d6-6ce4def160b3",
        "relationship--96943221-db48-5757-87b9-942c08212129",
        "relationship--3ad3537e-cc20-571d-9248-b63c23fc0b2b",
    }


def test_parse_cpe_matches_skips_one_unresolvable_match(indicator_with_cpes, caplog):
    broken = {"matchCriteriaId": "BROKEN-SWID"}
    good = {"matchCriteriaId": "GOOD-SWID"}
    grouping = {"id": "grouping--good", "name": "good"}
    software = {"id": "software--good"}

    with (
        patch.object(cpe_match, "get_matches_for_cve", return_value=[broken, good]),
        patch.object(
            cpe_match,
            "parse_objects_for_criteria",
            side_effect=[ValueError("SWID missing from NVD"), [grouping, software]],
        ),
        patch.object(cpe_match, "relate_indicator", return_value=["relationship"]),
        patch.object(cpe_match, "parse_deprecations", return_value=["deprecation"]),
    ):
        groupings, softwares, relationships, deprecations = (
            cpe_match.parse_cpe_matches(indicator_with_cpes)
        )

    assert groupings == [grouping]
    assert softwares == [software]
    assert relationships == ["relationship"]
    assert deprecations == ["deprecation"]
    assert "skipping unresolvable CPE match BROKEN-SWID" in caplog.text
    assert indicator_with_cpes.name in caplog.text

@pytest.fixture
def indicator_with_cpes():
    return Indicator(
        **{
            "created": "2010-04-01T22:30:00.360Z",
            "created_by_ref": "identity--562918ee-d5da-5579-b6a1-fae50cc6bad3",
            "description": 'The HTTP client functionality in Apple iPhone OS 3.1 on the iPhone 2G and 3.1.3 on the iPhone 3GS allows remote attackers to cause a denial of service (Safari, Mail, or Springboard crash) via a crafted innerHTML property of a DIV element, related to a "malformed character" issue.',
            "extensions": {
                "extension-definition--ad995824-2901-5f6e-890b-561130a239d4": {
                    "extension_type": "toplevel-property-extension"
                }
            },
            "external_references": [
                {
                    "source_name": "cve",
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2010-1226",
                    "external_id": "CVE-2010-1226",
                }
            ],
            "id": "indicator--02e44f54-182b-551d-b3c1-3ba098ed56a6",
            "indicator_types": ["compromised"],
            "modified": "2025-04-11T00:51:21.963Z",
            "name": "CVE-2010-1226",
            "object_marking_refs": [
                "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
                "marking-definition--562918ee-d5da-5579-b6a1-fae50cc6bad3",
            ],
            "pattern": "([software:cpe='cpe:2.3:h:apple:iphone:2g:*:*:*:*:*:*:*'] AND [software:cpe='cpe:2.3:o:apple:iphone_os:3.1:*:*:*:*:*:*:*']) OR ([software:cpe='cpe:2.3:h:apple:iphone:3gs:*:*:*:*:*:*:*'] AND [software:cpe='cpe:2.3:o:apple:iphone_os:3.1.3:*:*:*:*:*:*:*'])",
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "spec_version": "2.1",
            "type": "indicator",
            "valid_from": "2010-04-01T22:30:00.36Z",
            "x_cpes": {
                "not_vulnerable": [
                    {
                        "criteria": "cpe:2.3:h:apple:iphone:2g:*:*:*:*:*:*:*",
                        "matchCriteriaId": "B340EF28-D584-4A2B-B0BD-E2E99142C36D",
                    },
                    {
                        "criteria": "cpe:2.3:h:apple:iphone:3gs:*:*:*:*:*:*:*",
                        "matchCriteriaId": "4926A18C-399F-490A-9CCD-F91C3062F278",
                    },
                ],
                "vulnerable": [
                    {
                        "criteria": "cpe:2.3:o:apple:iphone_os:3.1:*:*:*:*:*:*:*",
                        "matchCriteriaId": "51D3BE2B-5A01-4AD4-A436-0056B50A535D",
                    },
                    {
                        "criteria": "cpe:2.3:o:apple:iphone_os:3.1.3:*:*:*:*:*:*:*",
                        "matchCriteriaId": "126EF22D-29BC-4366-97BC-B261311E6251",
                    },
                ],
            },
        }
    )


def test_stalled_swid_survives_bundle_export(tmp_path, indicator_with_cpes, caplog):
    from arango_cve_processor.tools.cpe_db import SwidTitleDB
    from cve2stix.chunked_store import ChunkedFileSystemStore
    from cve2stix.config import Config
    from cve2stix.stix_store import store_cve_in_bundle
    import json
    import zipfile
    from unittest.mock import Mock

    broken = {"cpeNameId": "B3AA3CF5-061E-4DB1-9809-073BD9A6900C",
              "cpeName": "cpe:2.3:a:monocms:monocms:2.1:-:*:*:*:*:*:*"}
    good = {"cpeNameId": "35AA69BC-792A-4056-873F-157682DDE10E",
            "cpeName": "cpe:2.3:a:monocms:monocms:2.0:-:*:*:*:*:*:*"}
    criterion = {
        "matchCriteriaId": "5FE9E741-9FA1-408C-88FC-572D6E9ABC9D",
        "criteria": "cpe:2.3:a:monocms:monocms:*:*:*:*:*:*:*:*",
        "matches": [broken, good],
        "status": "Active",
        "created": "2026-12-24T18:00:00.000",
        "lastModified": "2026-12-24T18:01:00.000",
    }
    archive = tmp_path / "dictionary.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("chunk.json", json.dumps({"products": []}))
    db = SwidTitleDB(archive)

    def response(products):
        return Mock(status_code=200, json=lambda: {
            "totalResults": 1, "startIndex": 0, "resultsPerPage": len(products),
            "products": products,
        })

    with (
        patch.object(SwidTitleDB, "_class_db", db),
        patch.object(cpe_match, "get_matches_for_cve", return_value=[criterion]),
        patch("requests.Session.get", side_effect=[
            response([]),
            response([{"cpe": {
                **good, "titles": [{"lang": "en", "title": "MonoCMS"}],
                "created": criterion["created"], "lastModified": criterion["lastModified"],
            }}]),
        ]) as get,
    ):
        for _ in range(2):
            groups, software, links, deprecated = cpe_match.parse_cpe_matches(indicator_with_cpes)
            assert len(links) == 1 and links[0]["target_ref"] == groups[0]["id"]
            assert deprecated == []
        assert get.call_count == 2
    assert criterion["matches"] == [broken, good]
    assert broken["cpeNameId"] in caplog.text

    store = ChunkedFileSystemStore(tmp_path)
    store.add_all(groups + software + links)
    store.end_chunk()
    cfg = Config()
    result = store_cve_in_bundle(tmp_path, ChunkedFileSystemStore.from_dir(tmp_path), "daily", cfg)
    bundle = json.loads((tmp_path / "daily" / result["bundles"][0]).read_bytes())
    by_swid = {o["swid"]: o for o in bundle["objects"] if o["type"] == "software"}
    pending, known = by_swid[broken["cpeNameId"]], by_swid[good["cpeNameId"]]
    assert pending["x_nvd_match_only"] is True
    assert pending["cpe"] == broken["cpeName"]
    assert "x_nvd_match_only" not in known
    assert known["name"] == "MonoCMS"
    group = next(o for o in bundle["objects"] if o["type"] == "grouping")
    assert group["object_refs"] == [pending["id"], known["id"]]
