from functools import lru_cache
from arango_cve_processor.tools.cpe_db import SwidTitleDB
from stix2 import Software, Relationship, Indicator, Grouping

from cve2stix.utils import fetch_url
from .config import DEFAULT_CONFIG as config
import logging
from stix2.patterns import StringConstant
from arango_cve_processor.tools.cpe import relate_indicator, parse_objects_for_criteria, parse_deprecations, generate_grouping_id


def unescape_cpe_string(cpe_string):
    return str(StringConstant(cpe_string))


def get_matches_for_cve(cve_id):
    criteria_data = []

    def parse(response, *args):
        for match_data in response.get("matchStrings", []):
            criteria_data.append(match_data["matchString"])

    fetch_url(
        url=config.CPE_MATCH_FEED_URL + f"?cveId={cve_id}",
        config=config,
        callback=parse,
    )
    return criteria_data


@lru_cache(maxsize=4096)
def _fetch_missing_swid(db, swid):
    # A full date-range refresh on each miss can itself take hundreds of
    # requests. Query only the missing ID and remember empty results per worker.
    try:
        return db.get_swid_from_api(swid) is not None
    except ValueError as exc:
        # Processor 1.4.17+ detects NVD's totalResults=1, products=[] response.
        if not str(exc).startswith("NVD pagination stalled"):
            raise
        return False


def _resolved_matches(match_data, cve_id):
    if not match_data.get("matches"):
        return match_data
    db = SwidTitleDB.get_db()
    resolved = []
    for match in match_data["matches"]:
        swid = match["cpeNameId"]
        if db._lookup(swid) or _fetch_missing_swid(db, swid):
            resolved.append(match)
        else:
            logging.warning(
                "Unresolved SWID %s (%s) for %s, criterion %s",
                swid, match["cpeName"], cve_id, match_data["matchCriteriaId"],
            )
    # Keep the criterion even when no software is available. The processor
    # already represents empty criteria with its null software reference.
    return {**match_data, "matches": resolved}


def parse_cpe_matches(
    indicator: Indicator,
) -> tuple[list[Grouping], list[Software], list[Relationship]]:
    if not indicator:
        return [], [], [], []
    logging.info("parse cpe matches for %s", indicator.name)
    softwares = {}
    relationships = []
    groupings = []
    deprecations = []

    for match_data in get_matches_for_cve(cve_id=indicator.name):
        resolved = _resolved_matches(match_data, indicator.name)
        try:
            objects = parse_objects_for_criteria(resolved)
        except ValueError as exc:
            # NVD's CVE match feed can reference a SWID that its CPE dictionary and
            # CPE API do not contain. That is one broken match criterion, not a reason
            # to discard the CVE or every other CVE modified that day. Before this
            # boundary, one such SWID failed the whole Celery chord: the 2026-08-19
            # daily run dropped 1,343 NVD updates and never published meta.json.
            logging.error(
                "skipping unresolvable CPE match %s for %s: %s",
                match_data.get("matchCriteriaId", "<unknown>"),
                indicator.name,
                exc,
            )
            continue
        softwares.update({obj["id"]: obj for obj in objects[1:]})
        groupings.append(objects[0])
        relationships.extend(relate_indicator(objects[0], indicator))
    if softwares:
        deprecations.extend(parse_deprecations(softwares.values(), add_arango_props=False))
    return groupings, list(softwares.values()), relationships, deprecations
