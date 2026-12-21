"""Bounded NVD pagination for CVEs, CPE matches and source identities."""
import logging
import time
from urllib.parse import urlsplit

import requests


def fetch_nvd_api(url, query, api_key=None):
    endpoint = urlsplit(url).path.rstrip("/").split("/")[-2]
    collection = {"cves": "vulnerabilities", "cpematch": "matchStrings", "source": "sources"}[endpoint]
    offset = 0
    total = None
    seen = set()
    with requests.Session() as session:
        if api_key:
            session.headers["apiKey"] = api_key
        while total is None or offset < total:
            for attempt in range(4):
                started = time.monotonic()
                try:
                    response = session.get(url, params={**query, "startIndex": offset},
                                           timeout=(10, 60), allow_redirects=False)
                    response.raise_for_status()
                    page = response.json()
                    rows = page[collection]
                    count = page["resultsPerPage"]
                    reported = page["totalResults"]
                    if (not isinstance(rows, list) or type(reported) is not int or reported < 0
                            or page["startIndex"] != offset or count != len(rows)
                            or offset + count > reported or (total is not None and reported != total)):
                        raise ValueError("Inconsistent NVD pagination")
                    if not rows and (reported or collection == "vulnerabilities"):
                        if attempt == 3 and collection == "sources" and offset:
                            # The source map retains known identities and marks unknown ones.
                            yield page
                            return
                        raise ValueError("Empty NVD page")
                    if collection == "vulnerabilities":
                        ids = {row["cve"]["id"] for row in rows}
                        if len(ids) != count or seen.intersection(ids):
                            raise ValueError("Duplicate CVE in NVD results")
                        seen.update(ids)
                    break
                except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
                    if attempt == 3:
                        raise RuntimeError(f"NVD {collection} failed at offset {offset}") from exc
                    logging.warning("Retrying NVD %s at offset %d (%s)", collection, offset, type(exc).__name__)
                    time.sleep(15 * 2**attempt)
            total = reported
            offset += count
            yield page
            if offset < total:
                time.sleep(max(0, (0.6 if api_key else 6) - (time.monotonic() - started)))
