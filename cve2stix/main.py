"""
Main driver logic for cve2stix
"""

import dataclasses
import sys
from datetime import datetime, timedelta, date, timezone
from cve2stix.chunked_store import ChunkedFileSystemStore

from .config import Config
from .helper import get_date_string_nvd_format, clean_filesystem
from .cve import parse_cve_api_response
from stix2 import parse
from celery import group, chord
from .celery import cve_syncing_task, preparing_results
from .loggings import logger
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from .utils import fetch_url

sys.setrecursionlimit(10000)


def fetch_data(start, end, config: Config):
    uri = list(urlsplit(config.nvd_cve_api_endpoint))
    uri[3] = urlencode(
        parse_qsl(uri[3])
        + [
            (config.filter_mode + "StartDate", get_date_string_nvd_format(start)),
            (config.filter_mode + "EndDate", get_date_string_nvd_format(end)),
        ]
    )
    config.store = ChunkedFileSystemStore(config.file_system, config.chunk_per_part)
    return fetch_url(urlunsplit(uri), config, parse_cve_api_response)


def _parse_date(d: str | datetime | date):
    if isinstance(d, str):
        d = datetime.fromisoformat(d)
    if isinstance(d, datetime):
        if d.tzinfo is None:
            return d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc)
    if isinstance(d, date):
        return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)
    raise ValueError(f"Expected a date or timestamp, got {d!r}")


def main(c_start_date=None, c_end_date=None, filename=None, config=Config()):
    current_date = _parse_date(config.start_date if c_start_date is None else c_start_date)
    end_date_ = _parse_date(config.end_date if c_end_date is None else c_end_date)

    clean_filesystem(config.file_system)
    params = []
    while current_date < end_date_:
        start_date = current_date
        end_date = current_date + timedelta(days=120)
        if end_date > end_date_:
            end_date = end_date_
        params.append([start_date, end_date])
        current_date = end_date

    tasks = [
        cve_syncing_task.s(param[0], param[1], dataclasses.asdict(config))
        for param in params
    ]
    res = chord(group(tasks))(preparing_results.s(dataclasses.asdict(config), filename))
    resp = res.get()
    return resp
