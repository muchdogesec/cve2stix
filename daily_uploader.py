import os
import traceback
import logging
from pathlib import Path
from datetime import datetime, timedelta, timezone
import argparse

import boto3

from cve2stix.celery import start_celery
from cve2stix.config import FilterMode, Config
from cve2stix.main import main as download_bundle
from cve2stix.replay import check_published_export, publish_export, require_missing_manifest


summary_file = open(
    os.getenv("GITHUB_STEP_SUMMARY", "/tmp/github_step_summary.md"), "a"
)

print("", file=summary_file)
print("------------------------------\n", file=summary_file)
print("### Create CVE bundle\n", file=summary_file)

boto_client = boto3.client(
    "s3",
    endpoint_url=os.getenv("S3_ENDPOINT_URL"),
)
bucket_name = os.getenv("S3_BUCKET_NAME") or "cti-public"

summary_file.write(f"- S3 Bucket: {bucket_name}\n")
summary_file.write(f"- S3 Endpoint: {os.getenv('S3_ENDPOINT_URL')}\n")


def upload(directory, s3_prefix, result, *, create_only=False):
    count = publish_export(
        boto_client, bucket_name, s3_prefix, directory,
        create_only=create_only, expected_ids=result.get("expected_ids"),
    )
    print(f"Published {count} verified bundles to {s3_prefix}/", file=summary_file)
    return 0


def fetch(*, create_only=False, skip_existing=False):
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)

    if os.getenv("DAY_TO_PROCESS"):
        day_to_process = datetime.fromisoformat(os.getenv("DAY_TO_PROCESS"))
    else:
        day_to_process = yesterday

    dstr = day_to_process.date().isoformat()

    print(f"- {dstr}", file=summary_file)
    print(
        f"- {day_to_process.strftime('%a %B %-d, %Y')}",
        file=summary_file,
    )

    s3_prefix = (
        f"v2/{day_to_process.strftime('%Y-%m')}"
        f"/cves-{day_to_process.strftime('%Y%m%d')}"
    )

    if day_to_process.date() > yesterday.date():
        raise ValueError("Daily exports require a completed UTC day")
    if create_only or skip_existing:
        try:
            require_missing_manifest(boto_client, bucket_name, s3_prefix)
        except FileExistsError:
            if skip_existing:
                check_published_export(boto_client, bucket_name, s3_prefix)
                print(f"Already published: {dstr}", file=summary_file)
                return 0
            raise

    print("::group::Start Celery")
    celery_process = start_celery("cve2stix.celery")
    print("::endgroup::")

    print("::group::Download Bundle from NVD")
    logging.info("downloading bundle for %s", dstr)

    try:
        start = datetime.fromisoformat(dstr).replace(tzinfo=timezone.utc)
        end = start + timedelta(days=1) - timedelta(milliseconds=1)
        cfg = Config(
            verify_daily=True,
            start_date=start.isoformat(),
            end_date=end.isoformat(timespec="milliseconds"),
            filename=f"cves-{day_to_process.strftime('%Y%m%d')}",
            filter_mode=FilterMode.MOD_DATE,
        )
        result = download_bundle(start, end, config=cfg)
        if not result.get("expected_ids"):
            raise ValueError("Daily export has no NVD IDs")
        logging.info("finished downloading bundle for %s", dstr)
    except Exception as e:
        print("<details><summary>", file=summary_file)
        print(
            f"<h4>❌ Error Downloading Bundle: {e}</h4>",
            file=summary_file,
        )
        print("</summary>\n<pre><code>", file=summary_file, end="")
        traceback.print_exc(file=summary_file)
        print("</code></pre>\n</details>", file=summary_file)
        celery_process.kill()
        raise

    print("::endgroup::")

    try:
        return upload(result["path"], s3_prefix, result, create_only=create_only or skip_existing)
    finally:
        celery_process.kill()


def parse_meta(dir: str):
    meta_file = Path(dir) / "meta.json"
    if not meta_file.exists():
        raise Exception(f"meta.json not found in {dir}")
    import json

    with open(meta_file, "r") as f:
        return json.load(f)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    fetch_parser = subparsers.add_parser(
        "fetch",
        help="Download CVEs from NVD and upload to S3",
    )
    fetch_parser.add_argument(
        "--day",
        help="Day to process (YYYY-MM-DD). Defaults to yesterday.",
    )

    fetch_parser.add_argument("--skip-existing", action="store_true", help="Only fill an unpublished date")
    fetch_parser.add_argument("--create-only", action="store_true", help="Publish a missing export without replacing objects")

    upload_parser = subparsers.add_parser(
        "upload",
        help="Upload an existing bundle directory to S3",
    )
    upload_parser.add_argument(
        "directory",
        help="Directory containing meta.json and bundle-*.json files",
    )
    upload_parser.add_argument(
        "s3_prefix",
        help="Destination S3 prefix (e.g. v2/2026-07/cves-20260713)",
    )
    upload_parser.add_argument(
        "--total-objects",
        type=int,
        default=1,
        help="Total objects in the bundle (used to determine exit code)",
    )

    args = parser.parse_args()

    if args.command == "fetch":
        if args.day:
            os.environ["DAY_TO_PROCESS"] = args.day
        raise SystemExit(fetch(create_only=args.create_only, skip_existing=args.skip_existing))

    elif args.command == "upload":
        raise SystemExit(upload(args.directory, args.s3_prefix, parse_meta(args.directory)))