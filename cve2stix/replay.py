"""Verify daily exports and publish their manifests last."""

from collections import Counter
import hashlib
import orjson
import json
from pathlib import Path

from botocore.exceptions import ClientError


def require_missing_manifest(client, bucket, prefix):
    try:
        client.head_object(Bucket=bucket, Key=f"{prefix}/meta.json")
    except ClientError as error:
        if error.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 404:
            return
        raise
    raise FileExistsError(f"Daily export already exists at {prefix}/meta.json")


def check_published_export(client, bucket, prefix):
    """Do not silently skip an empty manifest or a missing referenced object."""
    response = client.get_object(Bucket=bucket, Key=f"{prefix}/meta.json")
    manifest = orjson.loads(response["Body"].read())
    entries = manifest["bundles"]
    if (not entries or len(entries) != manifest["total_bundles"]
            or manifest["total_object_counts"].get("vulnerability", 0) <= 0):
        raise ValueError(f"Incomplete published manifest at {prefix}")
    for entry in entries:
        name = entry["name"]
        if not name or Path(name).name != name or name == "meta.json":
            raise ValueError(f"Invalid published bundle name at {prefix}")
        info = client.head_object(Bucket=bucket, Key=f"{prefix}/{name}")
        if not info["ContentLength"]:
            raise ValueError(f"Empty published bundle at {prefix}")


def publish_missing_export(client, bucket, prefix, directory):
    return publish_export(client, bucket, prefix, directory, create_only=True)


def validate_export(directory, manifest, expected_ids=None):
    """Check bytes to be published, including exact daily NVD membership."""
    counts = Counter()
    ids = []
    for entry in manifest["bundles"]:
        bundle = orjson.loads((directory / entry["name"]).read_bytes())
        objects = bundle["objects"]
        actual = Counter(obj["type"] for obj in objects)
        if (bundle["type"] != "bundle" or bundle["id"] != entry["id"]
                or not objects or dict(actual) != entry["object_counts"]):
            raise ValueError("Bundle does not match manifest")
        counts.update(actual)
        ids.extend(obj["name"] for obj in objects if obj["type"] == "vulnerability")
    if (len(manifest["bundles"]) != manifest["total_bundles"]
            or dict(counts) != manifest["total_object_counts"]
            or sum(counts.values()) != manifest["total_objects"]):
        raise ValueError("Incorrect aggregate counts")
    if not ids or len(ids) != len(set(ids)) or (
        expected_ids is not None and sorted(expected_ids) != sorted(ids)
    ):
        raise ValueError("Missing, unexpected or duplicate CVE IDs")


def publish_export(client, bucket, prefix, directory, *, create_only, expected_ids=None):
    directory = Path(directory)
    manifest = json.loads((directory / "meta.json").read_bytes())
    bundles = manifest["bundles"]
    names = [bundle["name"] for bundle in bundles]
    if manifest["total_objects"] <= 0 or not names:
        raise ValueError("A recovery export must contain bundle objects")
    if len(names) != len(set(names)) or any(Path(name).name != name or name == "meta.json" for name in names):
        raise ValueError("Invalid bundle names in recovery manifest")
    if not all((directory / name).is_file() for name in names):
        raise FileNotFoundError("A recovery bundle is missing")

    validate_export(directory, manifest, expected_ids)
    condition = {"IfNoneMatch": "*"}
    try:
        current = client.head_object(Bucket=bucket, Key=f"{prefix}/meta.json")
    except ClientError as error:
        if error.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 404:
            raise
    else:
        if create_only:
            raise FileExistsError(f"Daily export already exists at {prefix}/meta.json")
        condition = {"IfMatch": current["ETag"]}
    for bundle in bundles:
        name = bundle["name"]
        with (directory / name).open("rb") as content:
            digest = hashlib.file_digest(content, "sha256").hexdigest()
            content.seek(0)
            bundle["name"] = f"{digest}-{name}"
            key = f"{prefix}/{bundle['name']}"
            try:
                client.put_object(
                    Bucket=bucket, Key=key, Body=content, ContentType="application/json",
                    IfNoneMatch="*", Metadata={"sha256": digest},
                )
            except ClientError as error:
                if error.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 412:
                    raise
                saved = client.head_object(Bucket=bucket, Key=key)
                if saved.get("Metadata", {}).get("sha256") != digest:
                    raise
    # Publish only after all referenced bundles exist, without deleting a working export.
    client.put_object(
        Bucket=bucket, Key=f"{prefix}/meta.json",
        Body=json.dumps(manifest).encode(), ContentType="application/json", **condition,
    )
    return len(bundles)
