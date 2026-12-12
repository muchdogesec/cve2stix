"""Create a missing daily export without replacing existing bucket objects."""

import hashlib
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


def publish_missing_export(client, bucket, prefix, directory):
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

    require_missing_manifest(client, bucket, prefix)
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
    # Publish only after all referenced bundles exist, and never replace a manifest.
    client.put_object(
        Bucket=bucket, Key=f"{prefix}/meta.json",
        Body=json.dumps(manifest).encode(), ContentType="application/json", IfNoneMatch="*",
    )
    return len(bundles)
