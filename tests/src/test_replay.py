import json

import boto3
from botocore.exceptions import ClientError
import pytest

from cve2stix.replay import publish_missing_export


def storage_error(status):
    return ClientError({"ResponseMetadata": {"HTTPStatusCode": status}}, "fixture")


class CreateOnlyBucket:
    def __init__(self):
        self.objects = {}
        self.created = []
        self.fail_key_suffix = None

    def head_object(self, *, Bucket, Key):
        if Key not in self.objects:
            raise storage_error(404)
        return {"Metadata": self.objects[Key][1]}

    def put_object(self, *, Bucket, Key, Body, IfNoneMatch, ContentType, Metadata=None):
        assert IfNoneMatch == "*"
        assert ContentType == "application/json"
        if Key in self.objects:
            raise storage_error(412)
        if self.fail_key_suffix and Key.endswith(self.fail_key_suffix):
            raise storage_error(503)
        self.objects[Key] = (Body if isinstance(Body, bytes) else Body.read(), Metadata or {})
        self.created.append(Key)


@pytest.fixture
def export_directory(tmp_path):
    names = ["bundle-1.json", "bundle-2.json"]
    for name in names:
        (tmp_path / name).write_text(json.dumps({"name": name}))
    (tmp_path / "meta.json").write_text(json.dumps({
        "total_objects": 2,
        "bundles": [{"name": name, "object_counts": {"vulnerability": 1}} for name in names],
    }))
    return tmp_path


def test_replay_publishes_metadata_last_and_resumes_existing_bytes(export_directory):
    client = CreateOnlyBucket()
    client.fail_key_suffix = "bundle-2.json"
    with pytest.raises(ClientError):
        publish_missing_export(client, "bucket", "day", export_directory)
    assert len(client.created) == 1
    assert "day/meta.json" not in client.objects

    client.fail_key_suffix = None
    assert publish_missing_export(client, "bucket", "day", export_directory) == 2
    assert len(client.created) == 3
    assert client.created[-1] == "day/meta.json"
    manifest = json.loads(client.objects["day/meta.json"][0])
    assert [f"day/{bundle['name']}" for bundle in manifest["bundles"]] == client.created[:-1]

    with pytest.raises(FileExistsError):
        publish_missing_export(client, "bucket", "day", export_directory)
    assert len(client.created) == 3


def test_replay_rejects_empty_before_writes(export_directory):
    client = CreateOnlyBucket()
    (export_directory / "meta.json").write_text('{"total_objects":0,"bundles":[]}')
    with pytest.raises(ValueError, match="contain bundle objects"):
        publish_missing_export(client, "bucket", "day", export_directory)
    assert not client.objects


def test_pinned_s3_client_supports_conditional_put():
    client = boto3.client("s3", region_name="us-east-1", aws_access_key_id="fixture", aws_secret_access_key="fixture")
    assert "IfNoneMatch" in client.meta.service_model.operation_model("PutObject").input_shape.members
