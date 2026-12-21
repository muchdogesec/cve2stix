from functools import lru_cache
import requests
import orjson
import os
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from dotenv import load_dotenv
from stix2 import FileSystemStore
from uuid import UUID
from enum import StrEnum
from arango_cve_processor.config import MARKING_DEF_URL as ACVEP_MARKING_DEF_URL
from .chunked_store import ChunkedFileSystemStore

load_dotenv()

@lru_cache
def load_file_from_url(url):
    try:
        response = requests.get(url, timeout=(10, 30))
        response.raise_for_status()  # Raise an HTTPError for bad responses
        return response.text
    except requests.exceptions.RequestException as e:
        print(f"Error loading JSON from {url}: {e}")
        return None

def validate_date_from_env(key):
    try:
        value = os.getenv(key)
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
        return value
    except:
        return None


class FilterMode(StrEnum):
    PUB_DATE = "pub"
    MOD_DATE = "lastMod"


@dataclass
class Config:
    type: str = "cve"
    filter_mode: FilterMode = field(default=FilterMode.MOD_DATE)
    CVE2STIX_FOLDER = Path(os.path.abspath(__file__)).parent
    REPO_FOLDER = CVE2STIX_FOLDER.parent
    LAST_MODIFIED_TIME = os.getenv("CVE_LAST_MODIFIED_EARLIEST")
    start_date: str = validate_date_from_env("CVE_LAST_MODIFIED_EARLIEST")
    end_date: str = (
        validate_date_from_env("CVE_LAST_MODIFIED_LATEST")
        if os.getenv("CVE_LAST_MODIFIED_LATEST")
        else datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    )
    stix2_objects_folder: str = str(
        os.getenv("CTI_DATA_FOLDER_CVE")
        if os.getenv("CTI_DATA_FOLDER_CVE")
        else REPO_FOLDER / "stix2_objects"
    )
    stix2_bundles_folder: str = str(
        os.getenv("CTI_DATA_FOLDER_CVE")
        if os.getenv("CTI_DATA_FOLDER_CVE")
        else REPO_FOLDER / "stix2_objects"
    )
    filename: str = "cves"
    store_in_filestore: bool = True
    verify_daily: bool = False
    disable_parsing: bool = False
    cve_id: str = ""
    cve_cvssV3_severity: str = ""
    nvd_cve_api_endpoint: str = "https://services.nvd.nist.gov/rest/json/cves/2.0/"
    cpematch_api_endpoint: str = (
        "https://services.nvd.nist.gov/rest/json/cpematch/2.0?cveId="
    )
    results_per_page: int = int(os.getenv("RESULTS_PER_PAGE", 500))
    chunk_per_part: int = int(os.getenv("CHUNK_PER_PART", 10))
    nvd_api_key: str = os.getenv("NVD_API_KEY")
    file_system: str = (
        os.getenv("CTI_DATA_FOLDER_CVE")
        if os.getenv("CTI_DATA_FOLDER_CVE")
        else stix2_objects_folder
    )
    if not os.path.exists(file_system):
        os.makedirs(file_system)
    namespace = UUID("562918ee-d5da-5579-b6a1-fae50cc6bad3")
    data_path = REPO_FOLDER
    store: ChunkedFileSystemStore = None

    CVE2STIX_IDENTITY_URL = "https://raw.githubusercontent.com/muchdogesec/stix4doge/main/objects/identity/dogesec.json"
    CVE2STIX_MARKING_DEFINITION_URL = "https://raw.githubusercontent.com/muchdogesec/stix4doge/main/objects/marking-definition/cve2stix.json"
    CVE2STIX_IDENTITY_OBJECT = orjson.loads(load_file_from_url(url=CVE2STIX_IDENTITY_URL))
    CVE2STIX_MARKING_DEFINITION_OBJECT = orjson.loads(
        load_file_from_url(url=CVE2STIX_MARKING_DEFINITION_URL)
    )
    ACVEP_MARKING_DEFINITION_OBJECT = orjson.loads(
        load_file_from_url(url=ACVEP_MARKING_DEF_URL)
    )

    TLP_CLEAR_MARKING_DEFINITION_REF = (
        "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"
    )
    REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
    REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))
    REDIS_URL = f"redis://{REDIS_HOST}:{REDIS_PORT}/10"

    CPE_MATCH_FEED_URL = "https://services.nvd.nist.gov/rest/json/cpematch/2.0"
    SOURCE_IDENTIFIERS_URL = "https://services.nvd.nist.gov/rest/json/source/2.0"

    @property
    def marking_refs(self):
        return [
            self.TLP_CLEAR_MARKING_DEFINITION_REF,
            self.CVE2STIX_MARKING_DEFINITION_OBJECT["id"],
        ]

    @property
    def default_objects(self):
        return [
            self.CVE2STIX_IDENTITY_OBJECT,
            self.CVE2STIX_MARKING_DEFINITION_OBJECT,
            self.ACVEP_MARKING_DEFINITION_OBJECT,
        ]


DEFAULT_CONFIG = Config()
