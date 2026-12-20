"""
Representation of CVE object stored in stix2_bundles/
"""

import contextlib
from dataclasses import dataclass, field
from datetime import datetime
import itertools
import logging
import re
from typing import ClassVar, List
import uuid
from stix2 import Vulnerability, Software, Indicator, Relationship, Grouping, Identity

from cve2stix import cpe_match

from functools import lru_cache
from .config import DEFAULT_CONFIG as config
from stix2 import Identity

from arango_cve_processor.tools.nvd import fetch_nvd_api
from .config import DEFAULT_CONFIG as config, Config
from stix2extensions import VulnerabilityOpenCTIPropertiesExtension, VulnerabilityScoringExtension

from cve2stix.indicator import parse_cve_indicator

from .loggings import logger

vulnerability_scoring_ExtensionDefinitionSMO = VulnerabilityScoringExtension.extension_definition
vulnerability_opencti_ExtensionDefinitionSMO = VulnerabilityOpenCTIPropertiesExtension.extension_definition


def parse_date(date_str: str):
    try:
        return datetime.strptime(date_str, "%Y-%m-%dT%H:%M:%S.%f")
    except:
        return datetime.strptime(date_str, "%Y-%m-%dT%H:%M:%S")


@dataclass
class CVE:
    vulnerability: Vulnerability
    source: Identity
    indicator: "Indicator | None" = None
    # CVE relationship between vulnerability and indicator
    softwares: List[Software] = field(default_factory=list)
    groupings: List[Grouping] = field(default_factory=list)
    relationships: List[Relationship] = field(default_factory=list)
    deprecations: List[Software | Relationship] = field(default_factory=list)
    source_map: ClassVar[dict[str, Identity]]

    @classmethod
    def from_dict(cls, cve_data) -> "CVE":
        cve_data = cve_data.get("cve", cve_data)
        source_identifier = cve_data.get("sourceIdentifier")
        identity = cls.source_map.get(source_identifier)
        if identity is None:
            logger.warning("CVE %s has no matching NVD source identity", cve_data["id"])
            identity = unmapped_source_identity(source_identifier)
        vulnerability = cls.parse_cve_vulnerability(cve_data, identity.id)
        cve = CVE(vulnerability=vulnerability, source=identity)
        indicator = parse_cve_indicator(cve_data, vulnerability)
        if indicator:
            cve.indicator = indicator[0]
            cve.relationships.append(indicator[1])
        groupings, softwares, rels, deprecations = cpe_match.parse_cpe_matches(
            cve.indicator
        )
        cve.relationships.extend(rels)
        cve.softwares.extend(softwares)
        cve.groupings.extend(groupings)
        cve.deprecations.extend(deprecations)
        return cve

    @property
    def objects(self):
        objects = (
            [self.vulnerability, self.source]
            + self.relationships
            + self.softwares
            + self.groupings
            + self.deprecations
        )
        if self.indicator:
            objects.append(self.indicator)
        return objects

    @property
    def name(self):
        return self.vulnerability.name

    @classmethod
    def parse_cve_vulnerability(cls, cve, created_by_ref) -> Vulnerability:
        cve_id = cve["id"]
        cwe_ids, other_refs = cls.parse_other_references(cve)
        vulnerability_dict = {
            "id": "vulnerability--{}".format(
                str(uuid.uuid5(config.namespace, f"{cve.get('id')}"))
            ),
            "created_by_ref": created_by_ref,
            "created": parse_date(cve["published"]),
            "modified": parse_date(cve["lastModified"]),
            "name": cve["id"],
            "description": cls.get_vulnerability_description(cve),
            "external_references": [
                {
                    "source_name": "cve",
                    "external_id": cve["id"],
                    "url": "https://nvd.nist.gov/vuln/detail/" + cve_id,
                }
            ]
            + other_refs,
            "x_cvss": cls.parse_cvss_metrics(cve),
            "extensions": {
                vulnerability_scoring_ExtensionDefinitionSMO.id: {
                    "extension_type": "toplevel-property-extension"
                },
                vulnerability_opencti_ExtensionDefinitionSMO.id: {
                    "extension_type": "toplevel-property-extension"
                },
            },
            "labels": cls.get_cve_tags(cve),
            "x_opencti_cwe": cwe_ids,
            "object_marking_refs": config.marking_refs,
        }
        if cve.get("vulnStatus").lower() in ["rejected", "revoked"]:
            vulnerability_dict["revoked"] = True
        vulnerability_dict.update(
            cls.get_extra_cvss_properties(vulnerability_dict.get("x_cvss"))
        )

        vulnerability = Vulnerability(**vulnerability_dict)
        return vulnerability

    @classmethod
    def get_extra_cvss_properties(cls, x_cvss):
        x_cvss = x_cvss or dict()
        retval = {}
        for k, vv in x_cvss.items():
            v = vv[0]
            mapping = {
                "v2_0": "x_opencti_cvss_v2",
                "v4_0": "x_opencti_cvss_v4",
                "v3_1": "x_opencti_cvss",
            }
            if k not in mapping:
                continue
            prefix = mapping[k]
            for k in ["base_score", "vector_string", "base_severity"]:
                if k in v:
                    retval[f"{prefix}_{k}"] = v[k]
        return retval

    @staticmethod
    def get_vulnerability_description(cve):
        for d in cve["descriptions"]:
            if d.get("lang") == "en":
                return d["value"]
        return cve["descriptions"][0]["value"]

    @staticmethod
    def parse_other_references(cve: dict):
        references = []
        cwes = []
        for weakness in cve.get("weaknesses", []):
            if weakness.get("description")[0].get("value") != "NVD-CWE-Other":
                cwe_id = weakness.get("description")[0].get("value")
                cwes.append(cwe_id)
                references.append(
                    {
                        "source_name": "cwe",
                        "external_id": cwe_id,
                        "url": f"https://cwe.mitre.org/data/definitions/{cwe_id[4:]}.html",
                    }
                )

        for reference in cve.get("references", []):
            references.append(
                {
                    "source_name": reference["source"],
                    "url": reference["url"],
                    "description": ",".join(reference.get("tags", [])),
                }
            )
        for key in ["vulnStatus"]:
            references.append(
                {
                    "source_name": key,
                    "description": cve.get(key),
                }
            )
        return cwes, references

    @staticmethod
    def parse_cvss_metrics(cve):
        retval = {}
        pattern = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
        try:
            # labels.extend(dict(source_name=f'cvss_metric-{key}', description=metric) for key, metric in cve.get("metrics").items())
            for metrics in itertools.chain(*cve.get("metrics", {}).values()):
                cvss_data = metrics
                cvss_data.update(cvss_data.pop("cvssData", {}))
                version = "v" + cvss_data["version"].lower().replace(".", "_")
                version_list = retval.setdefault(version, [])
                metric = {}
                version_list.append(metric)
                metric["type"] = cvss_data["type"]
                metric["source"] = cvss_data["source"]
                for cvss_key in [
                    "exploitabilityScore",
                    "impactScore",
                    "vectorString",
                    "baseScore",
                    "baseSeverity",
                ]:
                    if cvss_key in cvss_data:
                        cvss_key_snake = pattern.sub("_", cvss_key).lower()
                        metric[cvss_key_snake] = cvss_data[cvss_key]
        except Exception as e:
            logging.error(e)

        for k, v in retval.items():
            retval[k] = sorted(
                v,
                key=lambda x: (
                    (x["type"].lower() == "primary" and 10) or 1,
                    x.get("base_score", -1),
                ),
                reverse=True
            )
        return retval

    @staticmethod
    def get_cve_tags(cve):
        tags = []
        for tag_item in cve.get("cveTags", []):
            tags.extend(tag_item.get("tags", []))
        return tags


def parse_cve_api_response(cve_content, config: Config) -> List[CVE]:
    parsed_response = []
    CVE.source_map = fetch_source_map()
    for cve_item in cve_content["vulnerabilities"]:
        cve = CVE.from_dict(cve_item)
        logger.info(f"CVE-> {cve.name}")
        config.store.add_all(cve.objects)
    config.store.end_chunk()
    return parsed_response


def fetch_source_map():
    sources: dict[str, Identity] = {}

    # NVD can report a larger total than its available source catalogue.
    # The paginator advances by resultsPerPage, so a zero page would repeat.
    for response in fetch_nvd_api(
        config.SOURCE_IDENTIFIERS_URL,
        query={"resultsPerPage": config.results_per_page},
        api_key=config.nvd_api_key,
    ):
        if response["resultsPerPage"] == 0 and not response["sources"]:
            if not sources:
                raise ValueError("NVD returned an empty source catalogue")
            logger.warning("NVD source catalogue ended early at index %s", response.get("startIndex"))
            break
        for source in response["sources"]:
            parsed_source = parse_cna(source)
            for identifier in source["sourceIdentifiers"]:
                sources[identifier] = parsed_source

    return sources


def unmapped_source_identity(source_identifier):
    """Retain NVD provenance while its source catalog cannot resolve the identifier."""
    generator = config.CVE2STIX_IDENTITY_OBJECT
    source_key = f"nvd-unmapped-source:{source_identifier or ''}"
    refs = []
    if source_identifier:
        refs.append(dict(source_name="sourceIdentifier", external_id=source_identifier))
    return Identity(
        id=f"identity--{uuid.uuid5(config.namespace, source_key)}",
        name="Unmapped NVD source",
        identity_class="unknown",
        created_by_ref=generator["id"],
        created=generator["created"],
        modified=generator["created"],
        object_marking_refs=config.marking_refs,
        external_references=refs,
    )


def parse_cna(source):
    lastModified = parse_date(source["lastModified"])
    refs = []

    for identifier in source["sourceIdentifiers"]:
        refs.append(dict(source_name="sourceIdentifier", external_id=identifier))

    for k in source:
        if not k.endswith('AcceptanceLevel'):
            continue
        level_data = source[k]
        refs.append(dict(source_name=k, external_id=level_data["description"]))
        lastModified = max(lastModified, parse_date(level_data["lastModified"]))

    parsed_source = Identity(
        type="identity",
        spec_version="2.1",
        id="identity--{}".format(
            str(uuid.uuid5(config.namespace, source["contactEmail"]))
        ),
        created_by_ref=config.CVE2STIX_IDENTITY_OBJECT.get("id"),
        created=parse_date(source["created"]),
        modified=lastModified,
        name=source["name"],
        identity_class="organization",
        contact_information=source["contactEmail"],
        object_marking_refs=[
            "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
            "marking-definition--562918ee-d5da-5579-b6a1-fae50cc6bad3",
        ],
        external_references=refs,
    )

    return parsed_source
