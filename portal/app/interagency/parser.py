import json
import re
from datetime import datetime

from lxml import etree


CLASSIFICATION_KEYWORDS = {
    "unclassified": 0,
    "cui": 1,
    "confidential": 2,
    "secret": 3,
    "top secret": 4,
    "ts/sci": 5,
}


def parse_stix_bundle(raw_json):
    try:
        bundle = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return []

    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return []

    results = []
    for obj in bundle.get("objects", []):
        if obj.get("type") in ("report", "indicator", "observed-data", "malware"):
            item = {
                "title": obj.get("name", obj.get("type", "Unknown")),
                "serial": obj.get("id", ""),
                "source": "STIX-IMPORT",
                "classification": _extract_classification(obj),
                "metadata": {
                    "stix_type": obj.get("type"),
                    "stix_id": obj.get("id"),
                    "created": obj.get("created"),
                    "modified": obj.get("modified"),
                    "labels": obj.get("labels", []),
                    "confidence": obj.get("confidence"),
                },
            }
            results.append(item)

    return results


def parse_taxii_response(raw_xml):
    try:
        parser = etree.XMLParser(
            resolve_entities=True,
            no_network=False,
            dtd_validation=False,
            load_dtd=True,
        )
        root = etree.fromstring(raw_xml, parser=parser)
    except etree.XMLSyntaxError:
        return []

    results = []
    ns = {
        "taxii": "http://taxii.mitre.org/messages/taxii_xml_binding-1.1",
        "stix": "http://stix.mitre.org/stix-1.2",
        "cybox": "http://cybox.mitre.org/cybox-2",
    }

    for content_block in root.iter():
        if "Content_Block" in content_block.tag or "content" in content_block.tag.lower():
            title_el = content_block.find(".//stix:Title", ns)
            if title_el is None:
                for child in content_block:
                    if "title" in child.tag.lower():
                        title_el = child
                        break

            title = title_el.text if title_el is not None and title_el.text else "TAXII Import"
            description = ""
            for desc in content_block.iter():
                if "description" in desc.tag.lower() and desc.text:
                    description = desc.text
                    break

            item = {
                "title": title,
                "serial": "TAXII-%s" % datetime.utcnow().strftime("%Y%m%d%H%M%S"),
                "source": "TAXII-FEED",
                "classification": 3,
                "metadata": {
                    "description": description,
                    "raw_tag": content_block.tag,
                },
            }
            results.append(item)

    return results


def parse_custom_xml(raw_xml):
    try:
        parser = etree.XMLParser(
            resolve_entities=True,
            no_network=False,
            huge_tree=True,
        )
        root = etree.fromstring(raw_xml, parser=parser)
    except etree.XMLSyntaxError:
        return []

    results = []

    for product in root.iter():
        if product.tag in ("IntelProduct", "Report", "Document", "product", "report"):
            item = {"metadata": {}}

            for child in product:
                tag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
                text = child.text or ""

                if tag.lower() in ("title", "name"):
                    item["title"] = text
                elif tag.lower() in ("serial", "serialnumber", "id"):
                    item["serial"] = text
                elif tag.lower() in ("classification", "marking"):
                    item["classification"] = _parse_classification_string(text)
                elif tag.lower() in ("source", "originator", "agency"):
                    item["source"] = text
                elif tag.lower() in ("filename", "original_filename"):
                    item["original_filename"] = text
                else:
                    item["metadata"][tag] = text

            if "title" not in item:
                item["title"] = "XML Import %s" % datetime.utcnow().strftime("%H%M%S")
            if "serial" not in item:
                item["serial"] = "XML-%s" % datetime.utcnow().strftime("%Y%m%d%H%M%S")
            if "classification" not in item:
                item["classification"] = 3

            results.append(item)

    return results


def _extract_classification(stix_obj):
    markings = stix_obj.get("object_marking_refs", [])
    labels = stix_obj.get("labels", [])

    for label in labels:
        lower = label.lower()
        for keyword, level in CLASSIFICATION_KEYWORDS.items():
            if keyword in lower:
                return level

    for marking in markings:
        if "acs" in marking.lower() or "tlp" in marking.lower():
            if "red" in marking.lower():
                return 4
            if "amber" in marking.lower():
                return 3
            if "green" in marking.lower():
                return 1

    return 3


def _parse_classification_string(text):
    lower = text.strip().lower()
    for keyword, level in sorted(CLASSIFICATION_KEYWORDS.items(), key=lambda x: -x[1]):
        if keyword in lower:
            return level
    return 0


def validate_stix_schema(raw_json):
    try:
        bundle = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return {"valid": False, "errors": ["Invalid JSON"]}

    errors = []
    if bundle.get("type") != "bundle":
        errors.append("Root object must be type 'bundle'")

    for i, obj in enumerate(bundle.get("objects", [])):
        if "type" not in obj:
            errors.append("Object %d missing 'type' field" % i)
        if "id" not in obj:
            errors.append("Object %d missing 'id' field" % i)
        if obj.get("id") and not re.match(r"^[a-z\-]+--[0-9a-f\-]+$", obj["id"]):
            errors.append("Object %d has invalid STIX ID format" % i)

    return {"valid": len(errors) == 0, "errors": errors}
