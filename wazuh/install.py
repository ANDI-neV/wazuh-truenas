#!/usr/bin/env python3
"""Teaches a Wazuh 5 server to read TrueNAS audit entries and alerts.

Usage: install.py [https://127.0.0.1:9200] [admin]

The address is the Wazuh indexer's. The script asks for the password, or takes
it from WAZUH_INDEXER_ADMIN_PASSWORD. From another machine than the indexer's,
set WAZUH_CA to a copy of Wazuh's root-ca.pem, so that the script can verify
whom it sends the password to. Running it again only adds what is missing.
"""

import base64
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

URL = (sys.argv[1] if len(sys.argv) > 1 else "https://127.0.0.1:9200").rstrip("/")
USER = sys.argv[2] if len(sys.argv) > 2 else "admin"
PASSWORD = os.environ.get("WAZUH_INDEXER_ADMIN_PASSWORD") or getpass.getpass(f"Password of {USER}: ")
CONTENT = "/_plugins/_content_manager"
DETECTORS = "/_plugins/_security_analytics/detectors"
ROOT = "decoder/core-wazuh-message/0"
# TrueNAS alert levels, as image/collector.py numbers them.
RULES = {
    "medium": ("TrueNAS warning", [3]),
    "high": ("TrueNAS error", [4]),
    "critical": ("TrueNAS critical alert", [5, 6, 7]),
}

TLS = ssl.create_default_context(cafile=os.environ.get("WAZUH_CA"))
if urlsplit(URL).hostname in ("127.0.0.1", "::1", "localhost"):
    TLS.check_hostname = False
    TLS.verify_mode = ssl.CERT_NONE


def request(method, path, body=None, kind="application/json"):
    data = body.encode() if isinstance(body, str) else json.dumps(body).encode() if body else None
    req = urllib.request.Request(URL + path, data, {"Content-Type": kind}, method=method)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode())
    try:
        with urllib.request.urlopen(req, context=TLS) as reply:
            return json.load(reply)
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read().decode()}")
    except urllib.error.URLError as e:
        sys.exit(f"cannot reach {URL}: {e.reason}")


def find_all(kind, space, **fields):
    terms = [{"match_phrase": {k.replace("__", "."): v}} for k, v in {"space__name": space, **fields}.items()]
    query = {"size": 100, "query": {"bool": {"filter": terms}}}
    hits = request("POST", f"/wazuh-threatintel-{kind}*/_search", query)["hits"]["hits"]
    return [hit["_source"]["document"] for hit in hits]


def find(kind, space, **fields):
    return (find_all(kind, space, **fields) or [None])[0]


def promote(space):
    changes = request("GET", f"{CONTENT}/promote?space={space}")["changes"]
    request("POST", f"{CONTENT}/promote", {"space": space, "changes": changes})


def install_content():
    """Adds the integration with its decoder and rules, and publishes it."""
    for space in ("draft", "test"):
        pending = request("GET", f"{CONTENT}/promote?space={space}")["changes"]
        if any(pending.values()):
            sys.exit(f"The {space} space holds changes that are not published yet. Publish or discard them first,\n"
                     "because this script would publish them along with its own.")

    integration = request("POST", f"{CONTENT}/integrations", {"resource": {
        "metadata": {"title": "truenas", "author": "wazuh-truenas", "description": "TrueNAS audit log and alerts",
                     "references": ["https://github.com/andi-nev/wazuh-truenas"]},
        "category": "system-activity",
        "enabled": True,
    }})["message"]

    # Every decoder hangs off the space's root decoder, which a new space lacks.
    policy = find("policies", "draft")
    decoder = (Path(__file__).parent / "decoder.yml").read_text()
    if policy["root_decoder"]:
        root = find("decoders", "draft", document__id=policy["root_decoder"])
        decoder = decoder.replace(ROOT, root["name"])
    else:
        root = find("decoders", "standard", document__name=ROOT)
        policy["root_decoder"] = request("POST", f"{CONTENT}/decoders", {
            "integration": integration,
            "resource": {k: root[k] for k in ("name", "enabled", "metadata", "normalize")},
        })["message"]
        policy["integrations"] = find("policies", "draft")["integrations"]
        request("PUT", f"{CONTENT}/policy/draft", {"resource": {
            k: policy[k] for k in ("metadata", "root_decoder", "integrations", "filters", "enrichments", "enabled",
                                   "index_unclassified_events", "index_discarded_events")
        }})
    request("POST", f"{CONTENT}/decoders", f"integration: {integration}\nresource:\n"
            + "".join(f"  {line}\n" for line in decoder.splitlines()), "application/yaml")

    for level, (title, severities) in RULES.items():
        request("POST", f"{CONTENT}/rules", {"integration": integration, "resource": {
            "metadata": {"title": title + " - {{message}}", "author": "wazuh-truenas",
                         "description": "TrueNAS raised an alert, such as a degraded pool or a failing disk."},
            "status": "stable",
            "level": level,
            "logsource": {"product": "truenas"},
            "detection": {"condition": "selection", "selection": {
                "event.dataset": "truenas.alert", "event.action": "alert-raised", "event.severity": severities,
            }},
        }})

    promote("draft")
    promote("test")


def install_detector():
    """Wazuh only evaluates custom rules once a detector uses them."""
    rules = find_all("rules", "custom", document__logsource__product="truenas")
    if not rules:
        sys.exit("The rules are not published yet. Run this script again in a minute.")
    request("POST", DETECTORS, {
        "type": "detector",
        "detector_type": "truenas",
        "name": "truenas",
        "enabled": True,
        "schedule": {"period": {"interval": 2, "unit": "MINUTES"}},
        "inputs": [{"detector_input": {
            "description": "TrueNAS alerts",
            "indices": ["wazuh-events-v5-system-activity"],
            "custom_rules": [{"id": r["id"]} for r in rules],
            "pre_packaged_rules": [],
        }}],
        "triggers": [],
    })


if find("integrations", "custom", document__metadata__title="truenas"):
    print("The truenas integration is already installed.")
else:
    install_content()
    print("Installed the truenas integration.")

if any(hit["_source"]["name"] == "truenas" for hit in request(
    "POST", f"{DETECTORS}/_search", {"size": 1000, "query": {"match_all": {}}}
)["hits"]["hits"]):
    print("The truenas detector is already installed.")
else:
    install_detector()
    print("Installed the truenas detector.")
