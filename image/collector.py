"""Sends what only TrueNAS's API knows to the Wazuh agent in this container:
the audit log, alerts, and the vulnerabilities of the images its apps run."""

import html
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime, timezone

import websocket

AGENT_SOCKET = "/var/ossec/queue/sockets/queue"
DATA = os.environ.get("DATA_DIR", "/data")
POLL_SECONDS = 60
SCAN_SECONDS = 24 * 3600
AUDIT_PAGE = 1000

# Actions that Wazuh's own rules know. Everything else keeps its TrueNAS name.
METHOD_ACTIONS = {
    "user.create": ("user-created", "iam"),
    "user.update": ("user-modified", "iam"),
    "user.delete": ("user-deleted", "iam"),
    "user.set_password": ("password-changed", "iam"),
    "group.create": ("group-created", "iam"),
    "group.update": ("group-modified", "iam"),
    "group.delete": ("group-deleted", "iam"),
    "privilege.create": ("role-created", "iam"),
    "privilege.delete": ("role-deleted", "iam"),
    "api_key.create": ("api-key-created", "iam"),
    "api_key.delete": ("api-key-deleted", "iam"),
}
SUFFIX_ACTIONS = {
    "create": ("config-created", "configuration"),
    "update": ("config-modified", "configuration"),
    "delete": ("config-deleted", "configuration"),
}
EVENT_ACTIONS = {
    "AUTHENTICATION": "logged-in",
    "WEBSHELL_AUTHENTICATION": "logged-in",
    "LOGOUT": "logged-out",
    "WEBSHELL_LOGOUT": "logged-out",
}
ALERT_SEVERITY = {"INFO": 1, "NOTICE": 2, "WARNING": 3, "ERROR": 4, "CRITICAL": 5, "ALERT": 6, "EMERGENCY": 7}


def log(message):
    print(f"truenas: {message}", flush=True)


def load(name, default):
    try:
        with open(f"{DATA}/{name}.json") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def save(name, value):
    path = f"{DATA}/{name}.json"
    with open(f"{path}.tmp", "w") as f:
        json.dump(value, f)
    os.replace(f"{path}.tmp", path)


def send(event):
    """Hands an event to the agent, waiting while it starts or its queue is full."""
    message = b"1:truenas:" + json.dumps(event).encode()
    while True:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
                s.connect(AGENT_SOCKET)
                s.send(message)
            # Stay well below the 500 events per second the agent forwards.
            time.sleep(0.01)
            return
        except OSError as e:
            log(f"the agent is not accepting events ({e}), retrying")
            time.sleep(5)


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class TrueNAS:
    """One lasting connection, because TrueNAS records every login in its audit log."""

    def __init__(self, url, api_key):
        # Unverified: TrueNAS's certificate is self-signed by default, and this
        # container runs on the NAS, so the connection never leaves the machine.
        self.ws = websocket.create_connection(
            url, timeout=120, sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
        )
        self.id = 0
        if not self.call("auth.login_with_api_key", api_key):
            raise PermissionError("TrueNAS rejected TRUENAS_API_KEY")

    def call(self, method, *params):
        self.id += 1
        self.ws.send(json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}))
        while True:
            reply = json.loads(self.ws.recv())
            if reply.get("id") == self.id:
                if "error" in reply:
                    # Only the reason: the rest can contain internal details.
                    error = reply["error"]
                    raise RuntimeError(f"{method}: {(error.get('data') or {}).get('reason') or error['message']}")
                return reply["result"]


def audit_event(row):
    """Translates one entry of the TrueNAS audit log to Wazuh's field names."""
    kind, data, ok = row["event"], row["event_data"] or {}, row["success"]
    user = row["username"]
    event = {
        "dataset": f"truenas.{row['service'].lower()}",
        "id": row["audit_id"],
        "code": kind,
        "start": iso(row["message_timestamp"]),
        "outcome": "success" if ok else "failure",
    }
    result = {"module": "truenas", "event": event}
    path = None

    if kind in EVENT_ACTIONS:
        event["category"] = "authentication"
        event["action"] = EVENT_ACTIONS[kind] if ok else "authentication-failure"
        # A failed login has no session yet, so the name is in the event itself.
        credentials = (data.get("credentials") or {}).get("credentials_data") or {}
        user = credentials.get("username") or data.get("clientAccount") or data.get("username") or user
        text = event["action"].replace("-", " ")
        if data.get("error"):
            text += f": {data['error']}"
    elif kind == "METHOD_CALL":
        method = data["method"]
        event["code"] = method
        text = data.get("description") or method
        action, event["category"] = METHOD_ACTIONS.get(method) or SUFFIX_ACTIONS.get(
            method.rsplit(".", 1)[-1], (method, "configuration")
        )
        # Wazuh's rules read "user-created" as "a user now exists".
        event["action"] = action if ok else method
        # Descriptions read "Create user bob".
        target = text.split(" ", 2)[2] if text.count(" ") >= 2 else None
        if method in ("user.create", "user.update", "user.delete"):
            result["target_user"] = target
        elif method == "user.set_password":
            result["target_user"] = text.rsplit(" ", 1)[-1]
        elif method.startswith("group."):
            result["group"] = target
    elif row["service"] == "SMB":
        event["category"] = "file"
        event["action"] = kind.lower().replace("_", "-")
        path = (data.get("dst_file") or data.get("file") or {}).get("path")
        text = f"{event['action']} {path or ''}".strip()
        if data.get("src_file"):
            text = f"{event['action']} {data['src_file']['path']} to {path}"
    else:
        event["category"] = "host"
        event["action"] = kind.lower().replace("_", "-")
        text = f"{event['action']}: {data.get('reason') or 'no reason given'}"

    result["user"] = user
    if path:
        result["path"] = path
    try:
        result["ip"] = str(ipaddress.ip_address(row["address"]))
    except ValueError:
        pass
    result["message"] = f"TrueNAS {row['service']}: {text}" + ("" if ok else " (failed)")
    return result


def forward_audit(api, service, state):
    position = state.setdefault(service, {"since": int(time.time()), "seen": []})
    while True:
        rows = api.call("audit.query", {
            "services": [service],
            "query-filters": [["message_timestamp", ">=", position["since"]]],
            "query-options": {"order_by": ["message_timestamp"], "limit": AUDIT_PAGE},
        })
        new = [r for r in rows if r["audit_id"] not in position["seen"]]
        for row in new:
            send(audit_event(row))
        if new:
            last = new[-1]["message_timestamp"]
            position["seen"] = [r["audit_id"] for r in rows if r["message_timestamp"] == last]
            position["since"] = last
        elif len(rows) == AUDIT_PAGE:
            # A full page within one second, all of it sent: step over it.
            position["since"] += 1
        save("audit", state)
        if len(rows) < AUDIT_PAGE:
            return


def alert_event(alert, action):
    return {
        "module": "truenas",
        "event": {
            "dataset": "truenas.alert",
            "id": alert["uuid"],
            "code": alert["klass"],
            "category": "host",
            "action": action,
            "severity": ALERT_SEVERITY.get(alert["level"], 3),
        },
        "message": f"TrueNAS {alert['level']}: {alert['text']}" + (" (cleared)" if action == "alert-cleared" else ""),
    }


def forward_alerts(api, state):
    current = {}
    for a in api.call("alert.list"):
        if not a["dismissed"]:
            text = html.unescape(re.sub(r"<[^>]+>", " ", a["formatted"] or a["text"]))
            current[a["uuid"]] = {
                "uuid": a["uuid"], "klass": a["klass"], "level": a["level"], "text": " ".join(text.split())
            }
    for uuid in current.keys() - state.keys():
        send(alert_event(current[uuid], "alert-raised"))
    for uuid in state.keys() - current.keys():
        send(alert_event(state[uuid], "alert-cleared"))
    if current.keys() != state.keys():
        save("alerts", current)
    return current


def app_images(api):
    """Maps each image an app runs to the exact version that is installed."""
    digests = {}
    for image in api.call("app.image.query"):
        for tag in image["repo_tags"]:
            digests[tag] = (image["repo_digests"] or [None])[0]
    names = {n for app in api.call("app.query") for n in app["active_workloads"]["images"]}
    return {n: digests.get(n) or (n if "@sha256:" in n else None) for n in names}


def vulnerability_event(image, kind, v):
    return {
        "module": "vulnerability-scanner",
        "collector": "trivy",
        "data": {
            "event": {"type": kind},
            "vulnerability": {
                "id": v["id"],
                "enumeration": "CVE" if v["id"].startswith("CVE-") else v["id"].split("-")[0],
                "classification": "CVSS",
                "category": "Packages",
                "description": v["title"],
                "severity": v["severity"],
                "score": {"base": v["score"], "version": "3.1"} if v["score"] else {},
                "detected_at": v["detected"],
                "published_at": v["published"],
                "scanner": {
                    "vendor": "Trivy",
                    "reference": v["url"],
                    "condition": f"Fixed in {v['fixed']}" if v["fixed"] else "No fix available",
                },
            },
            "package": {
                "name": v["package"],
                "version": v["installed"],
                "type": v["type"],
                "description": f"App image {image}",
            },
        },
    }


def scan(reference):
    out = subprocess.run(
        ["trivy", "image", "--quiet", "--scanners", "vuln", "--image-src", "remote", "--format", "json",
         "--timeout", "30m", "--cache-dir", f"{DATA}/trivy",
         # Belongs to system packages, which are checked anyway. Debian's one
         # file there would make Trivy fetch its 1 GB Java database.
         "--skip-dirs", "/usr/share/java", reference],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if out.returncode:
        raise RuntimeError((out.stderr.strip().splitlines() or ["unknown error"])[-1])
    found = {}
    for result in json.loads(out.stdout).get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            scores = [s["V3Score"] for s in (v.get("CVSS") or {}).values() if s.get("V3Score")]
            found[f"{v['VulnerabilityID']} {v['PkgName']}"] = {
                "id": v["VulnerabilityID"],
                "title": v.get("Title") or v.get("Description", "")[:500],
                "severity": v["Severity"].capitalize(),
                "score": max(scores, default=None),
                "url": v.get("PrimaryURL"),
                "published": v.get("PublishedDate"),
                "fixed": v.get("FixedVersion"),
                "package": v["PkgName"],
                "installed": v["InstalledVersion"],
                "type": result["Type"],
                "detected": iso(time.time()),
            }
    return found


def scan_apps(images):
    """Scans the images and sends what changed since the previous scan."""
    known = load("vulnerabilities", {})
    for image in sorted(images.keys() | known.keys()):
        before = known.get(image, {})
        if image not in images:
            found = {}
        elif not images[image]:
            log(f"cannot scan {image}: it was built on this machine and is in no registry")
            continue
        else:
            try:
                found = scan(images[image])
            except Exception as e:
                log(f"cannot scan {image}: {e}")
                continue
        added, gone = found.keys() - before.keys(), before.keys() - found.keys()
        for key in added:
            send(vulnerability_event(image, "upsert", found[key]))
        for key in gone:
            send(vulnerability_event(image, "delete", before[key]))
        log(f"scanned {image}: {len(found)} vulnerabilities, {len(added)} new, {len(gone)} resolved")
        if image in images:
            known[image] = found
        else:
            del known[image]
        save("vulnerabilities", known)


def main():
    api_key = os.environ.get("TRUENAS_API_KEY")
    if not api_key:
        log("TRUENAS_API_KEY is not set: no audit log, alerts or app vulnerabilities")
        while True:
            time.sleep(3600)

    api = TrueNAS(os.environ["TRUENAS_URL"], api_key)
    log("connected to the TrueNAS API")
    audit, alerts = load("audit", {}), load("alerts", {})
    scanner, next_scan = None, 0
    while True:
        for service in ("MIDDLEWARE", "SMB"):
            forward_audit(api, service, audit)
        alerts = forward_alerts(api, alerts)
        if time.time() >= next_scan and not (scanner and scanner.is_alive()):
            next_scan = time.time() + SCAN_SECONDS
            scanner = threading.Thread(target=scan_apps, args=(app_images(api),), daemon=True)
            scanner.start()
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except PermissionError as e:
        # Every attempt is a failed login in the audit log.
        log(f"{e}, trying again in 10 minutes")
        time.sleep(600)
    except (OSError, websocket.WebSocketException) as e:
        # start.sh starts the script again.
        log(f"no connection to the TrueNAS API ({e}), trying again in 30 seconds")
