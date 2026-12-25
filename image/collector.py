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
AGENT_STATE = "/var/ossec/var/run/wazuh-agentd.state"
DATA = os.environ.get("DATA_DIR", "/var/ossec/etc/truenas")
SYSLOG_ADDRESS = ("127.0.0.1", 5140)
# <priority>1 time host program pid message-id data message
SYSLOG_LINE = re.compile(r"<\d+>1 (\S+) (\S+) (\S+) (\S+) \S+ (?:-|\[.*?\]) (.*)", re.DOTALL)
POLL_SECONDS = 60
SCAN_SECONDS = 24 * 3600
AUDIT_PAGE = 1000
# TrueNAS writes audit entries with a short delay.
AUDIT_DELAY = 10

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


def connected():
    try:
        with open(AGENT_STATE) as f:
            return "status='connected'" in f.read()
    except FileNotFoundError:
        return False


def send(event):
    """Hands an event to the agent, waiting until it has a connection to Wazuh.

    The agent confirms nothing, so the few events it holds when the connection
    breaks can still get lost.
    """
    message = b"1:truenas:" + (event if isinstance(event, str) else json.dumps(event)).encode()
    while True:
        while not connected():
            time.sleep(5)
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


def syslog_line(line):
    """Turns a line in the RFC 5424 format, which Wazuh cannot read, into one like in /var/log/syslog."""
    try:
        when, host, program, pid, message = SYSLOG_LINE.fullmatch(line).groups()
        when = datetime.fromisoformat(when).strftime("%b %e %H:%M:%S")
    except (AttributeError, ValueError):
        return line
    return f"{when} {host} {program}" + ("" if pid == "-" else f"[{pid}]") + f": {message}"


def receive_syslog():
    """Takes the system log from TrueNAS's syslog setting, for an app that cannot mount /var/log."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(SYSLOG_ADDRESS)
        while True:
            send(syslog_line(s.recv(65536).decode(errors="replace").strip()))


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
        reason = data.get("error") or (data.get("result") or {}).get("value_parsed")
        if reason and not ok:
            text += f": {reason}"
    elif kind == "METHOD_CALL":
        method = data["method"]
        event["code"] = method
        text = data.get("description") or method
        if text.endswith(":"):
            # TrueNAS 25.10 leaves out the details of "Service Control:".
            text += "".join(f" {p}" for p in data["params"] if isinstance(p, str))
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
    """Sends the entries since the previous call. If it fails halfway, it starts over next time."""
    until = int(time.time()) - AUDIT_DELAY
    since, offset = state.get(service, until), 0
    while True:
        rows = api.call("audit.query", {
            "services": [service],
            "query-filters": [["message_timestamp", ">=", since], ["message_timestamp", "<", until]],
            "query-options": {"order_by": ["message_timestamp", "audit_id"], "offset": offset, "limit": AUDIT_PAGE},
        })
        for row in rows:
            try:
                event = audit_event(row)
            except Exception as e:
                log(f"skipped audit entry {row['audit_id']}, which has an unknown format: {e!r}")
                continue
            send(event)
        if len(rows) < AUDIT_PAGE:
            break
        offset += AUDIT_PAGE
    state[service] = until
    save("audit", state)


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


def full_name(image):
    """Docker's short name "nginx" stands for "docker.io/library/nginx:latest"."""
    image = re.sub(r"^docker\.io/", "", image)
    image = re.sub(r"^library/", "", image)
    return image if ":" in image.rsplit("/", 1)[-1] else f"{image}:latest"


def app_images(api):
    """Maps each image that apps use to its digest, or to None if it is in no registry."""
    digests = {}
    for image in api.call("app.image.query"):
        for tag in image["repo_tags"]:
            digests[full_name(tag)] = (image["repo_digests"] or [None])[0]
    before = load("apps", {})
    # A stopped app lists no images, but still has the ones it ran before.
    apps = {
        app["name"]: [full_name(n) for n in app["active_workloads"]["images"]] or before.get(app["name"], [])
        for app in api.call("app.query")
    }
    # This container is an app too, so an empty list means that Docker is not ready.
    if not apps:
        return None
    save("apps", apps)
    return {n: digests.get(n) or (n if "@sha256:" in n else None) for names in apps.values() for n in names}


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
                "name": ", ".join(v["packages"]),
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
            # One program is often split into several packages with the same
            # vulnerabilities. Report each vulnerability once.
            entry = found.setdefault(v["VulnerabilityID"], {
                "id": v["VulnerabilityID"],
                "title": v.get("Title") or v.get("Description", "")[:500],
                "severity": v["Severity"].capitalize(),
                "score": max(scores, default=None),
                "url": v.get("PrimaryURL"),
                "published": v.get("PublishedDate"),
                "fixed": v.get("FixedVersion"),
                "packages": [],
                "installed": v["InstalledVersion"],
                "type": result["Type"],
                "detected": iso(time.time()),
            })
            if v["PkgName"] not in entry["packages"]:
                entry["packages"].append(v["PkgName"])
    return found


def scan_apps(images):
    """Scans the images and sends what changed since the previous scan."""
    known = load("vulnerabilities", {})
    for image in sorted(images.keys() | known.keys()):
        before = known.get(image, {})
        if image not in images:
            found = {}
        elif not images[image]:
            log(f"cannot scan {image}: it did not come from a registry")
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
    if not os.path.isdir("/host/var/log"):
        log("waiting for the system log from TrueNAS's syslog setting at {}:{}".format(*SYSLOG_ADDRESS))
        threading.Thread(target=receive_syslog, daemon=True).start()
    api_key = os.environ.get("TRUENAS_API_KEY")
    if not api_key:
        log("TRUENAS_API_KEY is not set: no audit log, alerts or app vulnerabilities")
        while True:
            time.sleep(3600)

    os.makedirs(DATA, exist_ok=True)
    audit, alerts = load("audit", {}), load("alerts", {})
    scanner, next_scan = None, 0
    while True:
        try:
            api = TrueNAS(os.environ["TRUENAS_URL"], api_key)
            log("connected to the TrueNAS API")
            while True:
                for service in ("MIDDLEWARE", "SMB"):
                    forward_audit(api, service, audit)
                alerts = forward_alerts(api, alerts)
                if time.time() >= next_scan and not (scanner and scanner.is_alive()):
                    images = app_images(api)
                    if images is not None:
                        next_scan = time.time() + SCAN_SECONDS
                        scanner = threading.Thread(target=scan_apps, args=(images,), daemon=True)
                        scanner.start()
                time.sleep(POLL_SECONDS)
        except PermissionError as e:
            # Every attempt is a failed login in the audit log.
            log(f"{e}, trying again in 10 minutes")
            time.sleep(600)
        except (OSError, RuntimeError, websocket.WebSocketException) as e:
            log(f"the TrueNAS API failed ({e}), trying again in 30 seconds")
            time.sleep(30)


if __name__ == "__main__":
    main()
