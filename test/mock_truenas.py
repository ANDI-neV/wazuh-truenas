"""Stands in for the TrueNAS API, with the message formats of TrueNAS 25.10 and 26.

Usage: mock_truenas.py CERT KEY   (listens on wss://127.0.0.1:443/api/current)
Needs the `websockets` Python package. Accepts the API key "1-test".
"""

import asyncio
import json
import ssl
import sys
import time
import uuid

import websockets

START = int(time.time())


def entry(service, event, data, user="truenas_admin", address="192.168.1.50", success=True):
    return {
        "audit_id": str(uuid.uuid4()), "message_timestamp": 0, "timestamp": {"$date": 0},
        "address": address, "username": user, "session": str(uuid.uuid4()), "service": service,
        "service_data": {"vers": {"major": 0, "minor": 1}}, "event": event, "event_data": data, "success": success,
    }


def login(user, ok, error=None, **kwargs):
    credentials = {"credentials": "LOGIN_PASSWORD", "credentials_data": {"username": user}}
    return entry("MIDDLEWARE", "AUTHENTICATION", {"credentials": credentials, "error": error},
                 user=user if ok else ".UNAUTHENTICATED", success=ok, **kwargs)


def method(name, description, **kwargs):
    return entry("MIDDLEWARE", "METHOD_CALL", {
        "method": name, "params": [], "description": description, "authenticated": True, "authorized": True,
    }, **kwargs)


def smb(event, **data):
    return entry("SMB", event, data, user="alice", address="192.168.1.60")


OK = {"type": "NTSTATUS", "value_raw": 0, "value_parsed": "SUCCESS"}
WRONG_PASSWORD = {"type": "NTSTATUS", "value_raw": 3221225578, "value_parsed": "NT_STATUS_WRONG_PASSWORD"}
AUDIT = [
    login("root", False, "Bad username or password", address="203.0.113.7"),
    login("truenas_admin", True),
    method("user.create", "Create user mallory"),
    method("user.update", "Update user mallory"),
    method("group.create", "Create group backup"),
    method("api_key.create", "Create API key automation"),
    method("sharing.smb.update", "SMB share update media"),
    method("app.start", "App: Starting jellyfin"),
    method("user.delete", "Delete user mallory", user="readonly", success=False),
    entry("MIDDLEWARE", "REBOOT", {"reason": "Kernel update"}),
    smb("AUTHENTICATION", clientAccount="alice", remoteAddress="192.168.1.60", result=WRONG_PASSWORD) | {"success": False},
    smb("RENAME", src_file={"path": "docs/a.txt"}, dst_file={"path": "docs/a.txt.locked"}, result=OK),
    smb("UNLINK", file={"path": "docs/b.txt", "type": "REGULAR", "name": "b.txt"}, result=OK),
]
for i, e in enumerate(AUDIT):
    e["message_timestamp"] = START + 60 + i // 3  # several per second


def alert(name, level, text):
    return {"id": name, "uuid": str(uuid.uuid4()), "source": "", "klass": name, "level": level, "text": text,
            "formatted": text, "dismissed": False, "datetime": {"$date": START * 1000}, "node": "truenas"}


DEGRADED = alert("VolumeStatus", "CRITICAL", "Pool tank state is DEGRADED: One or more devices has <br>failed &amp; is offline.")
UPDATE = alert("HasUpdate", "INFO", "A system update is available.")

IMAGES = {  # image: exact version. Old versions, so that there is something to find.
    "nginx:1.27.0": "nginx@sha256:98f8ec75657d21b924fe4f69b6b9bff2f6550ea48838af479d8894a852000e40",
    "local/build:dev": None,
}


def handle(name, params):
    if name == "auth.login_with_api_key":
        return params[0] == "1-test"
    if name == "audit.query":
        query, options = params[0], params[0]["query-options"]
        (_, _, since), (_, _, until) = query["query-filters"]
        rows = [e for e in AUDIT if e["service"] in query["services"] and since <= e["message_timestamp"] < until]
        rows.sort(key=lambda e: [e[field] for field in options["order_by"]])
        return rows[options["offset"]:][:options["limit"]]
    if name == "alert.list":
        # The pool recovers after five minutes.
        return [UPDATE] + ([DEGRADED] if time.time() < START + 300 else [])
    if name == "app.image.query":
        return [{"id": "x", "repo_tags": [t], "repo_digests": [d] if d else [], "dangling": False}
                for t, d in IMAGES.items()]
    if name == "app.query":
        # Apps list images as they were requested, not by their tags.
        return [{"name": "web", "state": "RUNNING", "active_workloads": {"images": [f"docker.io/{i}" for i in IMAGES]}}]
    raise ValueError(name)


async def serve(ws):
    async for raw in ws:
        request = json.loads(raw)
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        try:
            reply["result"] = handle(request["method"], request["params"])
        except Exception as e:
            reply["error"] = {"code": -32000, "message": "Method call error", "data": {"reason": repr(e)}}
        print(request["method"], flush=True)
        await ws.send(json.dumps(reply))


async def main():
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(sys.argv[1], sys.argv[2])
    # Like TrueNAS, send no pings.
    async with websockets.serve(serve, "127.0.0.1", 443, ssl=tls, ping_interval=None):
        await asyncio.Future()


asyncio.run(main())
