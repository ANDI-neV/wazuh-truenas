#!/usr/bin/python3
"""Replaces Wazuh's active response "disable-account": locks the user in TrueNAS.

Wazuh's agent starts it, and explains the protocol at
https://github.com/wazuh/wazuh/blob/v5.0.0/docs/ref/modules/active-response/architecture.md#json-protocol
"""

import json
import os
import sys
import time

sys.path.insert(0, "/truenas")
from collector import TrueNAS  # noqa: E402


def log(message):
    with open("/var/ossec/logs/active-responses.log", "a") as f:
        f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} active-response/bin/disable-account: {message}\n")


def main():
    request = json.loads(sys.stdin.readline())
    name = request["user"]["name"]
    lock = {"enable": True, "disable": False}[request["command"]]
    if name == "root":
        raise ValueError("root is never locked")
    if lock:
        # Naming the user lets the agent unlock them again when the time is up.
        print(json.dumps({"version": 1, "origin": {"name": "disable-account", "module": "active-response"},
                          "command": "check_keys", "parameters": {"keys": [name]}}), flush=True)
        if json.loads(sys.stdin.readline())["command"] != "continue":
            return
    api = TrueNAS(os.environ["TRUENAS_URL"], os.environ["TRUENAS_API_KEY"])
    users = api.call("user.query", [["username", "=", name], ["local", "=", True]])
    if not users:
        raise ValueError(f"TrueNAS has no local user {name}")
    api.call("user.update", users[0]["id"], {"locked": lock})
    log(f"{'locked' if lock else 'unlocked'} {name}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"failed: {e!r}")
        sys.exit(1)
