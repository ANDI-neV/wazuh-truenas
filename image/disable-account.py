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
    api = TrueNAS(os.environ["TRUENAS_URL"], os.environ["TRUENAS_API_KEY"])
    users = api.call("user.query", [["username", "=", name], ["local", "=", True]])
    if not users:
        raise ValueError(f"TrueNAS has no local user {name}")
    if users[0]["locked"] == lock:
        log(f"{name} is already {'locked' if lock else 'unlocked'}")
        return
    if lock and "FULL_ADMIN" in users[0]["roles"] and not api.call("user.query", [
        ["username", "!=", name], ["roles", "rin", "FULL_ADMIN"],
        ["locked", "=", False], ["password_disabled", "=", False],
    ]):
        # TrueNAS's own check counts root, even when root has no password.
        raise ValueError(f"{name} is the only administrator who can log in")
    api.call("user.update", users[0]["id"], {"locked": lock})
    log(f"{'locked' if lock else 'unlocked'} {name}")
    if lock:
        # This makes the agent undo the lock when the time is up. It comes last, so
        # that the agent never unlocks an account that something else has locked.
        print(json.dumps({"version": 1, "origin": {"name": "disable-account", "module": "active-response"},
                          "command": "check_keys", "parameters": {"keys": [name]}}), flush=True)
        sys.stdin.readline()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"failed: {e!r}")
        sys.exit(1)
