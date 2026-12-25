"""Tests of image/collector.py. They run inside the image, see .github/workflows/image.yml."""

import os
import sys
import tempfile
import time
import unittest

os.environ["DATA_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, "/truenas")
import collector  # noqa: E402

NOW = int(time.time())


def audit_row(number, when):
    return {"audit_id": f"{number:05}", "message_timestamp": when, "service": "SMB", "event": "WRITE",
            "username": "bob", "event_data": {"file": {"path": "a.txt"}}, "success": True, "address": "192.168.1.5"}


class API:
    """Answers like TrueNAS."""

    def __init__(self, rows=(), apps=(), fail_at=None):
        self.rows, self.apps, self.fail_at, self.calls = rows, apps, fail_at, 0

    def call(self, method, query=None):
        self.calls += 1
        if self.calls == self.fail_at:
            raise RuntimeError("connection lost")
        if method == "app.query":
            return self.apps
        if method == "app.image.query":
            return [{"repo_tags": ["nginx:latest"], "repo_digests": ["nginx@sha256:1"]}]
        (_, _, since), (_, _, until) = query["query-filters"]
        options = query["query-options"]
        rows = [r for r in self.rows if since <= r["message_timestamp"] < until]
        return rows[options["offset"]:][:options["limit"]]


def app(name, *images):
    return {"name": name, "active_workloads": {"images": list(images)}}


class Audit(unittest.TestCase):
    def setUp(self):
        self.sent = []
        collector.send = lambda event: self.sent.append(event["event"]["id"])
        # More than two pages, most of them within the same second.
        self.rows = [audit_row(i, NOW - 60) for i in range(2500)] + [audit_row(9000, NOW - 50)]

    def test_sends_every_entry_once(self):
        state = {"SMB": NOW - 100}
        for _ in range(2):
            collector.forward_audit(API(self.rows), "SMB", state)
        self.assertEqual(self.sent, [r["audit_id"] for r in self.rows])

    def test_repeats_after_a_failure(self):
        state, api = {"SMB": NOW - 100}, API(self.rows, fail_at=2)
        with self.assertRaises(RuntimeError):
            collector.forward_audit(api, "SMB", state)
        collector.forward_audit(api, "SMB", state)
        self.assertEqual(set(self.sent), {r["audit_id"] for r in self.rows})

    def test_starts_at_the_present(self):
        collector.forward_audit(API(self.rows), "SMB", {})
        self.assertEqual(self.sent, [])

    def test_skips_unknown_entries(self):
        broken = dict(audit_row(1, NOW - 60), event=None)
        collector.forward_audit(API([broken, audit_row(2, NOW - 50)]), "SMB", {"SMB": NOW - 100})
        self.assertEqual(self.sent, ["00002"])


class Images(unittest.TestCase):
    def test_names(self):
        for name, full in {
            "nginx": "nginx:latest",
            "docker.io/library/redis:7": "redis:7",
            "ghcr.io/a/b": "ghcr.io/a/b:latest",
            "localhost:5000/x": "localhost:5000/x:latest",
            "n:1@sha256:00": "n:1@sha256:00",
        }.items():
            self.assertEqual(collector.full_name(name), full)

    def test_follows_the_apps(self):
        both = [app("web", "nginx"), app("own", "local")]
        self.assertEqual(collector.app_images(API(apps=both)), {"nginx:latest": "nginx@sha256:1", "local:latest": None})
        self.assertIsNone(collector.app_images(API()), "Docker is not ready")
        self.assertIn("nginx:latest", collector.app_images(API(apps=[app("web"), app("own", "local")])), "stopped")
        self.assertNotIn("nginx:latest", collector.app_images(API(apps=[app("own", "local")])), "deleted")


class Syslog(unittest.TestCase):
    def test_becomes_readable_for_wazuh(self):
        for sent, line in {
            "<38>1 2026-12-05T09:34:16-08:00 truenas sshd 7072 - - Invalid user x from 10.0.0.2 port 5":
                "Dec  5 09:34:16 truenas sshd[7072]: Invalid user x from 10.0.0.2 port 5",
            '<45>1 2026-12-25T09:34:58-08:00 truenas syslog-ng - - [meta sequenceId="1"] established':
                "Dec 25 09:34:58 truenas syslog-ng: established",
            "something else": "something else",
            "<38>1 - truenas sshd 7072 - - no time": "<38>1 - truenas sshd 7072 - - no time",
        }.items():
            self.assertEqual(collector.syslog_line(sent), line)


unittest.main()
