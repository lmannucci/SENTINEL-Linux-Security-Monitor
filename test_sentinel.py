import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
import sentinel as s


class TestSentinel(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "sample"
        self.path.write_text("before")
        self.events = []
        self.emit = lambda *row: self.events.append(row)
        self.db = s.database(":memory:")
        self.addCleanup(self.db.close)

    def check(self, accept=False):
        return s.inspect_file(self.db, str(self.path), self.emit, accept)

    def test_changes(self):
        self.assertEqual(self.check(), "MATCH")
        self.path.write_text("after")
        self.assertEqual(self.check(), "CHANGED")
        self.assertEqual(self.check(), "CHANGED")
        self.assertEqual(len(self.events), 2)
        self.assertEqual(self.check(True), "MATCH")
        self.path.unlink()
        self.assertEqual(self.check(), "CHANGED")

    def test_link(self):
        link = self.path.with_suffix(".ln")
        link.symlink_to(self.path)
        self.assertIsNone(s.fingerprint(link))

    def test_auth(self):
        auth = s.Auth(self.path)
        auth.poll(self.emit)
        with self.path.open("a") as f:
            f.write("sshd[2]: Failed password for user from 192.0.2.3 port 123\n" * 5)
        auth.poll(self.emit)
        auth.poll(self.emit)
        self.assertEqual(len(self.events), 6)
        self.assertEqual(self.events[-1][0], "HIGH")
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_text("sshd: Accepted publickey for user from ::1 port 11\n")
        auth.poll(self.emit)
        self.assertEqual(self.events[-1][0], "INFO")

    def test_visibility(self):
        self.assertEqual(s.Auth("/nonexistent/log").poll(self.emit), "unavailable")

    def test_socket(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            self.assertTrue(
                any(f":{sock.getsockname()[1]} " in line for line in s.network())
            )

    def test_restart_and_demo(self):
        env = dict(os.environ, XDG_STATE_HOME=str(self.path.parent))

        def run(*args):
            return json.loads(
                subprocess.check_output([sys.executable, "sentinel.py", *args], env=env)
            )

        run("--demo", "--once")
        self.assertFalse((self.path.parent / "sentinel").exists())
        run("--once", "--file", str(self.path))
        self.path.write_text("changed")
        self.assertTrue(
            run("--once", "--file", str(self.path))["files"][-1].startswith("CHANGED")
        )
        self.assertEqual(run("--export", "json")[0]["level"], "HIGH")
