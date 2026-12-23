#!/usr/bin/env python3
"""SENTINEL • local Linux security monitor."""

import argparse
import curses
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time

import psutil

DEFAULTS = [
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/ssh/sshd_config",
    str(Path.home() / ".ssh/authorized_keys"),
]
COLORS = [252, 81, 114, 215, 203, 110, 141]
LEVEL = {"INFO": 2, "WARN": 3, "HIGH": 4}
PAGES = ["Overview", "Events", "Network", "Files", "Processes"]


def database(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript("""
    CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, trusted TEXT, last TEXT);
    CREATE TABLE IF NOT EXISTS events(ts INTEGER, level TEXT, source TEXT, detail TEXT);
    """)
    return db


def fingerprint(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode):
                return None
            data = f.read(4194305)
            if len(data) > 4194304:
                return None
            return (
                f"{s.st_uid}:{s.st_gid}:{s.st_mode:o} "
                + hashlib.sha256(data).hexdigest()
            )
    except FileNotFoundError:
        return "missing"
    except OSError:
        return None


def inspect_file(db, path, emit, accept=False):
    value = fingerprint(path)
    if value is None or (accept and value == "missing"):
        return "UNREADABLE"
    row = db.execute("SELECT trusted,last FROM files WHERE path=?", (path,)).fetchone()
    if not row or accept:
        db.execute("INSERT OR REPLACE INTO files VALUES(?,?,?)", (path, value, value))
        emit("INFO", "FILE", ("Accepted " if accept else "Baseline ") + path)
        return "ABSENT" if value == "missing" else "MATCH"
    trusted, last = row
    if value != last:
        if value == trusted:
            emit("INFO", "FILE", "Restored " + path)
        else:
            action = "Removed " if value == "missing" else "Changed "
            emit("HIGH", "FILE", action + path)
        db.execute("UPDATE files SET last=? WHERE path=?", (value, path))
    if trusted != value:
        return "CHANGED"
    return "ABSENT" if value == "missing" else "MATCH"


class Auth:
    def __init__(self, path):
        self.path = path
        self.offset = None
        self.ident = None
        self.failures = {}

    def poll(self, emit):
        try:
            with open(self.path, "rb") as f:
                s = os.fstat(f.fileno())
                if not stat.S_ISREG(s.st_mode):
                    return "unavailable"
                ident = (s.st_dev, s.st_ino)
                if self.offset is None:
                    self.offset = s.st_size
                elif self.ident != ident or self.offset > s.st_size:
                    self.offset = 0
                self.ident = ident
                f.seek(self.offset)
                for _ in range(500):
                    line = f.readline(16384)
                    if not line or (not line.endswith(b"\n") and len(line) < 16384):
                        break
                    self.offset = f.tell()
                    self.parse(line.decode(errors="replace"), emit)
                return "tailing"
        except OSError:
            return "unavailable"

    def parse(self, line, emit):
        match = re.search(
            r"sshd(?:-session)?(?:\[\d+\])?: (Failed|Accepted) (?:password|publickey).*? from (\S+)",
            line,
        )
        if not match:
            return
        try:
            ip = str(ipaddress.ip_address(match[2]))
        except ValueError:
            return
        if match[1] == "Accepted":
            emit("INFO", "SSH", "Login from " + ip)
            return
        now = time.monotonic()
        times = [t for t in self.failures.get(ip, []) if now - t < 60] + [now]
        self.failures[ip] = times[-6:]
        if len(self.failures) > 4096:
            self.failures.pop(next(iter(self.failures)))
        emit("WARN", "SSH", "Failed login from " + ip)
        if len(times) == 5:
            emit("HIGH", "SSH", "5 failures observed within 60s from " + ip)


def network():
    result = set()
    for c in psutil.net_connections("tcp"):
        if c.status == "LISTEN":
            result.add(f"LISTEN   {c.laddr.ip}:{c.laddr.port}   pid {c.pid or '?'}")
        elif c.status == "ESTABLISHED" and c.raddr:
            result.add(f"PEER     {c.raddr.ip}:{c.raddr.port}   pid {c.pid or '?'}")
    return result


def processes():
    return {
        f"{p.pid:7}  {(p.info['name'] or '?').replace(' ', '_')}  {p.info['exe'] or '?'}"
        for p in psutil.process_iter(["name", "exe"])
    }


class Monitor:
    def __init__(self, db, args):
        self.db, self.args = db, args
        self.auth = Auth(args.auth_log)
        self.previous = {}
        self.graph = ""
        self.pending = False

    def emit(self, level, source, detail):
        self.db.execute(
            "INSERT INTO events VALUES(?,?,?,?)",
            (int(time.time()), level, source, detail),
        )
        if level == "HIGH":
            self.pending = True

    def snapshot(self, name, fetch):
        try:
            values = fetch()
        except (OSError, psutil.Error):
            return ["Unavailable • check permissions"]
        for item in sorted(values - self.previous.get(name, values)):
            if name == "TCP":
                self.emit("WARN" if item.startswith("LISTEN") else "INFO", name, item)
            elif item.split(maxsplit=2)[-1].startswith(
                ("/tmp/", "/var/tmp/", "/dev/shm/")
            ):
                self.emit("WARN", name, "Temporary executable " + item)
        self.previous[name] = values
        return sorted(values)

    def tick(self, step):
        with self.db:
            if self.args.demo:
                cpu = [16, 32, 72, 54, 23, 40][step % 6]
                ram, auth = 47, "simulated"
                net = [
                    "LISTEN   127.0.0.1:3000   pid 2130",
                    "PEER     192.0.2.17:443   pid 714",
                ]
                procs = [
                    "    714  browser  /usr/bin/browser",
                    "   2130  node  /usr/bin/node",
                ]
                files = [
                    "MATCH       /etc/hosts",
                    ("CHANGED" if step >= 3 else "MATCH") + "     /etc/ssh/sshd_config",
                ]
                demo = [
                    ("INFO", "FILE", "Baseline /etc/hosts"),
                    ("INFO", "TCP", net[1]),
                    ("WARN", "SSH", "Failed login from 192.0.2.31"),
                    ("HIGH", "FILE", "Changed /etc/ssh/sshd_config"),
                    ("WARN", "TCP", net[0]),
                    ("INFO", "SSH", "Login from 192.0.2.10"),
                ]
                self.emit(*demo[step % 6])
            else:
                cpu, ram = psutil.cpu_percent(), psutil.virtual_memory().percent
                auth = self.auth.poll(self.emit)
                files = [
                    f"{inspect_file(self.db, p, self.emit):12}{p}"
                    for p in self.args.paths
                ]
                net = self.snapshot("TCP", network)
                procs = self.snapshot("PROC", processes)
            self.db.execute(
                "DELETE FROM events WHERE rowid <= (SELECT rowid FROM events ORDER BY rowid DESC LIMIT 1 OFFSET 5000)"
            )
        if self.pending and self.args.notify and not self.args.demo:
            try:
                subprocess.run(
                    ["notify-send", "SENTINEL", "High priority event • check Events"],
                    timeout=1,
                    stderr=subprocess.DEVNULL,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        self.pending = False
        self.graph = (self.graph + "▁▂▃▄▅▆▇█"[min(7, int(cpu / 12.5))])[-18:]
        events = history(self.db)
        recent = [e for e in events if e["ts"] >= time.time() - 900]
        penalty = sum({"INFO": 0, "WARN": 5, "HIGH": 20}[e["level"]] for e in recent)
        return dict(
            cpu=cpu,
            ram=ram,
            graph=self.graph,
            auth=auth,
            files=files,
            network=net,
            processes=procs,
            events=events,
            score=max(0, 100 - penalty),
        )


def history(db):
    return [dict(r) for r in db.execute("SELECT * FROM events ORDER BY rowid DESC")]


def render(data, page, demo, alerts=False):
    header = [
        (
            1,
            " ◈  SENTINEL      /   HOST MONITOR                "
            + ("DEMO" if demo else "LIVE"),
        ),
        (5, " " + "─" * 72),
        (
            6,
            "  "
            + "   ".join(
                f"{i+1} {p.upper() if page==i else p}" for i, p in enumerate(PAGES)
            ),
        ),
    ]
    body = []
    if page == 0:
        header.extend(
            [
                (
                    1,
                    f"  CPU  {data['cpu']:4.0f}%  {data['graph']:▁<18}     RAM  {data['ram']:3.0f}%   SSH  {data['auth']}",
                ),
                (
                    3,
                    f"  Event score  {data['score']:3}/100   •   15 min   •   WARN −5   HIGH −20",
                ),
            ]
        )
        for item in data["files"]:
            if item.startswith(("CHANGED", "UNREADABLE")):
                header.append((4, "  " + item))
        for key in ("network", "processes"):
            if data[key] and data[key][0].startswith("Unavailable"):
                header.append((3, "  " + key + " unavailable"))
    title = [
        "Recent events",
        "History",
        "TCP • listeners and remote peers",
        "Integrity",
        "PID      Name and executable",
    ][page]
    header.append((1, "  " + title + (" • alerts only" if alerts and page < 2 else "")))
    if page < 2:
        for e in data["events"]:
            if alerts and e["level"] == "INFO":
                continue
            stamp = time.strftime("%m-%d %H:%M:%S", time.localtime(e["ts"]))
            body.append(
                (
                    LEVEL[e["level"]],
                    f"  {stamp}  {e['level']:5} {e['source']:5} {e['detail']}",
                )
            )
    else:
        for value in data[["network", "files", "processes"][page - 2]]:
            body.append(
                (4 if value.startswith(("CHANGED", "UNREADABLE")) else 0, "  " + value)
            )
    return header, body or [(5, "  No entries")]


def dashboard(win, monitor):
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    color = (
        curses.has_colors() and curses.COLORS >= 256 and "NO_COLOR" not in os.environ
    )
    if color:
        curses.use_default_colors()
        for i, code in enumerate(COLORS):
            curses.init_pair(i + 1, code, -1)
    win.timeout(150)
    win.keypad(True)
    page = offset = step = 0
    alerts = False
    due = 0
    while True:
        if time.monotonic() >= due:
            data = monitor.tick(step)
            step += 1
            due = time.monotonic() + 2
        h, w = win.getmaxyx()
        head, body = render(data, page, monitor.args.demo, alerts)
        size = max(1, h - len(head) - 2)
        offset = min(offset, max(0, len(body) - size))
        lines = head + body[offset : offset + size]
        if h < len(head) + 3 or w < 45:
            lines = [(3, " Enlarge terminal • q quit")]
        else:
            lines += [(0, "")] * (h - len(lines) - 1)
            lines.append((5, "  1–5 views   ↑↓ scroll   a alerts   q quit"))
        win.erase()
        for y, (shade, line) in enumerate(lines):
            try:
                win.addstr(
                    y,
                    0,
                    "".join(c if c.isprintable() else " " for c in line)[: w - 1],
                    curses.color_pair(shade + 1) if color else 0,
                )
            except curses.error:
                pass
        key = win.getch()
        if key in (ord("q"), 27):
            return
        if 49 <= key <= 53:
            page, offset = key - 49, 0
        elif key == ord("a"):
            alerts, offset = not alerts, 0
        elif key == curses.KEY_DOWN:
            offset += 1
        elif key == curses.KEY_UP:
            offset = max(0, offset - 1)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    parser.add_argument(
        "--notify", action="store_true", help="desktop alerts for HIGH events"
    )
    parser.add_argument(
        "--file", action="append", default=[], help="additional path to monitor"
    )
    parser.add_argument("--auth-log", default="/var/log/auth.log")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="JSON snapshot")
    mode.add_argument("--export", choices=["html", "json"], help="print stored history")
    mode.add_argument(
        "--accept", metavar="FILE", help="trust current state of one regular file"
    )
    args = parser.parse_args()
    args.paths = list(dict.fromkeys(DEFAULTS + [os.path.abspath(p) for p in args.file]))
    if args.demo:
        if args.accept or args.export:
            parser.error("demo has no persistent state")
        db = database(":memory:")
    else:
        root = (
            Path(os.getenv("XDG_STATE_HOME") or Path.home() / ".local/state")
            / "sentinel"
        )
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        db = database(root / "history.sqlite")
    monitor = Monitor(db, args)
    if args.export:
        events = history(db)
        report = json.dumps(events, indent=2)
        if args.export == "html":
            report = """<!doctype html><meta charset=utf-8><title>Sentinel</title>
            <style>body{background:#101726;color:#aae4ed;font:16px monospace;margin:4%}
            table{width:100%;text-align:left;border-collapse:collapse}
            td,th{padding:12px;border-bottom:1px solid #304053}
            .HIGH{color:#ff8484}.WARN{color:#ffd580}</style>
            <h1>SENTINEL / Event archive</h1><table>
            <tr><th>Local time</th><th>Priority</th><th>Source</th><th>Details</th></tr>"""
            for event in events:
                stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event["ts"]))
                level = html.escape(event["level"])
                report += f'<tr class="{level}"><td>{stamp}</td><td>{level}</td>'
                report += f'<td>{html.escape(event["source"])}</td><td>{html.escape(event["detail"])}</td></tr>'
            report += "</table>"
        print(report)
    elif args.accept:
        with db:
            path = os.path.abspath(args.accept)
            if inspect_file(db, path, monitor.emit, True) != "MATCH":
                raise SystemExit("Cannot accept this file")
            print("Accepted", path)
    elif args.once:
        print(json.dumps(monitor.tick(0), indent=2))
    else:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            parser.error("use --once for noninteractive output")
        curses.wrapper(dashboard, monitor)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (sqlite3.Error, OSError, curses.error) as error:
        raise SystemExit(str(error))
