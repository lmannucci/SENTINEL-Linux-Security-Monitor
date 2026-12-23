# SENTINEL

A Linux terminal monitor for reviewing SSH activity, file changes, TCP endpoints and running processes. A local SQLite archive keeps the most recent 5,000 events across sessions.

![Sentinel demo showing simulated SSH, network and file events](preview.gif)

## Start with the demo

Use Linux, Python 3.10+ and a UTF-8 terminal with 256 colors. An 80 × 24 window works well. On Debian or Ubuntu install python3-venv if necessary.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 sentinel.py --demo
```

Demo mode uses fictional data in memory. Press **q** to quit. For live monitoring run **python3 sentinel.py** as your normal user. On Debian and Ubuntu you can also install python3-psutil with apt and use system Python.

| Key | View |
| --- | --- |
| 1 | CPU history, memory, SSH log status and recent events |
| 2 | Persistent event history, newest first |
| 3 | Visible TCP listeners and established remote peers |
| 4 | Current file status against the saved baseline |
| 5 | Visible process IDs, names and executable paths |
| ↑ ↓ | Scroll |
| a | Toggle warnings and high priority events only |
| q / Esc | Exit |

Long rows clip at the terminal edge. Widen your window or use JSON for full details. Set NO_COLOR=1 for monochrome.

## Monitor your own files

```bash
python3 sentinel.py --file ./app.conf --file ./deploy.sh
```

Start on a trusted system. First observation establishes a baseline including missing files. Sentinel compares SHA-256, owner, group and mode. It checks /etc/passwd, /etc/group, /etc/hosts, /etc/ssh/sshd_config and ~/.ssh/authorized_keys by default. Additional paths must be specified on each run. Use regular files up to 4 MiB. Symlinks, oversized files and access errors show as UNREADABLE.

After independently verifying an intentional change, stop the monitor and run `python3 sentinel.py --accept ./app.conf` to trust that file. A change remains flagged until restoration or acceptance. A trusted baseline cannot prove the original file was safe.

## How alerts work

- **HIGH** indicates a tracked file changed or five SSH failures from one IP were observed in 60 seconds. Add `--notify` for optional desktop alerts via notify-send.
- **WARN** indicates an SSH failure, a new TCP listener or a newly observed process running from /tmp, /var/tmp or /dev/shm. Legitimate activity can trigger these rules.
- **INFO** includes successful SSH logins, newly observed established peers, file baselines and restorations.
- The event score begins at 100, subtracts 5 per WARN and 20 per HIGH in the last 15 minutes of retained history, and stops at zero. A burst counts both its individual failures and its HIGH alert. The score measures recent activity only. Always check file status and source availability.

The SSH reader follows new OpenSSH text records in /var/log/auth.log. Override the path with `--auth-log /var/log/secure`. It recognizes Failed and Accepted password or publickey messages with source IPs. It skips existing lines at startup. Journal-only systems need a readable text log. Tailing means the log is open, not that SSH is writing to it.

## Reports and privacy

```bash
umask 077
python3 sentinel.py --once > snapshot.json
python3 sentinel.py --export json > events.json
python3 sentinel.py --export html > events.html
```

A snapshot includes current visible processes, endpoints, file status and history. It updates file baselines like a regular startup. Exports read history only. JSON timestamps are Unix seconds. HTML uses local time. The database lives under $XDG_STATE_HOME/sentinel or ~/.local/state/sentinel. Keep reports private because they may contain IP addresses and local paths.

## Coverage

Sentinel observes while running and takes no enforcement action. Polling roughly every two seconds may miss short-lived activity. Initial process and TCP snapshots establish session state. SSH bursts use observation time. Permissions, namespaces, log rotation and unavailable logs can limit coverage. Local history can be altered by someone with access to the account. Use one live instance per database. This is a monitoring aid and does not guarantee intrusion detection.

## Development

Run `python3 -m unittest -v` from the project directory. GitHub Actions runs the suite on Python 3.10 and 3.13.
