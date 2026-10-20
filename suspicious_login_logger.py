#!/usr/bin/env python3
"""
Suspicious Login Logger
-----------------------
Parses SSH authentication logs (e.g. /var/log/auth.log) and writes an alert
entry for every suspicious login pattern it finds.

Detection rules:
  BRUTE_FORCE        - N+ failed logins from one IP within a time window
  PASSWORD_SPRAY     - one IP failing against N+ different usernames in the window
  SUCCESS_AFTER_FAIL - successful login from an IP that just had N+ failures
  ROOT_LOGIN         - successful direct login as root
  OFF_HOURS_LOGIN    - successful login outside normal hours

Usage:
  python suspicious_login_logger.py --demo
  python suspicious_login_logger.py /var/log/auth.log
  python suspicious_login_logger.py auth.log --threshold 3 --window 5 --csv alerts.csv

Only analyze logs you own or are authorized to review.
"""

import argparse
import csv
import logging
import re
import sys
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

# Matches typical OpenSSH lines, e.g.:
# Oct 20 03:14:07 host sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 52144 ssh2
LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s[\d:]{8})\s\S+\ssshd\[\d+\]:\s"
    r"(?P<status>Failed|Accepted)\s(?:password|publickey)\sfor\s"
    r"(?:invalid user\s)?(?P<user>\S+)\sfrom\s(?P<ip>[\da-fA-F:.]+)"
)


@dataclass
class Event:
    ts: datetime
    status: str  # "Failed" or "Accepted"
    user: str
    ip: str


@dataclass
class Alert:
    ts: datetime
    rule: str
    severity: str
    ip: str
    user: str
    detail: str


def parse_line(line, year):
    """Turn a raw log line into an Event, or None if it isn't a login line."""
    m = LINE_RE.match(line)
    if not m:
        return None
    # Syslog timestamps have no year, so assume the given one.
    ts = datetime.strptime(f"{year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
    return Event(ts, m["status"], m["user"], m["ip"])


class Detector:
    def __init__(self, threshold=5, window_min=10, work_start=7, work_end=19):
        self.threshold = threshold
        self.window = timedelta(minutes=window_min)
        self.work_start = work_start
        self.work_end = work_end
        self.failures = defaultdict(deque)  # ip -> deque[(ts, user)]
        self.last_alert = {}  # (rule, ip) -> ts, prevents alert spam

    def _recent_failures(self, ip, now):
        dq = self.failures[ip]
        while dq and now - dq[0][0] > self.window:
            dq.popleft()
        return dq

    def _alert(self, rule, severity, ev, detail):
        key = (rule, ev.ip)
        last = self.last_alert.get(key)
        if last and ev.ts - last <= self.window:
            return None
        self.last_alert[key] = ev.ts
        return Alert(ev.ts, rule, severity, ev.ip, ev.user, detail)

    def process(self, ev):
        alerts = []
        recent = self._recent_failures(ev.ip, ev.ts)

        if ev.status == "Failed":
            recent.append((ev.ts, ev.user))
            users = {u for _, u in recent}
            if len(recent) >= self.threshold:
                alerts.append(self._alert(
                    "BRUTE_FORCE", "HIGH", ev,
                    f"{len(recent)} failed logins in {self.window.seconds // 60} min"))
            if len(users) >= self.threshold:
                alerts.append(self._alert(
                    "PASSWORD_SPRAY", "HIGH", ev,
                    f"{len(users)} different usernames tried: {', '.join(sorted(users)[:5])}"))
        else:  # Accepted
            if len(recent) >= self.threshold:
                alerts.append(self._alert(
                    "SUCCESS_AFTER_FAIL", "CRITICAL", ev,
                    f"Login succeeded after {len(recent)} recent failures (possible compromise)"))
            if ev.user == "root":
                alerts.append(self._alert(
                    "ROOT_LOGIN", "MEDIUM", ev, "Direct root login over SSH"))
            if not (self.work_start <= ev.ts.hour < self.work_end):
                alerts.append(self._alert(
                    "OFF_HOURS_LOGIN", "LOW", ev,
                    f"Login at {ev.ts:%H:%M}, outside {self.work_start}:00-{self.work_end}:00"))
        return [a for a in alerts if a]


def setup_logger(log_path):
    logger = logging.getLogger("suspicious_logins")
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s | %(message)s")
    for handler in (logging.FileHandler(log_path), logging.StreamHandler(sys.stdout)):
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger


DEMO_LOG = """\
Oct 20 09:00:01 srv sshd[101]: Accepted password for alice from 192.168.1.10 port 50000 ssh2
Oct 20 03:14:01 srv sshd[200]: Failed password for invalid user admin from 203.0.113.5 port 52144 ssh2
Oct 20 03:14:03 srv sshd[200]: Failed password for invalid user admin from 203.0.113.5 port 52145 ssh2
Oct 20 03:14:05 srv sshd[200]: Failed password for root from 203.0.113.5 port 52146 ssh2
Oct 20 03:14:07 srv sshd[200]: Failed password for invalid user test from 203.0.113.5 port 52147 ssh2
Oct 20 03:14:09 srv sshd[200]: Failed password for invalid user oracle from 203.0.113.5 port 52148 ssh2
Oct 20 03:14:12 srv sshd[200]: Accepted password for root from 203.0.113.5 port 52149 ssh2
Oct 20 14:30:00 srv sshd[300]: Failed password for bob from 198.51.100.7 port 40001 ssh2
Oct 20 14:30:20 srv sshd[300]: Accepted password for bob from 198.51.100.7 port 40002 ssh2
"""


def main():
    p = argparse.ArgumentParser(description="Log suspicious SSH login activity.")
    p.add_argument("logfile", nargs="?", help="path to auth log (e.g. /var/log/auth.log)")
    p.add_argument("--demo", action="store_true", help="run against built-in sample data")
    p.add_argument("--threshold", type=int, default=5, help="failures that trigger an alert")
    p.add_argument("--window", type=int, default=10, help="time window in minutes")
    p.add_argument("--output", default="suspicious_logins.log", help="alert log file")
    p.add_argument("--csv", help="also export alerts to this CSV file")
    args = p.parse_args()

    if args.demo:
        lines = DEMO_LOG.splitlines()
    elif args.logfile:
        try:
            with open(args.logfile, errors="replace") as f:
                lines = f.readlines()
        except OSError as e:
            sys.exit(f"Could not read {args.logfile}: {e}")
    else:
        p.error("provide a logfile or use --demo")

    logger = setup_logger(args.output)
    detector = Detector(threshold=args.threshold, window_min=args.window)
    year = datetime.now().year
    alerts = []

    for line in lines:
        ev = parse_line(line, year)
        if not ev:
            continue
        for alert in detector.process(ev):
            alerts.append(alert)
            logger.info("[%s] %s ip=%s user=%s | %s",
                        alert.severity, alert.rule, alert.ip, alert.user, alert.detail)

    if args.csv and alerts:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["time", "severity", "rule", "ip", "user", "detail"])
            for a in alerts:
                w.writerow([a.ts.isoformat(), a.severity, a.rule, a.ip, a.user, a.detail])

    print(f"\nDone. {len(alerts)} suspicious event(s) logged to {args.output}")


if __name__ == "__main__":
    main()
