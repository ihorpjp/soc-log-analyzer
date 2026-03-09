# =============================================================================
# alerts.py — Detection engine: turns parsed events into security alerts
# =============================================================================

import json
import logging
import requests
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from typing import List, Optional

import config
from parser import LogEvent

logger = logging.getLogger(__name__)


# ── Alert data model ──────────────────────────────────────────────────────────

@dataclass
class Alert:
    """A security alert produced by the detection engine."""
    alert_id:    int
    alert_type:  str
    severity:    str
    source_ip:   Optional[str]
    username:    Optional[str]
    count:       int
    first_seen:  Optional[str]   # ISO timestamp string
    last_seen:   Optional[str]
    description: str
    raw_samples: List[str] = field(default_factory=list)  # up to 3 raw log lines

    def to_dict(self) -> dict:
        return asdict(self)


# ── Detection engine ──────────────────────────────────────────────────────────

class DetectionEngine:
    """
    Processes a stream of LogEvents and produces Alerts.

    Detection capabilities:
    - Brute-force SSH attacks (threshold-based, time-windowed)
    - Invalid user enumeration
    - Successful logins from previously-attacking IPs
    - Privilege escalation (sudo failures, root session opens)
    - Port-scan probing (preauth disconnects)
    """

    def __init__(self):
        self.alerts: List[Alert] = []
        self._alert_id_counter = 0

        # State trackers — keyed by source IP
        self._failed_by_ip: dict = defaultdict(list)       # ip → [timestamps]
        self._invalid_user_by_ip: dict = defaultdict(list) # ip → [timestamps]
        self._preauth_by_ip: dict = defaultdict(int)       # ip → count
        self._sudo_failures: dict = defaultdict(list)      # user → [timestamps]

        # All events (for cross-referencing)
        self._all_events: List[LogEvent] = []

    # ── Public API ────────────────────────────────────────────────────────────

    def process(self, events):
        """
        Consume an iterable of LogEvent objects and run all detections.
        Call generate_alerts() after to retrieve results.
        """
        for event in events:
            self._all_events.append(event)
            self._route(event)

        # Post-process detections that need the full picture
        self._detect_brute_force()
        self._detect_user_enumeration()
        self._detect_sudo_escalation()
        self._detect_port_scanners()
        self._detect_login_after_bruteforce()

        logger.info(f"Detection complete — {len(self.alerts)} alerts generated.")
        return self.alerts

    # ── Event router ──────────────────────────────────────────────────────────

    def _route(self, event: LogEvent):
        """Route each event to the appropriate state collector."""
        ip = event.source_ip

        if ip and ip in config.WHITELISTED_IPS:
            return  # Skip trusted IPs

        if event.event_type in ("FAILED_LOGIN", "PAM_AUTH_FAILURE"):
            if ip and event.timestamp:
                self._failed_by_ip[ip].append(event)

        elif event.event_type == "INVALID_USER":
            if ip and event.timestamp:
                self._invalid_user_by_ip[ip].append(event)

        elif event.event_type == "SUDO_FAILURE":
            if event.username and event.timestamp:
                self._sudo_failures[event.username].append(event)

        elif event.event_type == "PREAUTH_DISCONNECT":
            if ip:
                self._preauth_by_ip[ip] += 1

    # ── Detectors ────────────────────────────────────────────────────────────

    def _detect_brute_force(self):
        """
        Flag IPs that exceed BRUTE_FORCE_THRESHOLD failed logins
        within BRUTE_FORCE_WINDOW seconds.
        """
        for ip, events in self._failed_by_ip.items():
            # Sort by timestamp, handle None timestamps gracefully
            dated = [e for e in events if e.timestamp]
            undated = [e for e in events if not e.timestamp]

            # If no timestamps, fall back to raw count
            if not dated:
                total = len(events)
                if total >= config.BRUTE_FORCE_THRESHOLD:
                    self._emit_brute_force_alert(ip, events, total)
                continue

            dated.sort(key=lambda e: e.timestamp)

            # Sliding window
            max_window_count = 0
            window_events = []
            left = 0
            for right in range(len(dated)):
                while (dated[right].timestamp - dated[left].timestamp
                       > timedelta(seconds=config.BRUTE_FORCE_WINDOW)):
                    left += 1
                window_size = right - left + 1
                if window_size > max_window_count:
                    max_window_count = window_size
                    window_events = dated[left:right + 1]

            total_count = len(dated) + len(undated)

            if max_window_count >= config.BRUTE_FORCE_THRESHOLD:
                self._emit_brute_force_alert(ip, window_events, total_count)

    def _emit_brute_force_alert(self, ip: str, events: list, total: int):
        """Create and register a brute-force alert."""
        if total >= config.HIGH_SEVERITY_THRESHOLD:
            severity = config.SEVERITY_CRITICAL
        elif total >= config.BRUTE_FORCE_THRESHOLD * 3:
            severity = config.SEVERITY_HIGH
        else:
            severity = config.SEVERITY_MEDIUM

        usernames = list({e.username for e in events if e.username})
        first = min((e.timestamp for e in events if e.timestamp), default=None)
        last  = max((e.timestamp for e in events if e.timestamp), default=None)

        self._add_alert(Alert(
            alert_id=self._next_id(),
            alert_type="BRUTE_FORCE",
            severity=severity,
            source_ip=ip,
            username=", ".join(usernames) if usernames else None,
            count=total,
            first_seen=str(first) if first else None,
            last_seen=str(last) if last else None,
            description=(
                f"Brute-force SSH attack detected from {ip}. "
                f"{total} failed login attempts"
                + (f" targeting users: {', '.join(usernames)}" if usernames else "")
                + "."
            ),
            raw_samples=[e.raw_line for e in events[:3]],
        ))

    def _detect_user_enumeration(self):
        """
        Flag IPs attempting many different invalid usernames
        (classic SSH user enumeration / scanning behaviour).
        """
        for ip, events in self._invalid_user_by_ip.items():
            unique_users = {e.username for e in events if e.username}
            if len(unique_users) >= 3:
                first = min((e.timestamp for e in events if e.timestamp), default=None)
                last  = max((e.timestamp for e in events if e.timestamp), default=None)
                self._add_alert(Alert(
                    alert_id=self._next_id(),
                    alert_type="USER_ENUMERATION",
                    severity=config.SEVERITY_MEDIUM,
                    source_ip=ip,
                    username=None,
                    count=len(unique_users),
                    first_seen=str(first) if first else None,
                    last_seen=str(last) if last else None,
                    description=(
                        f"User enumeration from {ip}: "
                        f"{len(unique_users)} unique invalid usernames tried — "
                        f"{', '.join(sorted(unique_users)[:10])}."
                    ),
                    raw_samples=[e.raw_line for e in events[:3]],
                ))

    def _detect_sudo_escalation(self):
        """
        Flag repeated sudo authentication failures — possible privilege
        escalation attempt or password guessing on a local account.
        """
        for user, events in self._sudo_failures.items():
            if len(events) >= 3:
                first = min((e.timestamp for e in events if e.timestamp), default=None)
                last  = max((e.timestamp for e in events if e.timestamp), default=None)
                self._add_alert(Alert(
                    alert_id=self._next_id(),
                    alert_type="PRIVILEGE_ESCALATION_ATTEMPT",
                    severity=config.SEVERITY_HIGH,
                    source_ip=None,
                    username=user,
                    count=len(events),
                    first_seen=str(first) if first else None,
                    last_seen=str(last) if last else None,
                    description=(
                        f"Repeated sudo authentication failures for user '{user}': "
                        f"{len(events)} failed attempts. "
                        "Possible privilege escalation attempt."
                    ),
                    raw_samples=[e.raw_line for e in events[:3]],
                ))

        # Flag any root session opened — worth noting
        root_sessions = [
            e for e in self._all_events
            if e.event_type == "SESSION_OPENED" and e.username == "root"
        ]
        if root_sessions:
            self._add_alert(Alert(
                alert_id=self._next_id(),
                alert_type="ROOT_SESSION_OPENED",
                severity=config.SEVERITY_HIGH,
                source_ip=None,
                username="root",
                count=len(root_sessions),
                first_seen=str(root_sessions[0].timestamp),
                last_seen=str(root_sessions[-1].timestamp),
                description=(
                    f"Root session(s) opened {len(root_sessions)} time(s). "
                    "Verify this is expected and authorised."
                ),
                raw_samples=[e.raw_line for e in root_sessions[:3]],
            ))

    def _detect_port_scanners(self):
        """
        Flag IPs with many preauth disconnects — typical SSH scanner / probing
        behaviour where the connection is dropped before authentication.
        """
        for ip, count in self._preauth_by_ip.items():
            if count >= 10:
                severity = config.SEVERITY_HIGH if count >= 50 else config.SEVERITY_MEDIUM
                self._add_alert(Alert(
                    alert_id=self._next_id(),
                    alert_type="SSH_SCANNER",
                    severity=severity,
                    source_ip=ip,
                    username=None,
                    count=count,
                    first_seen=None,
                    last_seen=None,
                    description=(
                        f"SSH scanning activity from {ip}: "
                        f"{count} preauth disconnects detected."
                    ),
                    raw_samples=[],
                ))

    def _detect_login_after_bruteforce(self):
        """
        Flag successful logins from IPs that were also seen brute-forcing.
        This is a high-confidence indicator of a successful compromise.
        """
        attacker_ips = {a.source_ip for a in self.alerts if a.source_ip}
        for event in self._all_events:
            if (event.event_type == "ACCEPTED_LOGIN"
                    and event.source_ip in attacker_ips):
                self._add_alert(Alert(
                    alert_id=self._next_id(),
                    alert_type="SUCCESSFUL_LOGIN_FROM_ATTACKER",
                    severity=config.SEVERITY_CRITICAL,
                    source_ip=event.source_ip,
                    username=event.username,
                    count=1,
                    first_seen=str(event.timestamp),
                    last_seen=str(event.timestamp),
                    description=(
                        f"CRITICAL: Successful login by '{event.username}' "
                        f"from {event.source_ip} — this IP was previously flagged "
                        "for brute-force or scanning activity. "
                        "Possible successful compromise."
                    ),
                    raw_samples=[event.raw_line],
                ))

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _next_id(self) -> int:
        self._alert_id_counter += 1
        return self._alert_id_counter

    def _add_alert(self, alert: Alert):
        self.alerts.append(alert)
        logger.debug(f"[{alert.severity}] {alert.alert_type} — {alert.description[:80]}")


# ── Output functions ──────────────────────────────────────────────────────────

def save_alerts_json(alerts: List[Alert], filepath: str):
    """Serialize all alerts to a JSON file."""
    data = {
        "generated_at": datetime.now().isoformat(),
        "total_alerts": len(alerts),
        "alerts": [a.to_dict() for a in alerts],
    }
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)
    logger.info(f"Alerts saved to {filepath}")


def send_telegram_alert(alert: Alert):
    """
    Send a single alert to a Telegram chat via Bot API.
    Requires TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in config / environment.
    """
    if not config.TELEGRAM_BOT_TOKEN or not config.TELEGRAM_CHAT_ID:
        logger.warning("Telegram credentials not set — skipping notification.")
        return

    severity_emoji = {
        config.SEVERITY_LOW:      "🟡",
        config.SEVERITY_MEDIUM:   "🟠",
        config.SEVERITY_HIGH:     "🔴",
        config.SEVERITY_CRITICAL: "🚨",
    }.get(alert.severity, "⚪")

    message = (
        f"{severity_emoji} *SOC Alert — {alert.alert_type}*\n"
        f"Severity: `{alert.severity}`\n"
        f"IP: `{alert.source_ip or 'N/A'}`\n"
        f"User: `{alert.username or 'N/A'}`\n"
        f"Count: `{alert.count}`\n"
        f"_{alert.description}_"
    )

    url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        resp = requests.post(url, json={
            "chat_id": config.TELEGRAM_CHAT_ID,
            "text": message,
            "parse_mode": "Markdown",
        }, timeout=10)
        resp.raise_for_status()
        logger.info(f"Telegram alert sent for alert_id={alert.alert_id}")
    except requests.RequestException as e:
        logger.error(f"Failed to send Telegram alert: {e}")
