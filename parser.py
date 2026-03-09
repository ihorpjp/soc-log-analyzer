# =============================================================================
# parser.py — Auth.log parsing engine
# Extracts structured events from raw Linux auth.log lines.
# =============================================================================

import re
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

logger = logging.getLogger(__name__)

# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class LogEvent:
    """Represents a single parsed event from auth.log."""
    raw_line:    str
    timestamp:   Optional[datetime]
    hostname:    str
    service:     str
    event_type:  str        # e.g. FAILED_LOGIN, ACCEPTED_LOGIN, SUDO, etc.
    username:    Optional[str] = None
    source_ip:   Optional[str] = None
    source_port: Optional[str] = None
    extra:       dict = field(default_factory=dict)


# ── Regex patterns ────────────────────────────────────────────────────────────

# Standard syslog timestamp: "Mar  5 14:22:01"
_RE_TIMESTAMP = re.compile(
    r'^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})'
)

# SSH failed password
_RE_FAILED_PASSWORD = re.compile(
    r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)'
)

# SSH accepted password / publickey
_RE_ACCEPTED = re.compile(
    r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)'
)

# Invalid / unknown user attempt
_RE_INVALID_USER = re.compile(
    r'Invalid user (?P<user>\S+) from (?P<ip>\S+)(?:\s+port (?P<port>\d+))?'
)

# sudo usage
_RE_SUDO = re.compile(
    r'sudo:\s+(?P<user>\S+)\s+:.*COMMAND=(?P<command>.+)'
)

# sudo authentication failure (wrong password for sudo)
_RE_SUDO_FAIL = re.compile(
    r'sudo:.*authentication failure.*user=(?P<user>\S+)'
)

# su (switch user) attempt
_RE_SU = re.compile(
    r'su\[.*\]:\s+(?:Successful|FAILED) su for (?P<user>\S+) by (?P<by>\S+)'
)

# SSH connection closed / disconnect
_RE_DISCONNECT = re.compile(
    r'Disconnected from(?: invalid user)? (?P<user>\S+)? ?(?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)'
)

# PAM authentication failure
_RE_PAM_FAIL = re.compile(
    r'pam_unix\(.*\): authentication failure.*rhost=(?P<ip>\S+)'
)

# New session opened (root or other users)
_RE_SESSION_OPEN = re.compile(
    r'pam_unix\(.*\): session opened for user (?P<user>\S+)'
)

# SSH scanning / connection attempts with no auth
_RE_CONNECTION_CLOSED = re.compile(
    r'Connection closed by(?: invalid user (?P<user>\S+))? ?(?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+) \[preauth\]'
)


def _parse_timestamp(line: str, year: int = None) -> Optional[datetime]:
    """Parse syslog-format timestamp from the beginning of a line."""
    m = _RE_TIMESTAMP.match(line)
    if not m:
        return None
    try:
        year = year or datetime.now().year
        dt_str = f"{m.group('month')} {m.group('day')} {m.group('time')} {year}"
        return datetime.strptime(dt_str, "%b %d %H:%M:%S %Y")
    except ValueError:
        return None


def _parse_header(line: str):
    """Extract (hostname, service) from a syslog line header."""
    # After timestamp: "hostname service[pid]: message"
    parts = line.split()
    hostname = parts[3] if len(parts) > 3 else "unknown"
    service_raw = parts[4] if len(parts) > 4 else "unknown"
    # Strip PID: "sshd[12345]:" → "sshd"
    service = re.sub(r'\[.*?\]:?', '', service_raw).rstrip(':')
    return hostname, service


def parse_line(line: str, year: int = None) -> Optional[LogEvent]:
    """
    Parse a single auth.log line into a LogEvent.
    Returns None if the line doesn't match any known pattern.
    """
    line = line.strip()
    if not line:
        return None

    timestamp = _parse_timestamp(line, year)
    hostname, service = _parse_header(line)

    # ── Failed SSH password ───────────────────────────────────────────────────
    m = _RE_FAILED_PASSWORD.search(line)
    if m:
        return LogEvent(
            raw_line=line, timestamp=timestamp,
            hostname=hostname, service=service,
            event_type="FAILED_LOGIN",
            username=m.group("user"),
            source_ip=m.group("ip"),
            source_port=m.group("port"),
        )

    # ── Invalid user ──────────────────────────────────────────────────────────
    m = _RE_INVALID_USER.search(line)
    if m:
        return LogEvent(
            raw_line=line, timestamp=timestamp,
            hostname=hostname, service=service,
            event_type="INVALID_USER",
            username=m.group("user"),
            source_ip=m.group("ip"),
            source_port=m.group("port"),
        )

    # ── Accepted login ────────────────────────────────────────────────────────
    m = _RE_ACCEPTED.search(line)
    if m:
        return LogEvent(
            raw_line=line, timestamp=timestamp,
            hostname=hostname, service=service,
            event_type="ACCEPTED_LOGIN",
            username=m.group("user"),
            source_ip=m.group("ip"),
            source_port=m.group("port"),
        )

    # ── Sudo usage ────────────────────────────────────────────────────────────
    m = _RE_SUDO.search(line)
    if m:
        return LogEvent(
            raw_line=line, timestamp=timestamp,
            hostname=hostname, service=service,
            event_type="SUDO_COMMAND",
            username=m.group("user"),
            extra={"command": m.group("command").strip()},
        )

    # ── Sudo auth failure ─────────────────────────────────────────────────────
    m = _RE_SUDO_FAIL.search(line)
    if m:
        return LogEvent(
            raw_line=line, timestamp=timestamp,
            hostname=hostname, service=service,
            event_type="SUDO_FAILURE",
            username=m.group("user"),
        )

    # ── PAM auth failure ──────────────────────────────────────────────────────
    m = _RE_PAM_FAIL.search(line)
    if m:
        return LogEvent(
            raw_line=line, timestamp=timestamp,
            hostname=hostname, service=service,
            event_type="PAM_AUTH_FAILURE",
            source_ip=m.group("ip"),
        )

    # ── Session opened ────────────────────────────────────────────────────────
    m = _RE_SESSION_OPEN.search(line)
    if m:
        return LogEvent(
            raw_line=line, timestamp=timestamp,
            hostname=hostname, service=service,
            event_type="SESSION_OPENED",
            username=m.group("user"),
        )

    # ── Preauth disconnect (scanner probe) ────────────────────────────────────
    m = _RE_CONNECTION_CLOSED.search(line)
    if m:
        return LogEvent(
            raw_line=line, timestamp=timestamp,
            hostname=hostname, service=service,
            event_type="PREAUTH_DISCONNECT",
            username=m.group("user"),
            source_ip=m.group("ip"),
            source_port=m.group("port"),
        )

    return None  # Line didn't match any pattern


def parse_file(filepath: str, year: int = None):
    """
    Generator: parse every line of an auth.log file.
    Yields LogEvent objects, skipping unparseable lines.
    """
    logger.info(f"Parsing log file: {filepath}")
    parsed = 0
    skipped = 0

    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, start=1):
                event = parse_line(line, year)
                if event:
                    parsed += 1
                    yield event
                else:
                    skipped += 1

    except FileNotFoundError:
        logger.error(f"Log file not found: {filepath}")
        raise
    except PermissionError:
        logger.error(f"Permission denied reading: {filepath}. Try running with sudo.")
        raise

    logger.info(f"Parsing complete — {parsed} events parsed, {skipped} lines skipped.")
