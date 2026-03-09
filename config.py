# =============================================================================
# config.py — Central configuration for SOC Log Analyzer
# =============================================================================

# ── Detection thresholds ──────────────────────────────────────────────────────

# Number of failed login attempts before an IP is flagged as brute-force
BRUTE_FORCE_THRESHOLD = 5

# Time window (in seconds) to count failed attempts for brute-force detection
BRUTE_FORCE_WINDOW = 300  # 5 minutes

# Number of failed attempts to trigger a "high severity" brute-force alert
HIGH_SEVERITY_THRESHOLD = 20

# ── Output ────────────────────────────────────────────────────────────────────

# Default path for the JSON alerts output file
DEFAULT_ALERTS_OUTPUT = "alerts.json"

# Default path for the text report output file
DEFAULT_REPORT_OUTPUT = "report.txt"

# ── Telegram (optional) ───────────────────────────────────────────────────────
# Set these via environment variables or edit directly for testing.
# Leave empty to disable Telegram notifications.

import os

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID   = os.environ.get("TELEGRAM_CHAT_ID", "")

# ── Severity levels ───────────────────────────────────────────────────────────

SEVERITY_LOW    = "LOW"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH   = "HIGH"
SEVERITY_CRITICAL = "CRITICAL"

# ── Known safe IPs (whitelist) ────────────────────────────────────────────────
# Add trusted IPs here — they will be excluded from all alerts.

WHITELISTED_IPS = [
    "127.0.0.1",
    "::1",
]
