#!/usr/bin/env python3
# =============================================================================
# analyzer.py — SOC Log Analyzer  |  Main entry point
#
# Usage:
#   python analyzer.py --log /var/log/auth.log
#   python analyzer.py --log example_logs/auth.log --output alerts.json
#   python analyzer.py --log auth.log --telegram --report report.txt
# =============================================================================

import argparse
import logging
import sys
import os
from datetime import datetime
from collections import Counter
from typing import List

import config
from parser import parse_file
from alerts import Alert, DetectionEngine, save_alerts_json, send_telegram_alert


# ── Logging setup ─────────────────────────────────────────────────────────────

def setup_logging(verbose: bool = False):
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


# ── Report rendering ──────────────────────────────────────────────────────────

SEVERITY_ORDER = {
    config.SEVERITY_CRITICAL: 0,
    config.SEVERITY_HIGH:     1,
    config.SEVERITY_MEDIUM:   2,
    config.SEVERITY_LOW:      3,
}

SEVERITY_COLOR = {
    config.SEVERITY_CRITICAL: "\033[1;31m",  # bold red
    config.SEVERITY_HIGH:     "\033[0;31m",  # red
    config.SEVERITY_MEDIUM:   "\033[0;33m",  # yellow
    config.SEVERITY_LOW:      "\033[0;36m",  # cyan
}
RESET = "\033[0m"


def _sev_label(severity: str, color: bool = True) -> str:
    if not color or not sys.stdout.isatty():
        return f"[{severity}]"
    c = SEVERITY_COLOR.get(severity, "")
    return f"{c}[{severity}]{RESET}"


def print_report(alerts: List[Alert], total_events: int, log_path: str,
                 color: bool = True, file=None):
    """
    Print a formatted security report to stdout (and optionally to a file).
    """
    out = file or sys.stdout
    w = 70  # width

    def line(char="─"):
        print(char * w, file=out)

    line("═")
    print(f"  SOC LOG ANALYZER — SECURITY REPORT", file=out)
    print(f"  Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", file=out)
    print(f"  Log file  : {log_path}", file=out)
    print(f"  Events    : {total_events:,}", file=out)
    print(f"  Alerts    : {len(alerts)}", file=out)
    line("═")

    if not alerts:
        print("\n  ✅  No suspicious activity detected.\n", file=out)
        line()
        return

    # ── Summary table ─────────────────────────────────────────────────────────
    print("\n  ALERT SUMMARY BY SEVERITY\n", file=out)
    counts = Counter(a.severity for a in alerts)
    for sev in [config.SEVERITY_CRITICAL, config.SEVERITY_HIGH,
                config.SEVERITY_MEDIUM, config.SEVERITY_LOW]:
        c = counts.get(sev, 0)
        if c:
            bar = "█" * min(c * 3, 30)
            label = _sev_label(sev, color)
            print(f"  {label:<28}  {c:>3}  {bar}", file=out)

    line()

    # ── Top attacking IPs ────────────────────────────────────────────────────
    ip_counts = Counter(
        a.source_ip for a in alerts if a.source_ip
    )
    if ip_counts:
        print("\n  TOP ATTACKING IPs\n", file=out)
        for ip, cnt in ip_counts.most_common(10):
            print(f"  {'⚠':>2}  {ip:<20}  {cnt} alert(s)", file=out)
        line()

    # ── Detailed alerts ───────────────────────────────────────────────────────
    sorted_alerts = sorted(alerts, key=lambda a: SEVERITY_ORDER.get(a.severity, 9))

    print("\n  DETAILED ALERTS\n", file=out)
    for a in sorted_alerts:
        label = _sev_label(a.severity, color)
        print(f"  [{a.alert_id:03d}] {label}  {a.alert_type}", file=out)
        print(f"        {a.description}", file=out)
        if a.source_ip:
            print(f"        IP        : {a.source_ip}", file=out)
        if a.username:
            print(f"        User(s)   : {a.username}", file=out)
        if a.count:
            print(f"        Count     : {a.count}", file=out)
        if a.first_seen:
            print(f"        First     : {a.first_seen}", file=out)
        if a.last_seen and a.last_seen != a.first_seen:
            print(f"        Last      : {a.last_seen}", file=out)
        if a.raw_samples:
            print(f"        Sample(s) :", file=out)
            for sample in a.raw_samples:
                print(f"          → {sample[:100]}", file=out)
        line("·")

    print(file=out)
    line("═")
    print(f"  END OF REPORT — {len(alerts)} alert(s) total", file=out)
    line("═")


# ── CLI ───────────────────────────────────────────────────────────────────────

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="analyzer.py",
        description="SOC Log Analyzer — detect suspicious activity in Linux auth.log",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python analyzer.py --log /var/log/auth.log
  python analyzer.py --log example_logs/auth.log --output alerts.json
  python analyzer.py --log auth.log --report report.txt --telegram
  python analyzer.py --log auth.log --threshold 3 --window 60
        """,
    )

    p.add_argument(
        "--log", "-l",
        required=True,
        metavar="FILE",
        help="Path to auth.log file (use - for stdin)",
    )
    p.add_argument(
        "--output", "-o",
        default=config.DEFAULT_ALERTS_OUTPUT,
        metavar="FILE",
        help=f"JSON output file for alerts (default: {config.DEFAULT_ALERTS_OUTPUT})",
    )
    p.add_argument(
        "--report", "-r",
        metavar="FILE",
        help="Save text report to this file (optional)",
    )
    p.add_argument(
        "--threshold", "-t",
        type=int,
        default=config.BRUTE_FORCE_THRESHOLD,
        metavar="N",
        help=f"Failed login threshold for brute-force detection (default: {config.BRUTE_FORCE_THRESHOLD})",
    )
    p.add_argument(
        "--window", "-w",
        type=int,
        default=config.BRUTE_FORCE_WINDOW,
        metavar="SECONDS",
        help=f"Time window in seconds for brute-force detection (default: {config.BRUTE_FORCE_WINDOW})",
    )
    p.add_argument(
        "--telegram",
        action="store_true",
        help="Send HIGH/CRITICAL alerts via Telegram (requires env vars)",
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color in terminal output",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose/debug logging",
    )
    p.add_argument(
        "--year",
        type=int,
        default=None,
        metavar="YEAR",
        help="Year to use when parsing timestamps (default: current year)",
    )
    return p


def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    setup_logging(args.verbose)
    logger = logging.getLogger(__name__)

    # Override thresholds from CLI args
    config.BRUTE_FORCE_THRESHOLD = args.threshold
    config.BRUTE_FORCE_WINDOW    = args.window

    # ── Parse log file ────────────────────────────────────────────────────────
    log_path = args.log
    if not os.path.exists(log_path):
        logger.error(f"File not found: {log_path}")
        sys.exit(1)

    try:
        events = list(parse_file(log_path, year=args.year))
    except (FileNotFoundError, PermissionError) as e:
        logger.error(str(e))
        sys.exit(1)

    total_events = len(events)
    logger.info(f"Total events parsed: {total_events:,}")

    # ── Run detections ────────────────────────────────────────────────────────
    engine = DetectionEngine()
    alert_list = engine.process(events)

    # ── Print report to stdout ────────────────────────────────────────────────
    use_color = not args.no_color
    print_report(alert_list, total_events, log_path, color=use_color)

    # ── Save JSON alerts ──────────────────────────────────────────────────────
    save_alerts_json(alert_list, args.output)
    logger.info(f"JSON alerts written to: {args.output}")

    # ── Save text report ──────────────────────────────────────────────────────
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            print_report(alert_list, total_events, log_path, color=False, file=fh)
        logger.info(f"Text report written to: {args.report}")

    # ── Telegram notifications ────────────────────────────────────────────────
    if args.telegram:
        high_alerts = [
            a for a in alert_list
            if a.severity in (config.SEVERITY_HIGH, config.SEVERITY_CRITICAL)
        ]
        logger.info(f"Sending {len(high_alerts)} Telegram notification(s)...")
        for alert in high_alerts:
            send_telegram_alert(alert)

    # ── Exit code: non-zero if any HIGH/CRITICAL alerts found ────────────────
    critical_count = sum(
        1 for a in alert_list
        if a.severity in (config.SEVERITY_HIGH, config.SEVERITY_CRITICAL)
    )
    sys.exit(1 if critical_count > 0 else 0)


if __name__ == "__main__":
    main()
