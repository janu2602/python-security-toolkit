#!/usr/bin/env python3
"""
Log Parser & Anomaly Detector
==============================
SOC Automation Tool - Part of the Python Security Toolkit

Purpose:
    Parses Linux authentication logs (auth.log / secure) and flags
    security anomalies such as repeated failed login attempts,
    successful logins after failures, and logins from unusual sources.

SOC Use Case:
    SOC Tier 1 analysts spend significant time reviewing authentication
    logs for brute force indicators. This script automates the initial
    triage by parsing raw logs and highlighting entries that warrant
    further investigation.

Usage:
    python3 log_parser.py <logfile>
    python3 log_parser.py auth.log
    python3 log_parser.py --sample   (runs with built-in sample data for testing)

Author: Janaki Meenakshi Sundaram
Project: Python Security Automation Toolkit
"""

import re
import sys
import os
from datetime import datetime
from collections import defaultdict
import json
import argparse


# ─── Configuration ───────────────────────────────────────────
FAILED_LOGIN_THRESHOLD = 3     # Flag IP after this many failed attempts
TIME_WINDOW_MINUTES = 10       # Time window to group related events
REPORT_OUTPUT = "log_parser_report.json"


# ─── Log Patterns ────────────────────────────────────────────
# Regex patterns for common auth log entries
PATTERNS = {
    "failed_password": re.compile(
        r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[\d+\]:\s+"
        r"Failed password for (?:invalid user )?(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)"
    ),
    "successful_login": re.compile(
        r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[\d+\]:\s+"
        r"Accepted (?:password|publickey) for (\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)"
    ),
    "invalid_user": re.compile(
        r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[\d+\]:\s+"
        r"Invalid user (\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)"
    ),
    "sudo_failure": re.compile(
        r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sudo:\s+"
        r"(\S+)\s+:.*authentication failure"
    ),
    "connection_closed": re.compile(
        r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[\d+\]:\s+"
        r"Connection closed by (?:authenticating user )?(\S+)?\s*(\d+\.\d+\.\d+\.\d+)"
    ),
}


# ─── Sample Log Data (for testing without real logs) ─────────
SAMPLE_LOG_DATA = """Jan 15 08:23:01 webserver sshd[12345]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 08:23:05 webserver sshd[12346]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 08:23:09 webserver sshd[12347]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 08:23:14 webserver sshd[12348]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 08:23:18 webserver sshd[12349]: Failed password for admin from 192.168.1.100 port 22 ssh2
Jan 15 08:23:22 webserver sshd[12350]: Accepted password for admin from 192.168.1.100 port 22 ssh2
Jan 15 09:01:33 webserver sshd[12400]: Failed password for invalid user test from 10.0.0.50 port 22 ssh2
Jan 15 09:01:35 webserver sshd[12401]: Failed password for invalid user root from 10.0.0.50 port 22 ssh2
Jan 15 09:01:37 webserver sshd[12402]: Failed password for invalid user guest from 10.0.0.50 port 22 ssh2
Jan 15 09:01:39 webserver sshd[12403]: Failed password for invalid user oracle from 10.0.0.50 port 22 ssh2
Jan 15 09:01:41 webserver sshd[12404]: Invalid user test from 10.0.0.50 port 22
Jan 15 09:01:43 webserver sshd[12405]: Invalid user oracle from 10.0.0.50 port 22
Jan 15 09:01:45 webserver sshd[12406]: Connection closed by authenticating user admin 10.0.0.50 port 22
Jan 15 10:15:00 webserver sshd[12500]: Accepted publickey for developer from 172.16.0.25 port 22 ssh2
Jan 15 11:30:22 webserver sshd[12600]: Failed password for root from 203.0.113.42 port 22 ssh2
Jan 15 11:30:25 webserver sshd[12601]: Failed password for root from 203.0.113.42 port 22 ssh2
Jan 15 11:30:28 webserver sshd[12602]: Failed password for root from 203.0.113.42 port 22 ssh2
Jan 15 11:30:31 webserver sshd[12603]: Failed password for root from 203.0.113.42 port 22 ssh2
Jan 15 11:30:34 webserver sshd[12604]: Failed password for root from 203.0.113.42 port 22 ssh2
Jan 15 11:30:37 webserver sshd[12605]: Failed password for root from 203.0.113.42 port 22 ssh2
Jan 15 11:30:40 webserver sshd[12606]: Failed password for root from 203.0.113.42 port 22 ssh2
Jan 15 12:00:00 webserver sudo: janaki : authentication failure ; logname=janaki
Jan 15 14:22:10 webserver sshd[12700]: Accepted password for janaki from 192.168.1.50 port 22 ssh2
Jan 15 15:45:00 webserver sshd[12800]: Failed password for admin from 198.51.100.77 port 22 ssh2
Jan 15 15:45:03 webserver sshd[12801]: Failed password for admin from 198.51.100.77 port 22 ssh2
Jan 15 15:45:06 webserver sshd[12802]: Failed password for admin from 198.51.100.77 port 22 ssh2
Jan 15 15:45:09 webserver sshd[12803]: Accepted password for admin from 198.51.100.77 port 22 ssh2
"""


def parse_timestamp(timestamp_str):
    """
    Parse auth.log timestamp format (e.g., 'Jan 15 08:23:01').
    Uses current year since auth.log doesn't include the year.
    """
    current_year = datetime.now().year
    try:
        return datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_log_file(log_lines):
    """
    Parse log lines and categorize events by type.
    Returns a dictionary of categorized events.
    """
    events = {
        "failed_logins": [],
        "successful_logins": [],
        "invalid_users": [],
        "sudo_failures": [],
        "connection_closed": [],
    }

    for line_num, line in enumerate(log_lines, 1):
        line = line.strip()
        if not line:
            continue

        # Check each pattern
        for event_type, pattern in PATTERNS.items():
            match = pattern.search(line)
            if match:
                groups = match.groups()
                timestamp = parse_timestamp(groups[0])
                event = {
                    "line_number": line_num,
                    "timestamp": timestamp.isoformat() if timestamp else groups[0],
                    "timestamp_raw": groups[0],
                    "hostname": groups[1],
                    "raw_log": line,
                }

                if event_type == "failed_password":
                    event["username"] = groups[2]
                    event["source_ip"] = groups[3]
                    events["failed_logins"].append(event)
                elif event_type == "successful_login":
                    event["username"] = groups[2]
                    event["source_ip"] = groups[3]
                    events["successful_logins"].append(event)
                elif event_type == "invalid_user":
                    event["username"] = groups[2]
                    event["source_ip"] = groups[3]
                    events["invalid_users"].append(event)
                elif event_type == "sudo_failure":
                    event["username"] = groups[2]
                    event["source_ip"] = "localhost"
                    events["sudo_failures"].append(event)
                elif event_type == "connection_closed":
                    event["username"] = groups[2] if groups[2] else "unknown"
                    event["source_ip"] = groups[3]
                    events["connection_closed"].append(event)
                break

    return events


def detect_anomalies(events, threshold=3):
    """
    Analyze parsed events and detect security anomalies.
    Returns a list of anomaly alerts with severity levels.
    """
    anomalies = []

    # ── Anomaly 1: Brute Force Detection ──
    # Group failed logins by source IP
    failed_by_ip = defaultdict(list)
    for event in events["failed_logins"]:
        failed_by_ip[event["source_ip"]].append(event)

    for ip, failures in failed_by_ip.items():
        if len(failures) >= threshold:
            # Collect unique usernames targeted
            targeted_users = list(set(f["username"] for f in failures))

            anomaly = {
                "type": "BRUTE_FORCE_ATTEMPT",
                "severity": "HIGH" if len(failures) >= threshold * 2 else "MEDIUM",
                "source_ip": ip,
                "failed_count": len(failures),
                "targeted_usernames": targeted_users,
                "first_seen": failures[0]["timestamp_raw"],
                "last_seen": failures[-1]["timestamp_raw"],
                "description": (
                    f"IP {ip} had {len(failures)} failed login attempts "
                    f"targeting user(s): {', '.join(targeted_users)}. "
                    f"This exceeds the threshold of {threshold} "
                    f"and indicates a possible brute force attack."
                ),
                "recommendation": (
                    "1. Verify if this IP is known/authorized.\n"
                    "2. Check if any successful login followed the failures.\n"
                    "3. Consider blocking this IP at the firewall.\n"
                    "4. Review targeted accounts for compromise indicators."
                ),
            }
            anomalies.append(anomaly)

    # ── Anomaly 2: Successful Login After Failed Attempts ──
    # This is a critical indicator — could mean the attacker succeeded
    successful_by_ip = defaultdict(list)
    for event in events["successful_logins"]:
        successful_by_ip[event["source_ip"]].append(event)

    for ip in failed_by_ip:
        if ip in successful_by_ip:
            anomaly = {
                "type": "SUCCESSFUL_LOGIN_AFTER_FAILURES",
                "severity": "CRITICAL",
                "source_ip": ip,
                "failed_count": len(failed_by_ip[ip]),
                "successful_user": successful_by_ip[ip][0]["username"],
                "description": (
                    f"CRITICAL: IP {ip} successfully logged in as "
                    f"'{successful_by_ip[ip][0]['username']}' AFTER "
                    f"{len(failed_by_ip[ip])} failed attempts. "
                    f"This pattern strongly indicates a successful brute force attack."
                ),
                "recommendation": (
                    "1. IMMEDIATE: Verify if this login was authorized.\n"
                    "2. Check what actions were performed after login.\n"
                    "3. Force password reset for the compromised account.\n"
                    "4. Review system for persistence mechanisms.\n"
                    "5. Escalate to Tier 2 if unauthorized."
                ),
            }
            anomalies.append(anomaly)

    # ── Anomaly 3: Multiple Invalid Usernames from Same IP ──
    invalid_by_ip = defaultdict(list)
    for event in events["invalid_users"]:
        invalid_by_ip[event["source_ip"]].append(event)

    for ip, invalids in invalid_by_ip.items():
        unique_users = list(set(i["username"] for i in invalids))
        if len(unique_users) >= 2:
            anomaly = {
                "type": "USER_ENUMERATION",
                "severity": "MEDIUM",
                "source_ip": ip,
                "attempted_usernames": unique_users,
                "attempt_count": len(invalids),
                "description": (
                    f"IP {ip} attempted to connect with {len(unique_users)} "
                    f"different invalid usernames: {', '.join(unique_users)}. "
                    f"This suggests user enumeration / credential stuffing."
                ),
                "recommendation": (
                    "1. Block the source IP at the firewall.\n"
                    "2. Review if any valid usernames were attempted.\n"
                    "3. Check threat intelligence feeds for this IP.\n"
                    "4. Consider implementing fail2ban or rate limiting."
                ),
            }
            anomalies.append(anomaly)

    # ── Anomaly 4: Sudo Authentication Failures ──
    for event in events["sudo_failures"]:
        anomaly = {
            "type": "SUDO_AUTH_FAILURE",
            "severity": "LOW",
            "username": event["username"],
            "timestamp": event["timestamp_raw"],
            "description": (
                f"User '{event['username']}' had a sudo authentication failure "
                f"at {event['timestamp_raw']}. Isolated sudo failures may be "
                f"accidental, but patterns should be monitored."
            ),
            "recommendation": (
                "1. Verify with the user if this was intentional.\n"
                "2. Check if the user should have sudo access.\n"
                "3. Monitor for repeated sudo failures (privilege escalation attempt)."
            ),
        }
        anomalies.append(anomaly)

    return anomalies


def generate_summary(events, anomalies):
    """
    Generate a human-readable summary of the analysis.
    """
    # Count severities
    severity_counts = defaultdict(int)
    for a in anomalies:
        severity_counts[a["severity"]] += 1

    summary = {
        "analysis_timestamp": datetime.now().isoformat(),
        "total_events_parsed": sum(len(v) for v in events.values()),
        "event_breakdown": {
            "failed_logins": len(events["failed_logins"]),
            "successful_logins": len(events["successful_logins"]),
            "invalid_user_attempts": len(events["invalid_users"]),
            "sudo_failures": len(events["sudo_failures"]),
            "connection_closures": len(events["connection_closed"]),
        },
        "unique_source_ips": len(set(
            e["source_ip"] for category in events.values()
            for e in category if "source_ip" in e
        )),
        "anomalies_detected": len(anomalies),
        "severity_breakdown": dict(severity_counts),
        "anomalies": anomalies,
    }
    return summary


def print_report(summary, report_output="log_parser_report.json"):
    """
    Print a formatted report to the console.
    """
    print("\n" + "=" * 70)
    print("  LOG PARSER & ANOMALY DETECTOR — ANALYSIS REPORT")
    print("=" * 70)
    print(f"\n  Analysis Time: {summary['analysis_timestamp']}")
    print(f"  Total Events Parsed: {summary['total_events_parsed']}")
    print(f"  Unique Source IPs: {summary['unique_source_ips']}")

    print("\n  ── Event Breakdown ──")
    for event_type, count in summary["event_breakdown"].items():
        label = event_type.replace("_", " ").title()
        print(f"    {label}: {count}")

    print(f"\n  ── Anomalies Detected: {summary['anomalies_detected']} ──")
    if summary["severity_breakdown"]:
        for sev, count in sorted(summary["severity_breakdown"].items()):
            color = {"CRITICAL": "\033[91m", "HIGH": "\033[93m",
                     "MEDIUM": "\033[33m", "LOW": "\033[36m"}.get(sev, "")
            reset = "\033[0m" if color else ""
            print(f"    {color}[{sev}]{reset}: {count}")

    if summary["anomalies"]:
        print("\n" + "-" * 70)
        print("  ANOMALY DETAILS")
        print("-" * 70)
        for i, anomaly in enumerate(summary["anomalies"], 1):
            sev = anomaly["severity"]
            color = {"CRITICAL": "\033[91m", "HIGH": "\033[93m",
                     "MEDIUM": "\033[33m", "LOW": "\033[36m"}.get(sev, "")
            reset = "\033[0m" if color else ""

            print(f"\n  [{i}] {color}{anomaly['type']} — Severity: {sev}{reset}")
            print(f"      {anomaly['description']}")
            print(f"\n      Recommended Actions:")
            for line in anomaly["recommendation"].split("\n"):
                print(f"        {line}")
    else:
        print("\n  No anomalies detected. All clear!")

    print("\n" + "=" * 70)
    print(f"  Report saved to: {report_output}")
    print("=" * 70 + "\n")


def main():
    """Main entry point for the log parser."""
    parser = argparse.ArgumentParser(
        description="Log Parser & Anomaly Detector — SOC Automation Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 log_parser.py /var/log/auth.log\n"
            "  python3 log_parser.py --sample\n"
            "  python3 log_parser.py auth.log --threshold 5\n"
        )
    )
    parser.add_argument("logfile", nargs="?", help="Path to the auth log file")
    parser.add_argument("--sample", action="store_true",
                        help="Run with built-in sample data for testing")
    parser.add_argument("--threshold", type=int, default=FAILED_LOGIN_THRESHOLD,
                        help=f"Failed login threshold (default: {FAILED_LOGIN_THRESHOLD})")
    parser.add_argument("--output", default=REPORT_OUTPUT,
                        help=f"Output report filename (default: {REPORT_OUTPUT})")

    args = parser.parse_args()

    # Update settings
    threshold = args.threshold
    report_output = args.output

    # Get log lines
    if args.sample:
        print("\n  [*] Running with sample data for demonstration...")
        log_lines = SAMPLE_LOG_DATA.strip().split("\n")
    elif args.logfile:
        if not os.path.exists(args.logfile):
            print(f"\n  [!] Error: File '{args.logfile}' not found.")
            sys.exit(1)
        with open(args.logfile, "r") as f:
            log_lines = f.readlines()
        print(f"\n  [*] Parsing log file: {args.logfile}")
    else:
        parser.print_help()
        sys.exit(1)

    print(f"  [*] Loaded {len(log_lines)} log entries")
    print(f"  [*] Failed login threshold: {threshold}")

    # Parse and analyze
    events = parse_log_file(log_lines)
    anomalies = detect_anomalies(events, threshold=threshold)
    summary = generate_summary(events, anomalies)

    # Output
    print_report(summary, report_output)

    # Save JSON report
    with open(report_output, "w") as f:
        json.dump(summary, f, indent=2, default=str)
    print(f"  [*] JSON report saved to: {report_output}")


if __name__ == "__main__":
    main()
