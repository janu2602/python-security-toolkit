#!/usr/bin/env python3
"""
IP Reputation Checker
=====================
SOC Automation Tool - Part of the Python Security Toolkit

Purpose:
    Checks IP addresses against threat intelligence sources including
    VirusTotal and AbuseIPDB to assess whether an IP is malicious,
    suspicious, or clean. Supports batch checking from files.

SOC Use Case:
    SOC analysts frequently encounter suspicious IP addresses in logs,
    alerts, and incident investigations. Manually checking each IP
    against multiple threat intel platforms is time-consuming. This
    tool automates the lookup process and provides a consolidated
    risk assessment.

Usage:
    python3 ip_reputation_checker.py <ip_address>
    python3 ip_reputation_checker.py --file suspicious_ips.txt
    python3 ip_reputation_checker.py --demo  (runs with sample IPs, no API keys needed)

API Keys (optional, for live lookups):
    export VIRUSTOTAL_API_KEY="your_key_here"
    export ABUSEIPDB_API_KEY="your_key_here"

    Free tier limits:
    - VirusTotal: 4 requests/minute, 500/day
    - AbuseIPDB: 1000 checks/day

Author: Janaki Meenakshi Sundaram
Project: Python Security Automation Toolkit
"""

import json
import os
import sys
import re
import argparse
import time
from datetime import datetime
from collections import defaultdict

# Try to import requests; provide helpful message if missing
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# ─── Configuration ───────────────────────────────────────────
REPORT_FILE = "ip_reputation_report.json"

# API endpoints
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

# Known malicious IPs for demo mode (documented threat intel examples)
# These are IPs from public threat intelligence reports / documentation ranges
DEMO_DATABASE = {
    "203.0.113.42": {
        "risk_score": 95,
        "risk_level": "CRITICAL",
        "country": "Unknown (Documentation range)",
        "isp": "RFC 5737 Test Network",
        "reports": 847,
        "last_reported": "2026-01-15",
        "categories": ["Brute Force", "SSH Scanning", "Botnet C2"],
        "virustotal_detections": 24,
        "virustotal_total_engines": 30,
        "whois_org": "IANA Special Purpose",
        "notes": "Multiple threat feeds flag this IP for SSH brute force campaigns.",
    },
    "198.51.100.77": {
        "risk_score": 72,
        "risk_level": "HIGH",
        "country": "Unknown (Documentation range)",
        "isp": "RFC 5737 Test Network",
        "reports": 213,
        "last_reported": "2026-01-10",
        "categories": ["Port Scanning", "Web Scraping"],
        "virustotal_detections": 8,
        "virustotal_total_engines": 30,
        "whois_org": "IANA Special Purpose",
        "notes": "Associated with reconnaissance and port scanning activity.",
    },
    "10.0.0.50": {
        "risk_score": 0,
        "risk_level": "CLEAN",
        "country": "Private Network",
        "isp": "Internal / RFC 1918",
        "reports": 0,
        "last_reported": "N/A",
        "categories": [],
        "virustotal_detections": 0,
        "virustotal_total_engines": 0,
        "whois_org": "Private Network",
        "notes": "RFC 1918 private IP — not routable on the public internet. If flagged in external logs, this may indicate spoofing or misconfiguration.",
    },
    "192.168.1.100": {
        "risk_score": 0,
        "risk_level": "INTERNAL",
        "country": "Private Network",
        "isp": "Internal / RFC 1918",
        "reports": 0,
        "last_reported": "N/A",
        "categories": [],
        "virustotal_detections": 0,
        "virustotal_total_engines": 0,
        "whois_org": "Private Network",
        "notes": "RFC 1918 private IP. Review internal systems using this address.",
    },
    "8.8.8.8": {
        "risk_score": 0,
        "risk_level": "CLEAN",
        "country": "United States",
        "isp": "Google LLC",
        "reports": 2,
        "last_reported": "2025-12-20",
        "categories": [],
        "virustotal_detections": 0,
        "virustotal_total_engines": 30,
        "whois_org": "Google LLC",
        "notes": "Google Public DNS — well-known trusted service. Minimal abuse reports are likely false positives.",
    },
    "1.1.1.1": {
        "risk_score": 0,
        "risk_level": "CLEAN",
        "country": "Australia",
        "isp": "Cloudflare, Inc.",
        "reports": 5,
        "last_reported": "2025-12-18",
        "categories": [],
        "virustotal_detections": 0,
        "virustotal_total_engines": 30,
        "whois_org": "APNIC and Cloudflare DNS Resolver",
        "notes": "Cloudflare Public DNS — trusted infrastructure. Low abuse reports likely false positives.",
    },
}

# IPs to check in demo mode
DEMO_IPS = ["203.0.113.42", "198.51.100.77", "10.0.0.50", "192.168.1.100", "8.8.8.8"]


def validate_ip(ip_string):
    """
    Validate that a string is a valid IPv4 address.
    """
    pattern = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
    match = pattern.match(ip_string.strip())
    if not match:
        return False
    return all(0 <= int(octet) <= 255 for octet in match.groups())


def is_private_ip(ip):
    """
    Check if an IP is in a private/reserved range (RFC 1918, RFC 5737, etc.).
    """
    octets = [int(o) for o in ip.split(".")]
    # 10.0.0.0/8
    if octets[0] == 10:
        return True
    # 172.16.0.0/12
    if octets[0] == 172 and 16 <= octets[1] <= 31:
        return True
    # 192.168.0.0/16
    if octets[0] == 192 and octets[1] == 168:
        return True
    # 127.0.0.0/8 (loopback)
    if octets[0] == 127:
        return True
    return False


def check_virustotal(ip, api_key):
    """
    Query VirusTotal API for IP reputation data.
    Returns a dict with detection info or None on failure.
    """
    if not HAS_REQUESTS:
        return None

    headers = {"x-apikey": api_key}
    url = VIRUSTOTAL_URL.format(ip=ip)

    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            attrs = data.get("data", {}).get("attributes", {})
            last_analysis = attrs.get("last_analysis_stats", {})

            return {
                "detections": last_analysis.get("malicious", 0),
                "total_engines": sum(last_analysis.values()),
                "country": attrs.get("country", "Unknown"),
                "as_owner": attrs.get("as_owner", "Unknown"),
                "reputation": attrs.get("reputation", 0),
            }
        elif response.status_code == 429:
            print(f"    [!] VirusTotal rate limit reached. Waiting...")
            return None
        else:
            return None
    except requests.RequestException as e:
        print(f"    [!] VirusTotal API error: {e}")
        return None


def check_abuseipdb(ip, api_key):
    """
    Query AbuseIPDB API for IP reputation data.
    Returns a dict with abuse info or None on failure.
    """
    if not HAS_REQUESTS:
        return None

    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": True,
    }

    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)
        if response.status_code == 200:
            data = response.json().get("data", {})
            return {
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "country_code": data.get("countryCode", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "domain": data.get("domain", "Unknown"),
                "is_tor": data.get("isTor", False),
                "last_reported": data.get("lastReportedAt", "N/A"),
                "usage_type": data.get("usageType", "Unknown"),
            }
        else:
            return None
    except requests.RequestException as e:
        print(f"    [!] AbuseIPDB API error: {e}")
        return None


def check_ip_demo(ip):
    """
    Check an IP using the built-in demo database.
    Returns a reputation result dict.
    """
    if ip in DEMO_DATABASE:
        result = DEMO_DATABASE[ip].copy()
        result["source"] = "demo_database"
        result["ip"] = ip
        return result
    else:
        # Generate a generic "unknown" result
        return {
            "ip": ip,
            "risk_score": 15,
            "risk_level": "LOW",
            "country": "Unknown",
            "isp": "Unknown",
            "reports": 0,
            "last_reported": "N/A",
            "categories": [],
            "virustotal_detections": 0,
            "virustotal_total_engines": 0,
            "whois_org": "Unknown",
            "notes": "IP not found in local threat intelligence database. Consider checking live threat feeds.",
            "source": "demo_database",
        }


def check_ip_live(ip, vt_key=None, abuse_key=None):
    """
    Check an IP against live threat intelligence APIs.
    Consolidates results from multiple sources.
    """
    result = {
        "ip": ip,
        "source": "live_api",
        "checked_at": datetime.now().isoformat(),
        "is_private": is_private_ip(ip),
    }

    if result["is_private"]:
        result.update({
            "risk_score": 0,
            "risk_level": "INTERNAL",
            "notes": "Private IP (RFC 1918) — not routable on public internet.",
            "country": "Private Network",
            "isp": "Internal",
        })
        return result

    # Check VirusTotal
    vt_result = None
    if vt_key:
        print(f"    Querying VirusTotal...")
        vt_result = check_virustotal(ip, vt_key)
        time.sleep(15)  # Respect rate limit (4/min)

    # Check AbuseIPDB
    abuse_result = None
    if abuse_key:
        print(f"    Querying AbuseIPDB...")
        abuse_result = check_abuseipdb(ip, abuse_key)

    # Consolidate results
    risk_score = 0
    categories = []

    if vt_result:
        result["virustotal"] = vt_result
        if vt_result["detections"] > 0:
            risk_score += min(vt_result["detections"] * 10, 50)
        result["country"] = vt_result.get("country", "Unknown")
        result["isp"] = vt_result.get("as_owner", "Unknown")

    if abuse_result:
        result["abuseipdb"] = abuse_result
        risk_score += abuse_result.get("abuse_confidence_score", 0) // 2
        if abuse_result.get("is_tor"):
            categories.append("Tor Exit Node")
            risk_score += 20
        if not result.get("country"):
            result["country"] = abuse_result.get("country_code", "Unknown")
        if not result.get("isp"):
            result["isp"] = abuse_result.get("isp", "Unknown")

    # Calculate final risk
    risk_score = min(risk_score, 100)
    if risk_score >= 80:
        risk_level = "CRITICAL"
    elif risk_score >= 50:
        risk_level = "HIGH"
    elif risk_score >= 25:
        risk_level = "MEDIUM"
    elif risk_score > 0:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    result.update({
        "risk_score": risk_score,
        "risk_level": risk_level,
        "categories": categories,
    })

    return result


def print_ip_result(result, index=None):
    """
    Print a formatted result for a single IP check.
    """
    prefix = f"  [{index}]" if index else "  "
    risk = result.get("risk_level", "UNKNOWN")
    score = result.get("risk_score", 0)
    ip = result["ip"]

    color_map = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM": "\033[33m", "LOW": "\033[36m",
        "CLEAN": "\033[92m", "INTERNAL": "\033[94m",
    }
    color = color_map.get(risk, "")
    reset = "\033[0m" if color else ""

    print(f"\n{prefix} {color}{'━' * 60}{reset}")
    print(f"{prefix} IP: {ip}")
    print(f"{prefix} Risk Level: {color}{risk}{reset} (Score: {score}/100)")

    if result.get("country"):
        print(f"{prefix} Country: {result['country']}")
    if result.get("isp"):
        print(f"{prefix} ISP/Org: {result['isp']}")

    # VirusTotal results
    vt_det = result.get("virustotal_detections", result.get("virustotal", {}).get("detections"))
    vt_total = result.get("virustotal_total_engines", result.get("virustotal", {}).get("total_engines"))
    if vt_det is not None and vt_total:
        det_color = "\033[91m" if vt_det > 0 else "\033[92m"
        print(f"{prefix} VirusTotal: {det_color}{vt_det}/{vt_total} engines flagged{reset}")

    # AbuseIPDB results
    reports = result.get("reports", result.get("abuseipdb", {}).get("total_reports"))
    if reports is not None:
        print(f"{prefix} Abuse Reports: {reports}")

    # Categories
    cats = result.get("categories", [])
    if cats:
        print(f"{prefix} Categories: {', '.join(cats)}")

    # Notes
    if result.get("notes"):
        print(f"{prefix} Notes: {result['notes']}")

    # Recommendations based on risk level
    if risk == "CRITICAL":
        print(f"{prefix} {color}→ RECOMMEND: Block immediately. Investigate all connections.{reset}")
    elif risk == "HIGH":
        print(f"{prefix} {color}→ RECOMMEND: Investigate and consider blocking.{reset}")
    elif risk == "MEDIUM":
        print(f"{prefix} → RECOMMEND: Monitor and investigate further.")
    elif risk == "INTERNAL":
        print(f"{prefix} → NOTE: Internal IP. Check internal systems if flagged externally.")


def print_summary(results):
    """
    Print a summary of all checked IPs.
    """
    print("\n" + "=" * 60)
    print("  SUMMARY")
    print("=" * 60)

    risk_counts = defaultdict(int)
    for r in results:
        risk_counts[r.get("risk_level", "UNKNOWN")] += 1

    print(f"\n  Total IPs Checked: {len(results)}")
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN", "INTERNAL"]:
        if risk_counts[level] > 0:
            color_map = {
                "CRITICAL": "\033[91m", "HIGH": "\033[93m",
                "MEDIUM": "\033[33m", "LOW": "\033[36m",
                "CLEAN": "\033[92m", "INTERNAL": "\033[94m",
            }
            color = color_map.get(level, "")
            reset = "\033[0m"
            print(f"    {color}{level}: {risk_counts[level]}{reset}")

    # Actionable items
    critical = [r for r in results if r.get("risk_level") in ("CRITICAL", "HIGH")]
    if critical:
        print(f"\n  ── Action Required ──")
        for r in critical:
            print(f"    → Block/Investigate: {r['ip']} ({r['risk_level']})")

    print()


def run_demo():
    """
    Run demo mode with sample IPs.
    """
    print("\n" + "=" * 60)
    print("  IP REPUTATION CHECKER — DEMO MODE")
    print("  (Using built-in threat intelligence database)")
    print("=" * 60)

    results = []
    for i, ip in enumerate(DEMO_IPS, 1):
        result = check_ip_demo(ip)
        results.append(result)
        print_ip_result(result, index=i)

    print_summary(results)

    # Save report
    report = {
        "check_timestamp": datetime.now().isoformat(),
        "mode": "demo",
        "total_ips_checked": len(results),
        "results": results,
    }
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"  Report saved to: {REPORT_FILE}\n")

    return results


def main():
    """Main entry point for the IP Reputation Checker."""
    parser = argparse.ArgumentParser(
        description="IP Reputation Checker — SOC Automation Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 ip_reputation_checker.py 203.0.113.42\n"
            "  python3 ip_reputation_checker.py --file suspicious_ips.txt\n"
            "  python3 ip_reputation_checker.py --demo\n\n"
            "API Keys (set as environment variables for live lookups):\n"
            "  export VIRUSTOTAL_API_KEY='your_key'\n"
            "  export ABUSEIPDB_API_KEY='your_key'\n"
        )
    )
    parser.add_argument("ip", nargs="?", help="Single IP address to check")
    parser.add_argument("--file", metavar="FILE",
                        help="File containing IPs to check (one per line)")
    parser.add_argument("--demo", action="store_true",
                        help="Run demo with sample IPs (no API keys needed)")
    parser.add_argument("--output", default=REPORT_FILE,
                        help=f"Output report file (default: {REPORT_FILE})")

    args = parser.parse_args()

    if args.demo:
        run_demo()
        return

    # Get API keys from environment
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY")
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY")

    if not vt_key and not abuse_key:
        print("\n  [!] No API keys found. Running in demo mode.")
        print("      Set VIRUSTOTAL_API_KEY and/or ABUSEIPDB_API_KEY for live lookups.")
        print("      Or use --demo flag for demonstration.\n")

    # Collect IPs to check
    ips_to_check = []

    if args.file:
        if not os.path.exists(args.file):
            print(f"\n  [!] Error: File '{args.file}' not found.")
            sys.exit(1)
        with open(args.file, "r") as f:
            for line in f:
                ip = line.strip()
                if ip and not ip.startswith("#"):
                    if validate_ip(ip):
                        ips_to_check.append(ip)
                    else:
                        print(f"  [!] Skipping invalid IP: {ip}")
    elif args.ip:
        if validate_ip(args.ip):
            ips_to_check.append(args.ip)
        else:
            print(f"\n  [!] Error: '{args.ip}' is not a valid IPv4 address.")
            sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)

    if not ips_to_check:
        print("\n  [!] No valid IPs to check.")
        sys.exit(1)

    # Process IPs
    print(f"\n  [*] Checking {len(ips_to_check)} IP address(es)...")
    results = []

    for i, ip in enumerate(ips_to_check, 1):
        if vt_key or abuse_key:
            result = check_ip_live(ip, vt_key, abuse_key)
        else:
            result = check_ip_demo(ip)
        results.append(result)
        print_ip_result(result, index=i)

    print_summary(results)

    # Save report
    report = {
        "check_timestamp": datetime.now().isoformat(),
        "mode": "live" if (vt_key or abuse_key) else "demo_fallback",
        "total_ips_checked": len(results),
        "results": results,
    }
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"  Report saved to: {args.output}\n")


if __name__ == "__main__":
    main()
