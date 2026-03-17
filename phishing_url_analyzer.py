#!/usr/bin/env python3
"""
Phishing URL Analyzer
=====================
SOC Automation Tool - Part of the Python Security Toolkit

Purpose:
    Analyzes URLs for phishing indicators using multiple heuristic
    checks and optional threat intelligence lookups. Detects suspicious
    patterns, typosquatting, obfuscation techniques, and known-bad
    URL characteristics.

SOC Use Case:
    Phishing is the #1 attack vector in most organizations. SOC analysts
    regularly receive user-reported suspicious emails containing links.
    This tool automates the initial URL analysis, checking for common
    phishing indicators before an analyst needs to manually investigate,
    reducing triage time from minutes to seconds.

Usage:
    python3 phishing_url_analyzer.py <url>
    python3 phishing_url_analyzer.py --file urls.txt
    python3 phishing_url_analyzer.py --demo  (analyze sample phishing URLs)

Author: Janaki Meenakshi Sundaram
Project: Python Security Automation Toolkit
"""

import re
import sys
import os
import json
import argparse
import math
from datetime import datetime
from urllib.parse import urlparse, unquote
from collections import defaultdict


# ─── Configuration ───────────────────────────────────────────
REPORT_FILE = "phishing_url_report.json"

# Well-known brands commonly targeted by phishing
TARGET_BRANDS = {
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "office.com", "outlook.com", "live.com", "azure.com"],
    "google": ["google.com", "gmail.com", "youtube.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "aws.amazon.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "netflix": ["netflix.com"],
    "instagram": ["instagram.com"],
    "twitter": ["twitter.com", "x.com"],
    "linkedin": ["linkedin.com"],
    "chase": ["chase.com"],
    "bankofamerica": ["bankofamerica.com"],
    "wells fargo": ["wellsfargo.com"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
}

# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq",  # Free TLDs
    ".xyz", ".top", ".club", ".work", ".buzz",
    ".info", ".click", ".link", ".support",
    ".online", ".site", ".website", ".space",
    ".icu", ".rest", ".monster",
}

# Suspicious keywords in URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification",
    "update", "secure", "security", "account", "confirm",
    "authenticate", "banking", "suspended", "locked",
    "unusual", "activity", "password", "credential",
    "wallet", "recover", "restore", "validate",
    "webscr", "cmd=", "dispatch",
]

# URL shortener domains
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "buff.ly", "ow.ly", "rebrand.ly", "bl.ink", "short.io",
    "cutt.ly", "rb.gy",
}

# Demo URLs for testing
DEMO_URLS = [
    "https://paypa1-security-verify.com/login/update?id=abc123&session=xyz",
    "https://www.google.com/search?q=cybersecurity",
    "http://192.168.1.50/admin/login.php",
    "https://microsfot-office365.tk/signin/authenticate.html",
    "https://bit.ly/3xFake",
    "https://amazon.com.suspicious-domain.xyz/account/verify",
    "https://www.linkedin.com/in/janaki-cybersecurity",
    "http://xn--pypal-4ve.com/login",
    "https://secure-bankofamerica.com.evil-site.club/login",
    "https://docs.google.com/document/d/1abc123/edit",
]


def calculate_entropy(text):
    """
    Calculate Shannon entropy of a string.
    High entropy in domain names can indicate randomly generated
    phishing domains (DGA - Domain Generation Algorithm).
    """
    if not text:
        return 0
    freq = defaultdict(int)
    for char in text:
        freq[char] += 1
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return round(entropy, 2)


def check_brand_impersonation(domain, path):
    """
    Check if the URL is impersonating a well-known brand.
    """
    findings = []
    full_url_lower = (domain + path).lower()

    for brand, legitimate_domains in TARGET_BRANDS.items():
        # Check if brand name appears in domain but domain is not legitimate
        if brand in domain.lower():
            if not any(domain.lower().endswith(legit) for legit in legitimate_domains):
                findings.append({
                    "indicator": "BRAND_IMPERSONATION",
                    "severity": "HIGH",
                    "detail": f"Domain contains '{brand}' but is not a legitimate {brand} domain.",
                    "legitimate_domains": legitimate_domains,
                })

        # Check for typosquatting variations
        for legit_domain in legitimate_domains:
            legit_name = legit_domain.split(".")[0]
            # Skip very short names to avoid false positives
            if len(legit_name) < 3:
                continue
            # Common character substitutions
            typo_patterns = [
                (legit_name.replace("l", "1"), f"'{legit_name}' with 'l' replaced by '1'"),
                (legit_name.replace("o", "0"), f"'{legit_name}' with 'o' replaced by '0'"),
                (legit_name.replace("a", "4"), f"'{legit_name}' with 'a' replaced by '4'"),
                (legit_name + "s", f"'{legit_name}' with extra 's'"),
            ]
            # Only do "last char removed" check for names 5+ chars
            if len(legit_name) >= 5:
                typo_patterns.append(
                    (legit_name[:-1], f"'{legit_name}' with last char removed")
                )
            # Only check patterns that differ from the original
            typo_patterns = [(t, d) for t, d in typo_patterns if t != legit_name and len(t) >= 3]
            for typo, desc in typo_patterns:
                if typo in domain.lower() and not any(
                    domain.lower().endswith(l) for l in legitimate_domains
                ):
                    findings.append({
                        "indicator": "TYPOSQUATTING",
                        "severity": "HIGH",
                        "detail": f"Possible typosquatting: {desc}. Domain: {domain}",
                    })
                    break  # One typosquatting finding per brand is enough

    return findings


def analyze_url(url_string):
    """
    Perform comprehensive phishing analysis on a URL.
    Returns a result dict with findings and risk assessment.
    """
    result = {
        "url": url_string,
        "analyzed_at": datetime.now().isoformat(),
        "findings": [],
        "risk_score": 0,
        "risk_level": "CLEAN",
    }

    findings = result["findings"]
    risk_score = 0

    # ── Parse URL ──
    try:
        # Decode URL-encoded characters
        url_decoded = unquote(url_string)
        parsed = urlparse(url_decoded)
    except Exception as e:
        findings.append({
            "indicator": "PARSE_ERROR",
            "severity": "MEDIUM",
            "detail": f"URL could not be parsed: {e}",
        })
        result["risk_score"] = 50
        result["risk_level"] = "MEDIUM"
        return result

    scheme = parsed.scheme.lower()
    domain = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    port = parsed.port

    result["parsed"] = {
        "scheme": scheme,
        "domain": domain,
        "path": path,
        "query": query,
        "port": port,
    }

    # ── Check 1: HTTP vs HTTPS ──
    if scheme == "http":
        findings.append({
            "indicator": "NO_HTTPS",
            "severity": "MEDIUM",
            "detail": "URL uses HTTP instead of HTTPS. Legitimate login pages always use HTTPS.",
        })
        risk_score += 15

    # ── Check 2: IP Address Instead of Domain ──
    ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    if ip_pattern.match(domain):
        findings.append({
            "indicator": "IP_ADDRESS_URL",
            "severity": "HIGH",
            "detail": f"URL uses an IP address ({domain}) instead of a domain name. "
                      f"Legitimate services use domain names.",
        })
        risk_score += 25

    # ── Check 3: Suspicious TLD ──
    if domain:
        tld = "." + domain.split(".")[-1] if "." in domain else ""
        if tld in SUSPICIOUS_TLDS:
            findings.append({
                "indicator": "SUSPICIOUS_TLD",
                "severity": "MEDIUM",
                "detail": f"Domain uses suspicious TLD '{tld}' commonly associated with phishing.",
            })
            risk_score += 15

    # ── Check 4: Domain Length & Entropy ──
    if domain:
        if len(domain) > 40:
            findings.append({
                "indicator": "LONG_DOMAIN",
                "severity": "LOW",
                "detail": f"Domain is unusually long ({len(domain)} chars). "
                          f"Phishing domains are often long to hide the real domain.",
            })
            risk_score += 10

        domain_entropy = calculate_entropy(domain.split(".")[0])
        if domain_entropy > 4.0:
            findings.append({
                "indicator": "HIGH_ENTROPY_DOMAIN",
                "severity": "MEDIUM",
                "detail": f"Domain has high entropy ({domain_entropy}), "
                          f"which may indicate a randomly generated (DGA) domain.",
            })
            risk_score += 15

    # ── Check 5: Subdomain Abuse (brand.evil.com pattern) ──
    if domain:
        parts = domain.split(".")
        if len(parts) > 3:
            findings.append({
                "indicator": "EXCESSIVE_SUBDOMAINS",
                "severity": "MEDIUM",
                "detail": f"URL has {len(parts)} domain levels. Phishing often uses "
                          f"subdomains to mimic legitimate sites (e.g., paypal.evil.com).",
            })
            risk_score += 10

    # ── Check 6: Brand Impersonation & Typosquatting ──
    brand_findings = check_brand_impersonation(domain, path)
    findings.extend(brand_findings)
    risk_score += sum(20 if f["severity"] == "HIGH" else 10 for f in brand_findings)

    # ── Check 7: Suspicious Keywords in URL ──
    full_url_lower = url_string.lower()
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_url_lower]
    if found_keywords:
        findings.append({
            "indicator": "SUSPICIOUS_KEYWORDS",
            "severity": "LOW" if len(found_keywords) == 1 else "MEDIUM",
            "detail": f"URL contains suspicious keyword(s): {', '.join(found_keywords)}. "
                      f"These are commonly used in phishing URLs.",
        })
        risk_score += 5 * len(found_keywords)

    # ── Check 8: URL Shortener ──
    if domain in URL_SHORTENERS:
        findings.append({
            "indicator": "URL_SHORTENER",
            "severity": "MEDIUM",
            "detail": f"URL uses shortener service '{domain}'. "
                      f"Shortened URLs hide the true destination and are often used in phishing.",
        })
        risk_score += 20

    # ── Check 9: @ Symbol in URL (credential harvesting trick) ──
    if "@" in url_string:
        findings.append({
            "indicator": "AT_SIGN_IN_URL",
            "severity": "HIGH",
            "detail": "URL contains '@' symbol, which can trick browsers into "
                      "ignoring everything before it and redirecting to attacker's domain.",
        })
        risk_score += 25

    # ── Check 10: Punycode / IDN Homograph Attack ──
    if "xn--" in domain.lower():
        findings.append({
            "indicator": "PUNYCODE_DOMAIN",
            "severity": "HIGH",
            "detail": "Domain uses Punycode encoding (xn--), which may indicate "
                      "an IDN homograph attack using lookalike Unicode characters.",
        })
        risk_score += 25

    # ── Check 11: Non-Standard Port ──
    if port and port not in (80, 443, None):
        findings.append({
            "indicator": "NON_STANDARD_PORT",
            "severity": "LOW",
            "detail": f"URL uses non-standard port {port}. "
                      f"Legitimate login pages typically use standard ports.",
        })
        risk_score += 10

    # ── Check 12: Data URI or JavaScript ──
    if scheme in ("data", "javascript"):
        findings.append({
            "indicator": "DANGEROUS_SCHEME",
            "severity": "CRITICAL",
            "detail": f"URL uses '{scheme}:' scheme, which can execute code or embed malicious content.",
        })
        risk_score += 40

    # ── Calculate Final Risk Level ──
    risk_score = min(risk_score, 100)
    if risk_score >= 75:
        risk_level = "CRITICAL"
    elif risk_score >= 50:
        risk_level = "HIGH"
    elif risk_score >= 25:
        risk_level = "MEDIUM"
    elif risk_score > 0:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    result["risk_score"] = risk_score
    result["risk_level"] = risk_level
    result["total_indicators"] = len(findings)

    return result


def print_url_result(result, index=None):
    """
    Print a formatted analysis result for a single URL.
    """
    prefix = f"  [{index}]" if index else "  "
    risk = result["risk_level"]
    score = result["risk_score"]

    color_map = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM": "\033[33m", "LOW": "\033[36m", "CLEAN": "\033[92m",
    }
    color = color_map.get(risk, "")
    reset = "\033[0m"

    # Truncate long URLs for display
    url_display = result["url"]
    if len(url_display) > 80:
        url_display = url_display[:77] + "..."

    print(f"\n{prefix} {color}{'━' * 60}{reset}")
    print(f"{prefix} URL: {url_display}")
    print(f"{prefix} Risk: {color}{risk}{reset} (Score: {score}/100)")
    print(f"{prefix} Indicators Found: {result['total_indicators']}")

    if result.get("parsed", {}).get("domain"):
        print(f"{prefix} Domain: {result['parsed']['domain']}")

    if result["findings"]:
        for f in result["findings"]:
            sev = f["severity"]
            sev_color = color_map.get(sev, "")
            indicator = f["indicator"]
            print(f"{prefix}   {sev_color}[{sev}]{reset} {indicator}: {f['detail']}")

    # Verdict
    if risk in ("CRITICAL", "HIGH"):
        print(f"{prefix} {color}→ VERDICT: LIKELY PHISHING — Do NOT click. Block and report.{reset}")
    elif risk == "MEDIUM":
        print(f"{prefix} → VERDICT: SUSPICIOUS — Investigate further before interacting.")
    elif risk == "LOW":
        print(f"{prefix} → VERDICT: Minor concerns — Likely safe but verify context.")
    else:
        print(f"{prefix} {color}→ VERDICT: CLEAN — No phishing indicators detected.{reset}")


def run_demo():
    """
    Run demo mode with sample URLs.
    """
    print("\n" + "=" * 60)
    print("  PHISHING URL ANALYZER — DEMO MODE")
    print("=" * 60)
    print(f"  Analyzing {len(DEMO_URLS)} sample URLs...\n")

    results = []
    for i, url in enumerate(DEMO_URLS, 1):
        result = analyze_url(url)
        results.append(result)
        print_url_result(result, index=i)

    # Summary
    print("\n" + "=" * 60)
    print("  SUMMARY")
    print("=" * 60)

    risk_counts = defaultdict(int)
    for r in results:
        risk_counts[r["risk_level"]] += 1

    print(f"\n  Total URLs Analyzed: {len(results)}")
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"]:
        if risk_counts[level]:
            color = {"CRITICAL": "\033[91m", "HIGH": "\033[93m",
                     "MEDIUM": "\033[33m", "LOW": "\033[36m",
                     "CLEAN": "\033[92m"}.get(level, "")
            print(f"    {color}{level}: {risk_counts[level]}\033[0m")

    # Action items
    dangerous = [r for r in results if r["risk_level"] in ("CRITICAL", "HIGH")]
    if dangerous:
        print(f"\n  ── Block These URLs ──")
        for r in dangerous:
            url_short = r["url"][:60] + "..." if len(r["url"]) > 60 else r["url"]
            print(f"    → {r['risk_level']}: {url_short}")

    # Save report
    report = {
        "analysis_timestamp": datetime.now().isoformat(),
        "total_urls_analyzed": len(results),
        "risk_summary": dict(risk_counts),
        "results": results,
    }
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n  Report saved to: {REPORT_FILE}\n")

    return results


def main():
    """Main entry point for the Phishing URL Analyzer."""
    parser = argparse.ArgumentParser(
        description="Phishing URL Analyzer — SOC Automation Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 phishing_url_analyzer.py 'https://suspicious-site.tk/login'\n"
            "  python3 phishing_url_analyzer.py --file urls.txt\n"
            "  python3 phishing_url_analyzer.py --demo\n"
        )
    )
    parser.add_argument("url", nargs="?", help="Single URL to analyze")
    parser.add_argument("--file", metavar="FILE",
                        help="File containing URLs (one per line)")
    parser.add_argument("--demo", action="store_true",
                        help="Run demo with sample URLs")
    parser.add_argument("--output", default=REPORT_FILE,
                        help=f"Output report file (default: {REPORT_FILE})")

    args = parser.parse_args()

    if args.demo:
        run_demo()
    elif args.file:
        if not os.path.exists(args.file):
            print(f"\n  [!] Error: File '{args.file}' not found.")
            sys.exit(1)

        urls = []
        with open(args.file, "r") as f:
            for line in f:
                url = line.strip()
                if url and not url.startswith("#"):
                    urls.append(url)

        if not urls:
            print("\n  [!] No URLs found in file.")
            sys.exit(1)

        print(f"\n  [*] Analyzing {len(urls)} URL(s)...")
        results = []
        for i, url in enumerate(urls, 1):
            result = analyze_url(url)
            results.append(result)
            print_url_result(result, index=i)

        report = {
            "analysis_timestamp": datetime.now().isoformat(),
            "total_urls_analyzed": len(results),
            "results": results,
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n  Report saved to: {args.output}\n")

    elif args.url:
        result = analyze_url(args.url)
        print_url_result(result)

        with open(args.output, "w") as f:
            json.dump(result, f, indent=2, default=str)
        print(f"\n  Report saved to: {args.output}\n")

    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
