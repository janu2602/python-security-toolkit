#!/usr/bin/env python3
"""
File Integrity Monitor (FIM)
============================
SOC Automation Tool - Part of the Python Security Toolkit

Purpose:
    Monitors critical system files and directories for unauthorized
    changes by computing and comparing SHA-256 hashes. Detects file
    additions, modifications, and deletions.

SOC Use Case:
    File integrity monitoring is a key security control required by
    standards like PCI DSS and NIST. Attackers often modify system
    files to establish persistence (e.g., adding SSH keys, modifying
    cron jobs, changing /etc/passwd). This tool provides an automated
    way to detect such changes.

Usage:
    python3 file_integrity_monitor.py --baseline /path/to/dir   (create initial baseline)
    python3 file_integrity_monitor.py --check /path/to/dir      (check against baseline)
    python3 file_integrity_monitor.py --demo                     (run full demo with sample files)

Author: Janaki Meenakshi Sundaram
Project: Python Security Automation Toolkit
"""

import hashlib
import json
import os
import sys
import argparse
import tempfile
import shutil
from datetime import datetime
from pathlib import Path


# ─── Configuration ───────────────────────────────────────────
BASELINE_FILE = "fim_baseline.json"
REPORT_FILE = "fim_report.json"
HASH_ALGORITHM = "sha256"

# File extensions to monitor (common security-relevant files)
MONITORED_EXTENSIONS = {
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".json",
    ".py", ".sh", ".bash", ".pl", ".rb",
    ".key", ".pem", ".crt", ".pub",
    ".rules", ".log",
    "",  # Files without extensions (like /etc/passwd, /etc/shadow)
}

# Maximum file size to hash (skip very large files)
MAX_FILE_SIZE_MB = 50


def compute_hash(filepath):
    """
    Compute SHA-256 hash of a file.

    Why SHA-256?
    - Cryptographically strong — collision-resistant
    - Industry standard for file integrity verification
    - Used by tools like OSSEC, Tripwire, and AIDE
    """
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(8192)  # Read in 8KB chunks for memory efficiency
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, OSError) as e:
        return f"ERROR: {str(e)}"


def get_file_metadata(filepath):
    """
    Collect metadata about a file for the baseline.
    """
    try:
        stat = os.stat(filepath)
        return {
            "hash": compute_hash(filepath),
            "size_bytes": stat.st_size,
            "permissions": oct(stat.st_mode)[-3:],
            "modified_time": datetime.fromtimestamp(stat.st_mtime).isoformat(),
            "owner_uid": stat.st_uid,
        }
    except (PermissionError, OSError) as e:
        return {"error": str(e)}


def scan_directory(directory, extensions=None):
    """
    Recursively scan a directory and collect file hashes + metadata.
    """
    if extensions is None:
        extensions = MONITORED_EXTENSIONS

    files = {}
    skipped = 0
    errors = 0

    for root, dirs, filenames in os.walk(directory):
        # Skip hidden directories
        dirs[:] = [d for d in dirs if not d.startswith(".")]

        for filename in filenames:
            filepath = os.path.join(root, filename)

            # Check extension
            _, ext = os.path.splitext(filename)
            if extensions and ext not in extensions:
                # Also check files with no extension
                if ext != "" or "" not in extensions:
                    skipped += 1
                    continue

            # Skip files that are too large
            try:
                if os.path.getsize(filepath) > MAX_FILE_SIZE_MB * 1024 * 1024:
                    skipped += 1
                    continue
            except OSError:
                errors += 1
                continue

            # Get relative path for consistent comparison
            rel_path = os.path.relpath(filepath, directory)
            metadata = get_file_metadata(filepath)

            if "error" in metadata:
                errors += 1
            else:
                files[rel_path] = metadata

    return files, skipped, errors


def create_baseline(directory):
    """
    Create a baseline snapshot of the directory.
    """
    print(f"\n  [*] Creating baseline for: {directory}")
    print(f"  [*] Hash algorithm: {HASH_ALGORITHM.upper()}")

    files, skipped, errors = scan_directory(directory)

    baseline = {
        "created_at": datetime.now().isoformat(),
        "directory": os.path.abspath(directory),
        "hash_algorithm": HASH_ALGORITHM,
        "total_files": len(files),
        "skipped_files": skipped,
        "scan_errors": errors,
        "files": files,
    }

    # Save baseline
    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=2)

    print(f"  [+] Baseline created successfully!")
    print(f"      Files monitored: {len(files)}")
    print(f"      Files skipped:   {skipped}")
    print(f"      Scan errors:     {errors}")
    print(f"      Baseline saved:  {BASELINE_FILE}")

    return baseline


def check_integrity(directory):
    """
    Check current state against the baseline and detect changes.
    """
    # Load baseline
    if not os.path.exists(BASELINE_FILE):
        print(f"\n  [!] Error: Baseline file '{BASELINE_FILE}' not found.")
        print("      Run with --baseline first to create one.")
        sys.exit(1)

    with open(BASELINE_FILE, "r") as f:
        baseline = json.load(f)

    print(f"\n  [*] Checking integrity against baseline...")
    print(f"      Baseline created: {baseline['created_at']}")
    print(f"      Directory: {directory}")

    # Scan current state
    current_files, skipped, errors = scan_directory(directory)
    baseline_files = baseline["files"]

    # Detect changes
    changes = {
        "modified": [],
        "added": [],
        "deleted": [],
        "permission_changed": [],
    }

    # Check for modifications and permission changes
    for filepath, current_meta in current_files.items():
        if filepath in baseline_files:
            baseline_meta = baseline_files[filepath]

            # Hash changed = file modified
            if current_meta["hash"] != baseline_meta["hash"]:
                changes["modified"].append({
                    "file": filepath,
                    "old_hash": baseline_meta["hash"],
                    "new_hash": current_meta["hash"],
                    "old_size": baseline_meta["size_bytes"],
                    "new_size": current_meta["size_bytes"],
                    "old_modified": baseline_meta["modified_time"],
                    "new_modified": current_meta["modified_time"],
                })

            # Permission changed
            if current_meta["permissions"] != baseline_meta["permissions"]:
                changes["permission_changed"].append({
                    "file": filepath,
                    "old_permissions": baseline_meta["permissions"],
                    "new_permissions": current_meta["permissions"],
                })
        else:
            # File not in baseline = new file added
            changes["added"].append({
                "file": filepath,
                "hash": current_meta["hash"],
                "size": current_meta["size_bytes"],
                "modified": current_meta["modified_time"],
            })

    # Check for deleted files
    for filepath in baseline_files:
        if filepath not in current_files:
            changes["deleted"].append({
                "file": filepath,
                "last_known_hash": baseline_files[filepath]["hash"],
                "last_known_size": baseline_files[filepath]["size_bytes"],
            })

    # Generate report
    total_changes = sum(len(v) for v in changes.values())
    report = {
        "check_timestamp": datetime.now().isoformat(),
        "baseline_timestamp": baseline["created_at"],
        "directory": os.path.abspath(directory),
        "total_files_checked": len(current_files),
        "total_changes_detected": total_changes,
        "severity": assess_severity(changes),
        "changes": changes,
    }

    # Save report
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2)

    # Print report
    print_integrity_report(report)

    return report


def assess_severity(changes):
    """
    Assess the overall severity of detected changes.
    """
    if changes["modified"] or changes["deleted"]:
        # Check for high-severity indicators
        critical_patterns = [
            "passwd", "shadow", "sudoers", "authorized_keys",
            "sshd_config", "crontab", ".bashrc", ".bash_profile",
        ]
        for change_list in [changes["modified"], changes["deleted"]]:
            for change in change_list:
                for pattern in critical_patterns:
                    if pattern in change["file"]:
                        return "CRITICAL"
        return "HIGH"
    elif changes["added"]:
        return "MEDIUM"
    elif changes["permission_changed"]:
        return "LOW"
    return "NONE"


def print_integrity_report(report):
    """
    Print a formatted integrity check report.
    """
    changes = report["changes"]
    total = report["total_changes_detected"]
    severity = report["severity"]

    sev_color = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM": "\033[33m", "LOW": "\033[36m", "NONE": "\033[92m"
    }.get(severity, "")
    reset = "\033[0m"

    print("\n" + "=" * 70)
    print("  FILE INTEGRITY MONITOR — INTEGRITY CHECK REPORT")
    print("=" * 70)
    print(f"\n  Check Time:     {report['check_timestamp']}")
    print(f"  Baseline Time:  {report['baseline_timestamp']}")
    print(f"  Files Checked:  {report['total_files_checked']}")
    print(f"  Overall Status: {sev_color}{severity}{reset}")

    if total == 0:
        print(f"\n  {sev_color}[OK] No changes detected. All files match the baseline.{reset}")
    else:
        print(f"\n  {sev_color}[ALERT] {total} change(s) detected!{reset}")

        # Modified files
        if changes["modified"]:
            print(f"\n  ── Modified Files ({len(changes['modified'])}) ──")
            for m in changes["modified"]:
                print(f"    [!] {m['file']}")
                print(f"        Old hash: {m['old_hash'][:16]}...")
                print(f"        New hash: {m['new_hash'][:16]}...")
                print(f"        Size: {m['old_size']} → {m['new_size']} bytes")

        # Added files
        if changes["added"]:
            print(f"\n  ── New Files Added ({len(changes['added'])}) ──")
            for a in changes["added"]:
                print(f"    [+] {a['file']} ({a['size']} bytes)")

        # Deleted files
        if changes["deleted"]:
            print(f"\n  ── Files Deleted ({len(changes['deleted'])}) ──")
            for d in changes["deleted"]:
                print(f"    [-] {d['file']}")

        # Permission changes
        if changes["permission_changed"]:
            print(f"\n  ── Permission Changes ({len(changes['permission_changed'])}) ──")
            for p in changes["permission_changed"]:
                print(f"    [~] {p['file']}: {p['old_permissions']} → {p['new_permissions']}")

        # Recommendations
        print("\n  ── Recommended Actions ──")
        if severity == "CRITICAL":
            print("    1. IMMEDIATE: Investigate modified/deleted critical files.")
            print("    2. Check system logs for unauthorized access around modification time.")
            print("    3. Compare file contents with known-good versions.")
            print("    4. Escalate to incident response team.")
        elif severity == "HIGH":
            print("    1. Review each modified file to determine if changes are authorized.")
            print("    2. Cross-reference with change management records.")
            print("    3. Update baseline if changes are legitimate.")
        elif severity == "MEDIUM":
            print("    1. Review newly added files for legitimacy.")
            print("    2. Verify files were added through approved processes.")
        else:
            print("    1. Review permission changes for appropriateness.")
            print("    2. Update baseline after verification.")

    print("\n" + "=" * 70)
    print(f"  Report saved to: {REPORT_FILE}")
    print("=" * 70 + "\n")


def run_demo():
    """
    Run a full demonstration with sample files to show all detection capabilities.
    """
    print("\n" + "=" * 70)
    print("  FILE INTEGRITY MONITOR — DEMO MODE")
    print("=" * 70)

    # Create temporary demo directory
    demo_dir = tempfile.mkdtemp(prefix="fim_demo_")
    print(f"\n  [*] Creating demo environment in: {demo_dir}")

    try:
        # ── Step 1: Create sample "system" files ──
        print("\n  ── Step 1: Creating sample system files ──")

        sample_files = {
            "etc/passwd": "root:x:0:0:root:/root:/bin/bash\njanaki:x:1000:1000::/home/janaki:/bin/bash\n",
            "etc/ssh/sshd_config": "Port 22\nPermitRootLogin no\nPasswordAuthentication yes\nMaxAuthTries 6\n",
            "etc/crontab": "# System crontab\n0 * * * * root /usr/bin/logrotate\n",
            "home/janaki/.bashrc": "# .bashrc\nexport PATH=$PATH:/usr/local/bin\nalias ll='ls -la'\n",
            "var/log/app.conf": "log_level=INFO\nmax_size=100M\nrotation=daily\n",
            "scripts/backup.sh": "#!/bin/bash\ntar -czf /backup/data.tar.gz /data\n",
        }

        for filepath, content in sample_files.items():
            full_path = os.path.join(demo_dir, filepath)
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            with open(full_path, "w") as f:
                f.write(content)
            print(f"    Created: {filepath}")

        # ── Step 2: Create baseline ──
        print("\n  ── Step 2: Creating baseline ──")
        baseline = create_baseline(demo_dir)

        # ── Step 3: Simulate changes (what an attacker might do) ──
        print("\n  ── Step 3: Simulating unauthorized changes ──")

        # Modification: Attacker adds a backdoor user to passwd
        print("    [!] Modifying etc/passwd (adding backdoor user)...")
        with open(os.path.join(demo_dir, "etc/passwd"), "a") as f:
            f.write("backdoor:x:0:0::/root:/bin/bash\n")

        # Modification: Attacker enables root login
        print("    [!] Modifying etc/ssh/sshd_config (enabling root login)...")
        sshd_path = os.path.join(demo_dir, "etc/ssh/sshd_config")
        with open(sshd_path, "r") as f:
            content = f.read()
        with open(sshd_path, "w") as f:
            f.write(content.replace("PermitRootLogin no", "PermitRootLogin yes"))

        # Addition: Attacker drops a reverse shell script
        print("    [+] Adding scripts/reverse_shell.sh (malicious file)...")
        with open(os.path.join(demo_dir, "scripts/reverse_shell.sh"), "w") as f:
            f.write("#!/bin/bash\n# [simulated malicious script placeholder]\necho 'This is a demo placeholder'\n")

        # Deletion: Attacker removes crontab to hide persistence
        print("    [-] Deleting etc/crontab (hiding evidence)...")
        os.remove(os.path.join(demo_dir, "etc/crontab"))

        # Permission change: Attacker makes script executable
        print("    [~] Changing permissions on scripts/backup.sh...")
        os.chmod(os.path.join(demo_dir, "scripts/backup.sh"), 0o777)

        # ── Step 4: Run integrity check ──
        print("\n  ── Step 4: Running integrity check ──")
        report = check_integrity(demo_dir)

    finally:
        # Cleanup
        shutil.rmtree(demo_dir, ignore_errors=True)
        print(f"\n  [*] Demo directory cleaned up.")

    return report


def main():
    """Main entry point for the File Integrity Monitor."""
    parser = argparse.ArgumentParser(
        description="File Integrity Monitor — SOC Automation Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 file_integrity_monitor.py --baseline /etc\n"
            "  python3 file_integrity_monitor.py --check /etc\n"
            "  python3 file_integrity_monitor.py --demo\n"
        )
    )
    parser.add_argument("--baseline", metavar="DIR",
                        help="Create a baseline of the specified directory")
    parser.add_argument("--check", metavar="DIR",
                        help="Check directory integrity against baseline")
    parser.add_argument("--demo", action="store_true",
                        help="Run full demo with sample files")
    parser.add_argument("--baseline-file", default=BASELINE_FILE,
                        help=f"Baseline filename (default: {BASELINE_FILE})")

    args = parser.parse_args()

    baseline_file = args.baseline_file

    if args.demo:
        run_demo()
    elif args.baseline:
        if not os.path.isdir(args.baseline):
            print(f"\n  [!] Error: '{args.baseline}' is not a valid directory.")
            sys.exit(1)
        create_baseline(args.baseline)
    elif args.check:
        if not os.path.isdir(args.check):
            print(f"\n  [!] Error: '{args.check}' is not a valid directory.")
            sys.exit(1)
        check_integrity(args.check)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
