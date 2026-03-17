# Python Security Automation Toolkit
A collection of four Python scripts that automate common SOC
(Security Operations Center) tasks. Built to demonstrate practical
cybersecurity automation skills for security analyst roles.
## Tools Included
| Script | Purpose | Key Features |
|--------|---------|-------------|
| log_parser.py | Auth log analysis | Brute force detection, anomaly flagging |
| file_integrity_monitor.py | File change detection | SHA-256 hashing, baseline comparison |
| ip_reputation_checker.py | IP threat intel lookup | VirusTotal & AbuseIPDB integration |
| phishing_url_analyzer.py | Phishing URL detection | 12 heuristic checks, brand impersonation |
## Quick Start
```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/python-security-toolkit.git
cd python-security-toolkit
# Install dependencies
pip3 install requests
# Run any script in demo mode
python3 log_parser.py --sample
python3 file_integrity_monitor.py --demo
python3 ip_reputation_checker.py --demo
python3 phishing_url_analyzer.py --demo
```
# Sample Output
### Log Parser
Detects brute force attempts, successful logins after failures,
user enumeration, and sudo authentication failures from auth logs.
 
### File Integrity Monitor
Creates baseline file hashes and detects modifications, additions,
deletions, and permission changes with severity-based alerting.
 
### IP Reputation Checker
Queries threat intelligence feeds and provides risk scores (0-100)
with actionable recommendations for each IP address.
 
### Phishing URL Analyzer
Performs 12 heuristic checks including typosquatting detection,
brand impersonation, suspicious TLDs, and Punycode analysis.
 
## Technologies Used
- Python 3
- VirusTotal API (free tier)
- AbuseIPDB API (free tier)
- SHA-256 hashing
- Regular expressions for log parsing
 
## Author
Janaki Meenakshi Sundaram - Entry-level Security Analyst
