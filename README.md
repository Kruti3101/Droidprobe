# DroidProbe: Android Platform Security Assessment & Vulnerability Research Toolkit

> Static and dynamic analysis of Android applications identifying exported components, WebView RCE, IPC SQLi, permission abuse, and crypto weaknesses. Maps findings to OWASP Mobile Top 10, CWE, and CVE-class categories with VRP-ready reports.

## What It Finds
| Vuln Class | Severity | CWE |
|---|---|---|
| WebView addJavascriptInterface RCE | Critical | CWE-749 |
| Hardcoded Cryptographic Key | Critical | CWE-321 |
| Dynamic Code Loading from External Storage | Critical | CWE-829 |
| Content Provider SQL Injection | High | CWE-89 |
| Exported Activity without Permission | High | CWE-284 |
| Intent Hijacking via Broadcast Receiver | High | CWE-926 |
| cleartext HTTP Traffic | Medium | CWE-319 |
| allowBackup=true — Data Extraction | Medium | CWE-312 |

## Requirements
```bash
pip install anthropic
export ANTHROPIC_API_KEY="your-key"  # optional
```

## Usage
```bash
python droidprobe.py --no-llm            # rules-based analysis
python droidprobe.py                     # + AI exploit chain & VRP analysis
python droidprobe.py --csv findings.csv  # export for tracking
```

## Author
**Krutika Jagdale** | M.S. Cybersecurity, University of Colorado Denver
[GitHub](https://github.com/Kruti3101)

## License
MIT
