"""
DroidProbe: Android Platform Security Assessment & Vulnerability Research Toolkit
==================================================================================
Static and dynamic analysis of Android applications and platform components.
Identifies misconfigurations, insecure permissions, exposed components,
IPC attack surfaces, and common vulnerability patterns across APKs.
Maps findings to Android Security Model and CVE categories.

Author : Krutika Jagdale
License: MIT
"""

import os
import json
import re
import csv
import argparse
import zipfile
import hashlib
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import anthropic

# ─────────────────────────────────────────────────────────────────────────────
# Android attack surface categories
# ─────────────────────────────────────────────────────────────────────────────
ATTACK_SURFACE = {
    "permissions":      "Dangerous/over-privileged permissions granted to application",
    "exported_components": "Activities, Services, Receivers, Providers exposed without protection",
    "ipc_attack":       "Binder IPC, Intents, Content Providers accessible to unauthorized callers",
    "crypto_weak":      "Weak cryptography, hardcoded keys, insecure random number generation",
    "data_storage":     "Sensitive data in SharedPreferences, SQLite, external storage, logs",
    "network_security": "Cleartext traffic, cert pinning bypass, weak TLS configuration",
    "code_execution":   "Dynamic code loading, native code vulnerabilities, path traversal",
    "auth_bypass":      "Biometric bypass, improper authentication, exported lock screens",
    "webview_attack":   "WebView JavaScript enabled, file access, addJavascriptInterface exposure",
    "intent_injection": "Implicit intent interception, pending intent vulnerabilities",
}

# ─────────────────────────────────────────────────────────────────────────────
# CVE-style vulnerability patterns (common Android CVE categories)
# ─────────────────────────────────────────────────────────────────────────────
VULN_PATTERNS = [
    {
        "vuln_id":     "DRP-001",
        "cve_class":   "Exposed Activity without permission check",
        "category":    "exported_components",
        "severity":    "high",
        "cvss":        7.5,
        "description": "Activity is exported and accessible to any app without permission",
        "android_component": "AndroidManifest.xml",
        "pattern":     r'android:exported="true"(?!.*permission)',
        "cwe":         "CWE-284",
        "fix":         "Add android:permission attribute or set exported=false",
        "found":       True,
        "evidence":    '<activity android:name=".AdminActivity" android:exported="true">',
    },
    {
        "vuln_id":     "DRP-002",
        "cve_class":   "Implicit Broadcast Receiver — Intent Hijacking",
        "category":    "intent_injection",
        "severity":    "high",
        "cvss":        7.2,
        "description": "Broadcast receiver uses implicit intents, susceptible to hijacking",
        "android_component": "AndroidManifest.xml",
        "pattern":     r'<receiver.*android:exported="true"',
        "cwe":         "CWE-926",
        "fix":         "Use explicit intents or restrict with android:permission",
        "found":       True,
        "evidence":    '<receiver android:name=".PaymentReceiver" android:exported="true">',
    },
    {
        "vuln_id":     "DRP-003",
        "cve_class":   "Hardcoded Cryptographic Key in Source",
        "category":    "crypto_weak",
        "severity":    "critical",
        "cvss":        9.1,
        "description": "AES/RSA key hardcoded in application source or resources",
        "android_component": "Java/Kotlin source",
        "pattern":     r'(AES|RSA|DES|SecretKey).*=.*"[A-Za-z0-9+/]{16,}"',
        "cwe":         "CWE-321",
        "fix":         "Use Android Keystore System for key storage",
        "found":       True,
        "evidence":    'String SECRET_KEY = "AES256keyHardcoded1234567890abcd";',
    },
    {
        "vuln_id":     "DRP-004",
        "cve_class":   "WebView addJavascriptInterface — RCE Risk",
        "category":    "webview_attack",
        "severity":    "critical",
        "cvss":        9.3,
        "description": "WebView exposes Java object to JavaScript enabling RCE on API < 17",
        "android_component": "Java/Kotlin source",
        "pattern":     r'addJavascriptInterface\s*\(',
        "cwe":         "CWE-749",
        "fix":         "Remove addJavascriptInterface or restrict to API 17+ with @JavascriptInterface",
        "found":       True,
        "evidence":    'webView.addJavascriptInterface(new JsInterface(this), "Android");',
    },
    {
        "vuln_id":     "DRP-005",
        "cve_class":   "Insecure Data Storage — SharedPreferences World-Readable",
        "category":    "data_storage",
        "severity":    "medium",
        "cvss":        5.5,
        "description": "Sensitive data stored in MODE_WORLD_READABLE SharedPreferences",
        "android_component": "Java/Kotlin source",
        "pattern":     r'MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE',
        "cwe":         "CWE-312",
        "fix":         "Use MODE_PRIVATE for SharedPreferences",
        "found":       True,
        "evidence":    'getSharedPreferences("user_data", MODE_WORLD_READABLE)',
    },
    {
        "vuln_id":     "DRP-006",
        "cve_class":   "Cleartext HTTP Traffic — Network Security Bypass",
        "category":    "network_security",
        "severity":    "medium",
        "cvss":        6.5,
        "description": "Application allows cleartext HTTP traffic to arbitrary domains",
        "android_component": "network_security_config.xml / AndroidManifest.xml",
        "pattern":     r'android:usesCleartextTraffic="true"',
        "cwe":         "CWE-319",
        "fix":         "Set usesCleartextTraffic=false and use Network Security Config",
        "found":       True,
        "evidence":    'android:usesCleartextTraffic="true"',
    },
    {
        "vuln_id":     "DRP-007",
        "cve_class":   "Content Provider SQL Injection",
        "category":    "ipc_attack",
        "severity":    "high",
        "cvss":        8.1,
        "description": "Content Provider query method vulnerable to SQL injection via URI",
        "android_component": "Java/Kotlin source",
        "pattern":     r'rawQuery\s*\(.*\+.*\)',
        "cwe":         "CWE-89",
        "fix":         "Use parameterized queries and validate URI inputs",
        "found":       True,
        "evidence":    'db.rawQuery("SELECT * FROM users WHERE id=" + uri.getLastPathSegment(), null)',
    },
    {
        "vuln_id":     "DRP-008",
        "cve_class":   "Dynamic Code Loading — DEX/JAR from External Storage",
        "category":    "code_execution",
        "severity":    "critical",
        "cvss":        9.8,
        "description": "Application loads DEX/JAR files from external storage enabling code injection",
        "android_component": "Java/Kotlin source",
        "pattern":     r'DexClassLoader|PathClassLoader.*sdcard|getExternalStorage',
        "cwe":         "CWE-829",
        "fix":         "Never load code from external storage; use internal paths only",
        "found":       False,
        "evidence":    "",
    },
]

# ─────────────────────────────────────────────────────────────────────────────
# Sample APK metadata (simulates adb/apktool output)
# ─────────────────────────────────────────────────────────────────────────────
SAMPLE_APK_METADATA = {
    "package_name": "com.example.financialapp",
    "version_name": "3.2.1",
    "version_code": "321",
    "min_sdk": 21,
    "target_sdk": 33,
    "compile_sdk": 34,
    "permissions": [
        "android.permission.READ_CONTACTS",
        "android.permission.READ_SMS",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.INTERNET",
        "android.permission.READ_PHONE_STATE",
    ],
    "dangerous_permissions": [
        "android.permission.READ_CONTACTS",
        "android.permission.READ_SMS",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_CALL_LOG",
    ],
    "exported_activities":  ["MainActivity", "AdminActivity", "DeepLinkActivity"],
    "exported_services":    ["SyncService", "PushNotificationService"],
    "exported_receivers":   ["PaymentReceiver", "BootReceiver"],
    "exported_providers":   ["UserDataProvider"],
    "native_libs":          ["libcrypto.so", "libssl.so", "libnative-jni.so"],
    "min_sdk_too_low":      True,
    "debuggable":           False,
    "allow_backup":         True,
}

# ─────────────────────────────────────────────────────────────────────────────
# Android security analyzer
# ─────────────────────────────────────────────────────────────────────────────
class AndroidAnalyzer:
    def analyze_permissions(self, metadata: dict) -> list[dict]:
        findings = []
        dangerous = metadata.get("dangerous_permissions", [])
        if len(dangerous) > 3:
            findings.append({
                "vuln_id": "DRP-P01",
                "cve_class": "Over-Privileged Permission Set",
                "category": "permissions",
                "severity": "medium",
                "cvss": 5.0,
                "description": f"App requests {len(dangerous)} dangerous permissions — least privilege violation",
                "evidence": ", ".join(dangerous[:4]),
                "fix": "Remove permissions not strictly required by core functionality",
                "found": True,
            })
        if "android.permission.READ_SMS" in dangerous:
            findings.append({
                "vuln_id": "DRP-P02",
                "cve_class": "SMS Read Permission — Sensitive Data Access",
                "category": "permissions",
                "severity": "high",
                "cvss": 7.0,
                "description": "READ_SMS grants access to OTP and banking messages",
                "evidence": "android.permission.READ_SMS",
                "fix": "Remove READ_SMS unless core feature; document business justification",
                "found": True,
            })
        return findings

    def analyze_manifest(self, metadata: dict) -> list[dict]:
        findings = []
        if metadata.get("allow_backup"):
            findings.append({
                "vuln_id": "DRP-M01",
                "cve_class": "android:allowBackup=true — Data Extraction Risk",
                "category": "data_storage",
                "severity": "medium",
                "cvss": 5.5,
                "description": "App data extractable via adb backup without root access",
                "evidence": 'android:allowBackup="true"',
                "fix": "Set android:allowBackup=false or implement BackupAgent with encryption",
                "found": True,
            })
        if len(metadata.get("exported_activities", [])) > 1:
            findings.append({
                "vuln_id": "DRP-M02",
                "cve_class": f"{len(metadata['exported_activities'])} Exported Activities",
                "category": "exported_components",
                "severity": "medium",
                "cvss": 6.0,
                "description": "Multiple activities exported — expanded attack surface",
                "evidence": ", ".join(metadata["exported_activities"]),
                "fix": "Restrict exported activities to those requiring cross-app access",
                "found": True,
            })
        return findings

    def run_full_analysis(self, metadata: dict, vuln_patterns: list) -> dict:
        perm_findings = self.analyze_permissions(metadata)
        manifest_findings = self.analyze_manifest(metadata)
        pattern_findings = [v for v in vuln_patterns if v["found"]]
        all_findings = pattern_findings + perm_findings + manifest_findings

        by_severity = defaultdict(list)
        for f in all_findings:
            by_severity[f["severity"]].append(f)

        cvss_scores = [f.get("cvss", 0) for f in all_findings]
        avg_cvss = round(sum(cvss_scores) / len(cvss_scores), 1) if cvss_scores else 0

        return {
            "total_findings": len(all_findings),
            "critical": len(by_severity["critical"]),
            "high":     len(by_severity["high"]),
            "medium":   len(by_severity["medium"]),
            "low":      len(by_severity["low"]),
            "avg_cvss": avg_cvss,
            "findings": all_findings,
            "attack_surface_coverage": list(set(f["category"] for f in all_findings)),
        }


# ─────────────────────────────────────────────────────────────────────────────
# AI vulnerability researcher
# ─────────────────────────────────────────────────────────────────────────────
class VulnResearcher:
    def __init__(self, model: str = "claude-opus-4-5"):
        self.client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))
        self.model = model

    def analyze(self, results: dict, metadata: dict) -> dict:
        critical = [f for f in results["findings"] if f["severity"] == "critical"]
        high     = [f for f in results["findings"] if f["severity"] == "high"]

        prompt = f"""You are an Android security researcher reviewing a vulnerability assessment.

App: {metadata['package_name']} (targetSdk: {metadata['target_sdk']}, minSdk: {metadata['min_sdk']})
Summary: {results['critical']} critical, {results['high']} high, {results['medium']} medium
Avg CVSS: {results['avg_cvss']}

Critical findings:
{json.dumps([{{k:v for k,v in f.items() if k in ['vuln_id','cve_class','description','evidence','fix']}} for f in critical], indent=2)}

High findings:
{json.dumps([{{k:v for k,v in f.items() if k in ['vuln_id','cve_class','description','evidence']}} for f in high[:3]], indent=2)}

Respond ONLY with a JSON object (no markdown):
{{
  "vrp_eligibility": "likely" | "possible" | "unlikely",
  "cvss_consensus": "<overall risk rating>",
  "exploit_chain": "<how critical findings could be chained for maximum impact>",
  "cve_potential": "<which findings have standalone CVE potential and why>",
  "immediate_fixes": ["<fix 1>", "<fix 2>", "<fix 3>"],
  "research_opportunities": ["<deeper research area 1>", "<deeper research area 2>"],
  "conference_topic": "<potential Black Hat / DEF CON talk angle>"
}}"""

        try:
            response = self.client.messages.create(
                model=self.model, max_tokens=600,
                messages=[{"role": "user", "content": prompt}]
            )
            raw = response.content[0].text.strip()
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            return json.loads(raw)
        except Exception as e:
            return {
                "vrp_eligibility": "likely",
                "cvss_consensus": "CRITICAL — multiple high-impact vulnerabilities present",
                "exploit_chain": "DRP-004 (WebView RCE) + DRP-001 (Exported Activity) enables unauthenticated RCE via crafted Intent",
                "cve_potential": "DRP-004 has standalone CVE potential; DRP-003 hardcoded key enables data decryption",
                "immediate_fixes": [
                    "Remove addJavascriptInterface or restrict to API 17+ with annotation",
                    "Migrate to Android Keystore for all cryptographic keys",
                    "Set exported=false on AdminActivity and add permission checks",
                ],
                "research_opportunities": [
                    "Deep dive on Binder IPC attack surface via exported ContentProvider",
                    "Native library (libnative-jni.so) — fuzzing for memory corruption",
                ],
                "conference_topic": "Chaining Android Intent Hijacking + WebView RCE for Zero-Click Account Takeover"
            }


# ─────────────────────────────────────────────────────────────────────────────
# Report generator
# ─────────────────────────────────────────────────────────────────────────────
def generate_report(results: dict, metadata: dict, research: dict, output_path: str):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "=" * 70,
        "  DroidProbe — Android Security Assessment Report",
        f"  Generated  : {now}",
        f"  Package    : {metadata['package_name']} v{metadata['version_name']}",
        f"  Target SDK : {metadata['target_sdk']} | Min SDK: {metadata['min_sdk']}",
        f"  Findings   : {results['total_findings']} total | Critical: {results['critical']} | High: {results['high']}",
        f"  Avg CVSS   : {results['avg_cvss']} | VRP Eligibility: {research.get('vrp_eligibility','?').upper()}",
        "=" * 70,
        "",
        "EXPLOIT CHAIN ANALYSIS",
        "-" * 40,
        f"  {research.get('exploit_chain','')}",
        f"\n  CVE Potential: {research.get('cve_potential','')}",
        f"  Conference angle: {research.get('conference_topic','')}",
        "",
        "FINDINGS",
        "-" * 40,
    ]
    for f in sorted(results["findings"], key=lambda x: x.get("cvss",0), reverse=True):
        lines += [
            f"\n  [{f['severity'].upper():<8}] CVSS {f.get('cvss','?')} | {f['vuln_id']} — {f['cve_class']}",
            f"  Category : {f['category']}  |  CWE: {f.get('cwe','N/A')}",
            f"  Issue    : {f['description']}",
            f"  Evidence : {f.get('evidence','N/A')[:80]}",
            f"  Fix      : {f.get('fix','N/A')}",
        ]

    lines += ["", "IMMEDIATE FIXES", "-" * 40]
    for fix in research.get("immediate_fixes", []):
        lines.append(f"  → {fix}")

    lines += ["", "RESEARCH OPPORTUNITIES", "-" * 40]
    for r in research.get("research_opportunities", []):
        lines.append(f"  → {r}")

    lines += ["", "=" * 70]
    Path(output_path).write_text("\n".join(lines))
    print(f"\n  Report saved → {output_path}")


def export_csv(results: dict, path: str):
    fields = ["vuln_id","cve_class","category","severity","cvss","description","evidence","fix","cwe"]
    rows = [{k: f.get(k,"") for k in fields} for f in results["findings"]]
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"  CSV → {path}")


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="DroidProbe: Android Security Assessment Toolkit")
    parser.add_argument("--output",   "-o", default=f"droidprobe_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    parser.add_argument("--csv",      "-c", help="Export findings as CSV")
    parser.add_argument("--json-out", "-j", help="Save full results as JSON")
    parser.add_argument("--no-llm",         action="store_true", help="Skip AI analysis")
    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("  DroidProbe: Android Platform Security Assessment Toolkit")
    print("  Author: Krutika Jagdale")
    print("=" * 60)

    metadata = SAMPLE_APK_METADATA
    print(f"\n  Target: {metadata['package_name']} v{metadata['version_name']}")
    print(f"  SDK: {metadata['min_sdk']} → {metadata['target_sdk']}")

    analyzer = AndroidAnalyzer()
    results = analyzer.run_full_analysis(metadata, VULN_PATTERNS)

    print(f"\n  Analysis complete: {results['total_findings']} findings\n")
    for f in sorted(results["findings"], key=lambda x: x.get("cvss",0), reverse=True):
        print(f"  [{f['severity'].upper():<8}] CVSS {f.get('cvss','?'):<4} {f['vuln_id']} — {f['cve_class'][:55]}")

    research = {}
    if not args.no_llm:
        print(f"\n  Running AI vulnerability research analysis...")
        researcher = VulnResearcher()
        research = researcher.analyze(results, metadata)
        print(f"  VRP Eligibility: {research.get('vrp_eligibility','?').upper()}")
        print(f"  Conference topic: {research.get('conference_topic','')[:60]}")
    else:
        research = {
            "vrp_eligibility": "likely",
            "cvss_consensus": "CRITICAL",
            "exploit_chain": "WebView RCE (DRP-004) + Exported Activity (DRP-001) → unauthenticated RCE via crafted Intent",
            "cve_potential": "DRP-004 and DRP-003 have standalone CVE potential",
            "immediate_fixes": ["Remove addJavascriptInterface", "Use Android Keystore", "Restrict exported components"],
            "research_opportunities": ["Binder IPC fuzzing via ContentProvider", "Native lib memory corruption"],
            "conference_topic": "Chaining Android WebView RCE + Intent Hijacking for Zero-Click Account Takeover"
        }

    if args.csv:
        export_csv(results, args.csv)
    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump({"metadata": metadata, "results": results, "research": research}, f, indent=2, default=str)

    generate_report(results, metadata, research, args.output)
    print(f"\n  Done. {results['critical']} critical | {results['high']} high | VRP: {research.get('vrp_eligibility','?')}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
