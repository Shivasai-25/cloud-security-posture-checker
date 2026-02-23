"""
Cloud Security Posture Checker
================================
This tool scans cloud infrastructure configuration files (JSON format)
and checks for common security misconfigurations.

It simulates the kind of checks done by tools like:
- Google Cloud Security Command Center
- AWS Security Hub
- Azure Security Center

Author: [Your Name]
"""

import json
import os
import sys
from datetime import datetime


# ─────────────────────────────────────────────
# SECURITY CHECK FUNCTIONS
# ─────────────────────────────────────────────

def check_storage_buckets(config):
    """
    Check storage buckets for public access and missing encryption.
    Public buckets are a major cause of data breaches in the cloud.
    """
    findings = []
    buckets = config.get("storage_buckets", [])

    for bucket in buckets:
        name = bucket.get("name", "unknown")

        # Check 1: Is the bucket publicly accessible?
        if bucket.get("public_access", False):
            findings.append({
                "severity": "HIGH",
                "resource": f"Bucket: {name}",
                "issue": "Bucket is publicly accessible",
                "recommendation": "Disable public access unless absolutely required. Use IAM policies to grant specific access."
            })

        # Check 2: Is encryption enabled?
        if not bucket.get("encryption_enabled", False):
            findings.append({
                "severity": "MEDIUM",
                "resource": f"Bucket: {name}",
                "issue": "Encryption at rest is not enabled",
                "recommendation": "Enable server-side encryption for all storage buckets."
            })

        # Check 3: Is versioning enabled? (helps with ransomware recovery)
        if not bucket.get("versioning_enabled", False):
            findings.append({
                "severity": "LOW",
                "resource": f"Bucket: {name}",
                "issue": "Versioning is not enabled",
                "recommendation": "Enable versioning to protect against accidental deletion and ransomware."
            })

    return findings


def check_iam_policies(config):
    """
    Check IAM (Identity and Access Management) policies.
    Overly permissive IAM is one of the top cloud security risks.
    """
    findings = []
    users = config.get("iam_users", [])

    for user in users:
        name = user.get("username", "unknown")
        permissions = user.get("permissions", [])

        # Check 1: Does any user have full admin access?
        if "*" in permissions or "admin:*" in permissions:
            findings.append({
                "severity": "CRITICAL",
                "resource": f"IAM User: {name}",
                "issue": "User has full admin/wildcard permissions",
                "recommendation": "Apply principle of least privilege. Grant only permissions the user needs."
            })

        # Check 2: Is MFA enabled?
        if not user.get("mfa_enabled", False):
            findings.append({
                "severity": "HIGH",
                "resource": f"IAM User: {name}",
                "issue": "Multi-Factor Authentication (MFA) is not enabled",
                "recommendation": "Enable MFA for all IAM users, especially those with elevated privileges."
            })

        # Check 3: Check for old access keys (simulated by 'key_age_days')
        key_age = user.get("key_age_days", 0)
        if key_age > 90:
            findings.append({
                "severity": "MEDIUM",
                "resource": f"IAM User: {name}",
                "issue": f"Access key is {key_age} days old (older than 90 days)",
                "recommendation": "Rotate access keys every 90 days to limit the impact of compromised credentials."
            })

    return findings


def check_firewall_rules(config):
    """
    Check firewall/network security group rules.
    Open firewall rules are a common attack vector.
    """
    findings = []
    rules = config.get("firewall_rules", [])

    dangerous_ports = {
        22: "SSH",
        3389: "RDP (Remote Desktop)",
        23: "Telnet",
        21: "FTP",
        3306: "MySQL",
        5432: "PostgreSQL"
    }

    for rule in rules:
        name = rule.get("name", "unknown")
        source_ip = rule.get("source_ip", "")
        port = rule.get("port", None)
        action = rule.get("action", "allow")

        # Check 1: Is the rule open to the entire internet?
        if source_ip in ["0.0.0.0/0", "::/0"] and action == "allow":
            severity = "HIGH"
            issue = f"Firewall rule allows traffic from ALL internet IPs (0.0.0.0/0)"

            # Escalate severity for dangerous ports
            if port in dangerous_ports:
                severity = "CRITICAL"
                issue += f" on port {port} ({dangerous_ports[port]})"

            findings.append({
                "severity": severity,
                "resource": f"Firewall Rule: {name}",
                "issue": issue,
                "recommendation": "Restrict access to specific trusted IP ranges. Never expose admin ports to the public internet."
            })

    return findings


def check_logging(config):
    """
    Check if audit logging is enabled.
    Without logs, you cannot detect or investigate security incidents.
    """
    findings = []
    logging_config = config.get("logging", {})

    if not logging_config.get("audit_logs_enabled", False):
        findings.append({
            "severity": "HIGH",
            "resource": "Cloud Logging",
            "issue": "Audit logging is not enabled",
            "recommendation": "Enable audit logs to track all API calls, resource changes, and user actions."
        })

    if not logging_config.get("log_retention_days", 0) >= 90:
        findings.append({
            "severity": "MEDIUM",
            "resource": "Cloud Logging",
            "issue": "Log retention period is less than 90 days",
            "recommendation": "Set log retention to at least 90 days (1 year recommended for compliance)."
        })

    return findings


# ─────────────────────────────────────────────
# REPORT GENERATION
# ─────────────────────────────────────────────

def generate_report(all_findings, config_file):
    """
    Generate a formatted security report from all findings.
    """
    # Count findings by severity
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in all_findings:
        severity = finding["severity"]
        if severity in severity_counts:
            severity_counts[severity] += 1

    # Calculate a simple risk score
    risk_score = (
        severity_counts["CRITICAL"] * 40 +
        severity_counts["HIGH"] * 20 +
        severity_counts["MEDIUM"] * 10 +
        severity_counts["LOW"] * 5
    )

    if risk_score == 0:
        risk_level = "SECURE ✅"
    elif risk_score < 30:
        risk_level = "LOW RISK 🟡"
    elif risk_score < 70:
        risk_level = "MEDIUM RISK 🟠"
    else:
        risk_level = "HIGH RISK 🔴"

    print("\n" + "="*60)
    print("   CLOUD SECURITY POSTURE REPORT")
    print("="*60)
    print(f"  File Scanned : {config_file}")
    print(f"  Scan Time    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Risk Level   : {risk_level}")
    print(f"  Risk Score   : {risk_score}")
    print("="*60)

    print("\n📊 FINDINGS SUMMARY:")
    print(f"  🔴 CRITICAL : {severity_counts['CRITICAL']}")
    print(f"  🟠 HIGH     : {severity_counts['HIGH']}")
    print(f"  🟡 MEDIUM   : {severity_counts['MEDIUM']}")
    print(f"  🟢 LOW      : {severity_counts['LOW']}")
    print(f"  📋 TOTAL    : {len(all_findings)}")

    if not all_findings:
        print("\n✅ No security issues found! Great job.")
        return

    # Group findings by severity
    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        group = [f for f in all_findings if f["severity"] == severity]
        if not group:
            continue

        icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
        print(f"\n{icons[severity]} {severity} FINDINGS:")
        print("-" * 50)

        for i, finding in enumerate(group, 1):
            print(f"\n  [{i}] Resource    : {finding['resource']}")
            print(f"      Issue       : {finding['issue']}")
            print(f"      Fix         : {finding['recommendation']}")

    print("\n" + "="*60)
    print("  Scan complete. Fix CRITICAL and HIGH issues first.")
    print("="*60 + "\n")

    # Save report to file
    report_file = "security_report.txt"
    with open(report_file, "w") as f:
        f.write(f"Cloud Security Report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Risk Level: {risk_level} | Score: {risk_score}\n\n")
        for finding in all_findings:
            f.write(f"[{finding['severity']}] {finding['resource']}\n")
            f.write(f"  Issue: {finding['issue']}\n")
            f.write(f"  Fix  : {finding['recommendation']}\n\n")

    print(f"  📄 Report saved to: {report_file}\n")


# ─────────────────────────────────────────────
# MAIN ENTRY POINT
# ─────────────────────────────────────────────

def main():
    # Default to sample config if no argument provided
    config_file = sys.argv[1] if len(sys.argv) > 1 else "sample_config.json"

    print(f"\n🔍 Starting Cloud Security Posture Check on: {config_file}")

    # Load configuration file
    if not os.path.exists(config_file):
        print(f"❌ Error: File '{config_file}' not found.")
        print("   Run with: python cloud_security_checker.py sample_config.json")
        sys.exit(1)

    with open(config_file, "r") as f:
        config = json.load(f)

    # Run all checks
    print("  ✔ Checking storage buckets...")
    bucket_findings = check_storage_buckets(config)

    print("  ✔ Checking IAM policies...")
    iam_findings = check_iam_policies(config)

    print("  ✔ Checking firewall rules...")
    firewall_findings = check_firewall_rules(config)

    print("  ✔ Checking logging configuration...")
    logging_findings = check_logging(config)

    # Combine all findings
    all_findings = bucket_findings + iam_findings + firewall_findings + logging_findings

    # Generate report
    generate_report(all_findings, config_file)


if __name__ == "__main__":
    main()
