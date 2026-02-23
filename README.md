# ☁️ Cloud Security Posture Checker

A Python tool that audits cloud infrastructure configuration files for common security misconfigurations — the kind that lead to real-world data breaches.

## 🔍 What It Does

This tool scans a JSON-based cloud configuration file and checks for:

| Category | Checks |
|---|---|
| **Storage Buckets** | Public access, encryption at rest, versioning |
| **IAM Policies** | Wildcard permissions, MFA enforcement, key rotation |
| **Firewall Rules** | Open ports to the internet, exposed admin services (SSH, RDP, DB) |
| **Audit Logging** | Logging enabled, retention period compliance |

Each finding is rated by severity: **CRITICAL / HIGH / MEDIUM / LOW**, and a risk score is calculated.

## 🚀 How to Run

> **Requirements:** Python 3.7+ (no extra libraries needed)

### Run on the insecure sample config (lots of findings):
```bash
python cloud_security_checker.py sample_config.json
```

### Run on the secure config (no findings):
```bash
python cloud_security_checker.py secure_config.json
```

### Run on your own config:
```bash
python cloud_security_checker.py your_config.json
```

A report is also saved to `security_report.txt` after each run.

## 📋 Sample Output

```
🔍 Starting Cloud Security Posture Check on: sample_config.json
  ✔ Checking storage buckets...
  ✔ Checking IAM policies...
  ✔ Checking firewall rules...
  ✔ Checking logging configuration...

============================================================
   CLOUD SECURITY POSTURE REPORT
============================================================
  File Scanned : sample_config.json
  Risk Level   : HIGH RISK 🔴
  Risk Score   : 310
============================================================

📊 FINDINGS SUMMARY:
  🔴 CRITICAL : 4
  🟠 HIGH     : 5
  🟡 MEDIUM   : 4
  🟢 LOW      : 2
  📋 TOTAL    : 15
```

## 📁 Project Structure

```
cloud-security-posture-checker/
│
├── cloud_security_checker.py   # Main scanner script
├── sample_config.json          # Example with intentional misconfigs
├── secure_config.json          # Example with no issues
└── README.md                   # This file
```

## 💡 Security Concepts Demonstrated

- **Principle of Least Privilege** — IAM users should only have permissions they need
- **Defence in Depth** — Multiple layers of security checks
- **CIS Benchmarks** — Checks are aligned with cloud security best practices
- **MITRE ATT&CK** — Covers Initial Access and Persistence tactics used by attackers

## 🧠 Real-World Relevance

The misconfigurations checked here mirror the root causes of major cloud breaches:
- **Capital One (2019)** — Over-permissive IAM role
- **Facebook (2019)** — Unencrypted user data in storage
- **Twitch (2021)** — Misconfigured server access controls

## 🛠️ Future Improvements

- [ ] Add support for AWS and Azure config formats
- [ ] Export findings to CSV or JSON
- [ ] Add a compliance mode (CIS, NIST, PCI-DSS)
- [ ] Add real GCP API integration using `google-cloud-securitycenter`

## 👤 Author

[Shiva Sai Pashikanti] | [https://www.linkedin.com/in/shiva-sai-pashikanti-480956126/] | [shivasai.pashikanti@gmail.com]
