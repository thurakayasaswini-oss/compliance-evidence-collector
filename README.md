# Compliance Evidence Collector (PowerShell)

A read-only PowerShell script that captures point-in-time technical evidence from a Windows endpoint or server and packages it for **ISO 27001:2022** / **Cyber Essentials** audit readiness — with a SHA256 manifest for evidence integrity.

## What it collects (mapped to ISO 27001:2022 Annex A)
| Evidence file | Control |
|---|---|
| `local_users.csv`, `local_administrators.csv` | A.5.15 Access control · A.8.2 Privileged access rights |
| `password_policy.txt` | A.8.5 Secure authentication |
| `installed_updates.csv` | A.8.8 Management of technical vulnerabilities |
| `defender_status.csv` | A.8.7 Protection against malware |
| `firewall_profiles.csv`, `listening_ports.csv` | A.8.20 Network security |
| `bitlocker_status.csv` | A.8.24 Use of cryptography |
| `event_log_state.csv` | A.8.15 Logging |
| `installed_software.csv` | A.8.19 Installation of software |
| `_manifest_sha256.csv` | Evidence integrity / chain of custody |

## Usage
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\collect-evidence.ps1
```
Run as Administrator for complete results. Output lands in `Evidence_<HOSTNAME>_<timestamp>\`.

## Why it matters
Auditors want *repeatable, dated, tamper-evident* evidence — not screenshots taken the night before. Scheduling this collector turns audit prep from an annual scramble into business as usual. Scripted evidence collection like this is part of how I cut manual compliance-reporting effort by ~30% in an enterprise GRC programme.

---
*Yasaswini Thuraka — Cyber Security Compliance & GRC Consultant (CISM)*
*[LinkedIn](https://www.linkedin.com/in/yasaswini-thuraka-9779bb388/) · [Portfolio](https://thurakayasaswini-oss.github.io)*
