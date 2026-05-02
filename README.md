# Lab 8: Cloud Security Posture Assessment

A Python tool that evaluates AWS cloud infrastructure against CIS AWS Foundations Benchmark v1.4 and maps findings to the NIST Cybersecurity Framework, generating a professional 12-page PDF report with prioritized remediation guidance.

## Problem This Solves

Cloud misconfigurations are the leading cause of data breaches. Manual AWS security reviews are inconsistent and time-consuming. This tool automates posture assessment across IAM, S3, EC2, CloudTrail, and AWS Config -- producing a risk-scored, audit-ready report that maps every finding to CIS benchmark controls and NIST CSF functions, giving security teams a clear remediation roadmap.

## Features

- Covers 5 AWS service domains: IAM, S3, EC2, CloudTrail, AWS Config
- 23 structured findings with CIS benchmark references and CLI remediation commands
- Risk scoring: Critical=4, High=3, Medium=2, Low=1 with weighted overall posture score
- Demo mode (no AWS credentials required) using `sample_findings.json`
- Live mode with boto3 for real AWS account assessment
- Generates a 12-page `Cloud_Security_Posture_Assessment.pdf`:
  - Cover page with risk rating badge
  - Executive summary with risk distribution chart
  - Per-service findings tables
  - Critical and High finding detail cards with remediation CLI commands
  - NIST CSF function mapping
  - Prioritized 30/60/90-day remediation roadmap

## Screenshots of Actual Output

![Page 1 - Cover](screenshots/1.png)
![Page 2 - Executive Summary](screenshots/2.png)
![Page 3 - IAM Findings](screenshots/3.png)
![Page 4 - S3 Findings](screenshots/4.png)
![Page 5 - EC2 Findings](screenshots/5.png)
![Page 6 - CloudTrail Findings](screenshots/6.png)
![Page 7 - Critical Finding Details](screenshots/7.png)
![Page 8 - High Finding Details](screenshots/8.png)
![Page 9 - NIST CSF Mapping](screenshots/9.png)
![Page 10 - Remediation Roadmap](screenshots/10.png)
![Page 11 - Risk Summary](screenshots/11.png)
![Page 12 - Appendix](screenshots/12.png)

## Requirements

```
pip install reportlab boto3
```

## Usage

**Demo mode (no AWS credentials needed):**
```bash
python3 cloud_security_assessment.py
```

**Live AWS assessment:**
```bash
AWS_PROFILE=your-profile python3 cloud_security_assessment.py --live
```

## Sample Output

```
CLOUD SECURITY POSTURE ASSESSMENT
===================================
Mode: Demo (sample_findings.json)
Loading 23 findings across 5 services...

ASSESSMENT COMPLETE
Overall Posture: HIGH RISK (74/100)
Critical: 7 findings
High: 8 findings
Medium: 8 findings

Report saved: Cloud_Security_Posture_Assessment.pdf
```

## Frameworks Mapped

| Framework | Coverage |
|---|---|
| CIS AWS Foundations Benchmark v1.4 | IAM, S3, EC2, CloudTrail, Config controls |
| NIST CSF v1.1 | Identify, Protect, Detect, Respond, Recover |
| AWS Security Hub | Finding severity alignment |
