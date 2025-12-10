# AWS Security Baseline & Guardrails (Terraform + Python)

> Goal: Turn AWS security best practices into **code + guardrails**.

This repo contains:

- A **Terraform** baseline that turns on key AWS security services with reasonable defaults
  - Multi-region **CloudTrail** logging to an encrypted S3 log bucket
  - **S3 encryption** & public access block on the log bucket
  - **AWS Config** with a set of CIS-aligned managed rules (CloudTrail, S3, IAM, MFA)
  - **GuardDuty** detector
  - **Security Hub** with CIS + AWS Foundational Security Best Practices standards enabled
- A small **Python guardrails script** that detects and (optionally) fixes common misconfigurations:
  - Public S3 buckets
  - Overly-permissive IAM customer-managed policies ("*" on "*")

The idea is to show a pipeline **security requirements → architecture → IaC → detection & auto-fix scripts**.

---

## Architecture Overview

High-level design (single-account view):

- **Log & configuration baseline**
  - An encrypted S3 bucket (`security-baseline-logs-<account-id>`) stores:
    - CloudTrail logs (all regions, management events)
    - AWS Config snapshots
  - CloudTrail sends a copy of events to a CloudWatch Logs group for easy searching.
- **Posture management & guardrails**
  - AWS Config recorder monitors all supported resources, including global types.
  - Managed Config rules enforce basic controls:
    - `CLOUD_TRAIL_ENABLED`
    - `S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED`
    - `S3_BUCKET_PUBLIC_READ_PROHIBITED`
    - `S3_BUCKET_PUBLIC_WRITE_PROHIBITED`
    - `IAM_PASSWORD_POLICY`
    - `MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS`
- **Threat detection & benchmarks**
  - GuardDuty detector is enabled for the account.
  - Security Hub is enabled with:
    - CIS AWS Foundations Benchmark
    - AWS Foundational Security Best Practices

---

## Threat Model (Simplified)

- **Account takeover / privilege abuse**
  - CloudTrail + Config + GuardDuty + Security Hub findings for suspicious IAM activity
  - Config rules for password policy and MFA on console access
- **Data exfiltration / exposure via S3**
  - All security logs go to an encrypted, non-public S3 bucket
  - Config rules to flag unencrypted or public S3 buckets
  - Python script to detect and optionally remediate public buckets
- **Misconfigurations / drift**
  - AWS Config continuously evaluates guardrail rules
  - Security Hub aggregates and normalizes findings

---

## Terraform Baseline

### Files

- `terraform/providers.tf` – Terraform + AWS provider versions
- `terraform/variables.tf` – region, CloudTrail name, optional custom log bucket name
- `terraform/main.tf` – main resources (S3 log bucket, CloudTrail, Config, GuardDuty, Security Hub)
- `terraform/outputs.tf` – useful outputs (log bucket name, trail ARN, GuardDuty detector ID)

### Quick Start

```bash
terraform init
terraform plan
terraform apply
```

---

## Python Guardrails Script

Location: `python/guardrails_checker.py`

Features:

- **S3 public bucket detection**
  - Checks bucket ACLs and bucket policies for `AllUsers` / `AuthenticatedUsers` or `"*"` principals
  - With `--remediate-s3` flag, it will:
    - Enable S3 Block Public Access on the bucket
    - Delete existing bucket policy (if any)
- **IAM wildcard policy detection**
  - Scans customer-managed IAM policies
  - Flags policies whose default version has statements granting `Effect: Allow` with `Action: "*"` and `Resource: "*"`

### Install & Run

```bash
cd python
python -m venv .venv
source .venv/bin/activate 
pip install -r requirements.txt

# Configure AWS credentials (aws configure or env vars)

# Detection only
python guardrails_checker.py

# Detect + attempt to remediate public S3 buckets
python guardrails_checker.py --remediate-s3
```
