import argparse
from typing import List, Dict, Any
import boto3
from botocore.exceptions import ClientError

def is_s3_bucket_public(s3_client, bucket: str) -> bool:
    """Heuristic to check if an S3 bucket is public via ACL or bucket policy."""
    try:
        acl = s3_client.get_bucket_acl(Bucket=bucket)
        for grant in acl.get("Grants", []):
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI", "")
            if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                return True
    except ClientError as e:
        print(f"[WARN] Could not get ACL for bucket {bucket}: {e}")
    try:
        policy_resp = s3_client.get_bucket_policy(Bucket=bucket)
        policy_str = policy_resp.get("Policy", "{}")
    except ClientError as e:
        if e.response["Error"].get("Code") == "NoSuchBucketPolicy":
            policy_str = "{}"
        else:
            print(f"[WARN] Could not get policy for bucket {bucket}: {e}")
            policy_str = "{}"
    import json
    try:
        policy_doc = json.loads(policy_str)
    except Exception:
        policy_doc = {}

    for stmt in policy_doc.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        if principal == "*" or principal == {"AWS": "*"}:
            return True
    return False

def remediate_s3_bucket(s3_client, bucket: str) -> None:
    """Apply a conservative remediation: enable Block Public Access and delete bucket policy.
    This is intentionally opinionated and should be tested on non-prod first.
    """
    print(f"[ACTION] Applying S3 guardrails to bucket: {bucket}")
    try:
        s3_client.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        print(f"  - Block Public Access enabled.")
    except ClientError as e:
        print(f"  [WARN] Failed to set Block Public Access on {bucket}: {e}")

    try:
        s3_client.delete_bucket_policy(Bucket=bucket)
        print("  - Existing bucket policy deleted (if any).")
    except ClientError as e:
        if e.response["Error"].get("Code") == "NoSuchBucketPolicy":
            print("  - No bucket policy to delete.")
        else:
            print(f"  [WARN] Failed to delete bucket policy on {bucket}: {e}")

def check_s3_public_buckets(remediate: bool = False) -> None:
    s3 = boto3.client("s3")
    resp = s3.list_buckets()
    buckets = [b["Name"] for b in resp.get("Buckets", [])]
    print("[S3] Checking buckets for public access...")
    public_buckets: List[str] = []
    for bucket in buckets:
        if is_s3_bucket_public(s3, bucket):
            print(f"  [FINDING] Bucket {bucket} appears to be PUBLIC")
            public_buckets.append(bucket)
            if remediate:
                remediate_s3_bucket(s3, bucket)
    if not public_buckets:
        print("  [OK] No public buckets detected based on current checks.")

def check_iam_wildcard_policies() -> None:
    iam = boto3.client("iam")
    paginator = iam.get_paginator("list_policies")
    print("[IAM] Checking customer-managed policies for wildcard *:* permissions...")
    import json
    for page in paginator.paginate(Scope="Local"):
        for policy in page.get("Policies", []):
            arn = policy["Arn"]
            name = policy["PolicyName"]
            try:
                versions = iam.list_policy_versions(PolicyArn=arn)["Versions"]
                default_version = next(v for v in versions if v["IsDefaultVersion"])
                doc = iam.get_policy_version(
                    PolicyArn=arn, VersionId=default_version["VersionId"]
                )["PolicyVersion"]["Document"]
            except ClientError as e:
                print(f"  [WARN] Could not get policy document for {name}: {e}")
                continue
            statements = doc.get("Statement", [])
            if not isinstance(statements, list):
                statements = [statements]
            risky = False
            for stmt in statements:
                if stmt.get("Effect") != "Allow":
                    continue
                actions = stmt.get("Action", [])
                resources = stmt.get("Resource", [])
                if actions == "*" or (isinstance(actions, list) and "*" in actions):
                    if resources == "*" or (isinstance(resources, list) and "*" in resources):
                        risky = True
                        break
            if risky:
                print(f"  [FINDING] Policy {name} ({arn}) grants * on * (overly permissive)")
    print("[IAM] Check complete. Consider narrowing these policies or moving to least-privilege.")

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AWS security guardrails checker (S3 public buckets, IAM wildcard policies)",
    )
    parser.add_argument(
        "--remediate-s3",
        action="store_true",
        help="If set, will attempt to remediate public S3 buckets by enabling Block Public Access and deleting bucket policies.",
    )
    return parser.parse_args()

def main() -> None:
    args = parse_args()
    check_s3_public_buckets(remediate=args.remediate_s3)
    check_iam_wildcard_policies()

if __name__ == "__main__":
    main()