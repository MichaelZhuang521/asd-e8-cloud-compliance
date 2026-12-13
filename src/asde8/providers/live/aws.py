"""Live AWS provider backed by boto3.

Requires the ``live`` extra (``pip install 'asd-e8-cloud-compliance[live]'``)
and standard AWS credential discovery (env vars, shared credentials file, or
an instance/container role).
"""

from __future__ import annotations

import csv
from typing import List

from ...engine.scanner import ScanError
from ...models import Resource


def load_aws(profile=None, region=None) -> List[Resource]:
    try:
        import boto3
    except ImportError as exc:
        raise ScanError(
            "boto3 is required for live AWS scanning; install with: "
            "pip install 'asd-e8-cloud-compliance[live]'"
        ) from exc

    session = boto3.Session(profile_name=profile, region_name=region)
    resources: List[Resource] = []
    resources.extend(_security_groups(session))
    resources.extend(_s3(session))
    resources.extend(_iam(session))
    resources.extend(_cloudtrail(session))
    resources.extend(_rds(session))
    return resources


def _security_groups(session) -> List[Resource]:
    ec2 = session.client("ec2")
    out: List[Resource] = []
    try:
        groups = ec2.describe_security_groups()["SecurityGroups"]
    except Exception:
        return out
    for sg in groups:
        out.append(
            Resource(
                cloud="aws",
                type="aws_security_group",
                name=sg.get("GroupName", ""),
                address=sg.get("GroupId", ""),
                attributes={
                    "ingress": [_permission(p) for p in sg.get("IpPermissions", [])],
                    "egress": [_permission(p) for p in sg.get("IpPermissionsEgress", [])],
                },
            )
        )
    return out


def _permission(p: dict) -> dict:
    return {
        "protocol": p.get("IpProtocol", "-1"),
        "from_port": p.get("FromPort", 0),
        "to_port": p.get("ToPort", 0),
        "cidr_blocks": [r.get("CidrIp") for r in p.get("IpRanges", [])],
        "ipv6_cidr_blocks": [r.get("CidrIpv6") for r in p.get("Ipv6Ranges", [])],
        "security_groups": [g.get("GroupId") for g in p.get("UserIdGroupPairs", [])],
    }


def _s3(session) -> List[Resource]:
    s3 = session.client("s3")
    out: List[Resource] = []
    try:
        names = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
    except Exception:
        return out
    for name in names:
        attributes: dict = {}
        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            attributes["server_side_encryption_configuration"] = [
                {
                    "rule": {
                        "apply_server_side_encryption_by_default": {
                            "sse_algorithm": (rules[0].get("ApplyServerSideEncryptionByDefault") or {}).get(
                                "SSEAlgorithm"
                            )
                        }
                    }
                }
            ] if rules else []
        except Exception:
            attributes["server_side_encryption_configuration"] = []
        try:
            versioning = s3.get_bucket_versioning(Bucket=name)
            enabled = versioning.get("Status") == "Enabled"
            attributes["versioning"] = [{"enabled": enabled}]
        except Exception:
            attributes["versioning"] = [{"enabled": False}]
        try:
            pab = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            out.append(
                Resource(
                    cloud="aws",
                    type="aws_s3_bucket_public_access_block",
                    name=name,
                    address=name,
                    attributes={
                        "bucket": name,
                        "block_public_acls": pab.get("BlockPublicAcls", False),
                        "block_public_policy": pab.get("BlockPublicPolicy", False),
                        "ignore_public_acls": pab.get("IgnorePublicAcls", False),
                        "restrict_public_buckets": pab.get("RestrictPublicBuckets", False),
                    },
                )
            )
        except Exception:
            pass
        out.append(
            Resource(cloud="aws", type="aws_s3_bucket", name=name, address=name, attributes=attributes)
        )
    return out


def _iam(session) -> List[Resource]:
    iam = session.client("iam")
    out: List[Resource] = []
    try:
        content = iam.get_credential_report()["Content"].decode("utf-8")
    except Exception:
        return out
    for row in csv.DictReader(content.splitlines()):
        user = row.get("user", "")
        mfa = row.get("mfa_active", "false").strip().lower() == "true"
        password = row.get("password_enabled", "false").strip().lower() == "true"
        keys = sum(
            1
            for k in ("access_key_1_active", "access_key_2_active")
            if row.get(k, "false").strip().lower() == "true"
        )
        if user == "<root_account>":
            out.append(
                Resource(
                    cloud="aws",
                    type="aws_iam_root",
                    name="root",
                    address="<root_account>",
                    attributes={"mfa_active": mfa, "access_keys_active": keys},
                )
            )
        else:
            out.append(
                Resource(
                    cloud="aws",
                    type="aws_iam_user",
                    name=user,
                    address=user,
                    attributes={"mfa_active": mfa, "password_enabled": password, "access_keys_active": keys},
                )
            )
    return out


def _cloudtrail(session) -> List[Resource]:
    ct = session.client("cloudtrail")
    out: List[Resource] = []
    try:
        trails = ct.describe_trails().get("trailList", [])
    except Exception:
        return out
    for trail in trails:
        logging = True
        try:
            status = ct.get_trail_status(Name=trail["TrailARN"])
            logging = status.get("IsLogging", False)
        except Exception:
            pass
        out.append(
            Resource(
                cloud="aws",
                type="aws_cloudtrail",
                name=trail.get("Name", ""),
                address=trail.get("TrailARN", ""),
                attributes={
                    "is_multi_region_trail": trail.get("IsMultiRegionTrail", False),
                    "enable_log_file_validation": trail.get("LogFileValidationEnabled", False),
                    "enable_logging": logging,
                },
            )
        )
    return out


def _rds(session) -> List[Resource]:
    rds = session.client("rds")
    out: List[Resource] = []
    try:
        instances = rds.describe_db_instances().get("DBInstances", [])
    except Exception:
        return out
    for db in instances:
        out.append(
            Resource(
                cloud="aws",
                type="aws_db_instance",
                name=db.get("DBInstanceIdentifier", ""),
                address=db.get("DBInstanceArn", ""),
                attributes={
                    "storage_encrypted": db.get("StorageEncrypted", False),
                    "publicly_accessible": db.get("PubliclyAccessible", False),
                },
            )
        )
    return out

