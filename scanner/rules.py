"""Security rules. Each rule looks at the parsed resources and yields Findings.

CIS references are to the CIS Amazon Web Services Foundations Benchmark v3.0.0 where a
matching control exists; others are marked as AWS best practice.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .parser import Resource

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
RISKY_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}


@dataclass
class Finding:
    rule: str
    severity: str
    resource: str
    file: str
    line: int
    message: str
    fix: str
    reference: str

    def as_dict(self):
        return self.__dict__.copy()


RULES = []


def rule(rule_id, severity, reference, fix):
    def wrap(fn):
        fn.meta = dict(rule=rule_id, severity=severity, reference=reference, fix=fix)
        RULES.append(fn)
        return fn
    return wrap


def _by_type(resources, rtype):
    return [r for r in resources if r.type == rtype]


def _refs(resources, rtype, bucket_name):
    """Resources of rtype whose `bucket` points at aws_s3_bucket.<bucket_name>."""
    return [r for r in _by_type(resources, rtype) if f"aws_s3_bucket.{bucket_name}." in str(r.attrs.get("bucket", ""))]


def _blocks(value):
    """HCL nested blocks come back as a dict or a list of dicts."""
    if isinstance(value, dict):
        return [value]
    return [v for v in (value or []) if isinstance(v, dict)]


def _falsy(v):
    return v is False or v == "false"


# ---------------- S3 ----------------
@rule("S3_PUBLIC_ACL", "critical", "CIS 2.1.4",
      'Remove the public ACL (use acl = "private") and keep data private by default.')
def s3_public_acl(resources):
    for b in _by_type(resources, "aws_s3_bucket") + _by_type(resources, "aws_s3_bucket_acl"):
        acl = b.attrs.get("acl", "")
        if acl in ("public-read", "public-read-write", "authenticated-read"):
            yield b, f'Bucket ACL is "{acl}", so anyone on the internet can read{" and write" if "write" in acl else ""} its objects.'


@rule("S3_NO_PUBLIC_ACCESS_BLOCK", "high", "CIS 2.1.4",
      "Add an aws_s3_bucket_public_access_block with all four settings set to true.")
def s3_public_access_block(resources):
    settings = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
    for b in _by_type(resources, "aws_s3_bucket"):
        blocks = _refs(resources, "aws_s3_bucket_public_access_block", b.name)
        if not blocks:
            yield b, "No public access block, so a future ACL or bucket policy mistake could expose it."
            continue
        off = [s for s in settings if blocks[0].attrs.get(s) is not True]
        if off:
            yield blocks[0], f"Public access block leaves {', '.join(off)} disabled."


@rule("S3_NO_ENCRYPTION", "medium", "AWS best practice (S3 default encryption)",
      "Add aws_s3_bucket_server_side_encryption_configuration using aws:kms (or AES256).")
def s3_encryption(resources):
    for b in _by_type(resources, "aws_s3_bucket"):
        inline = b.attrs.get("server_side_encryption_configuration")
        if not inline and not _refs(resources, "aws_s3_bucket_server_side_encryption_configuration", b.name):
            yield b, "No server-side encryption configuration is defined in code."


@rule("S3_NO_VERSIONING", "low", "AWS best practice (ransomware / accidental delete recovery)",
      'Add aws_s3_bucket_versioning with status = "Enabled".')
def s3_versioning(resources):
    for b in _by_type(resources, "aws_s3_bucket"):
        v = _refs(resources, "aws_s3_bucket_versioning", b.name)
        status = ""
        if v:
            cfg = _blocks(v[0].attrs.get("versioning_configuration"))
            status = cfg[0].get("status", "") if cfg else ""
        if status != "Enabled":
            yield b, "Versioning is not enabled, so deleted or overwritten objects can't be recovered."


# ---------------- Network ----------------
def _ingress_rules(resources):
    for sg in _by_type(resources, "aws_security_group"):
        for ing in _blocks(sg.attrs.get("ingress")):
            yield sg, ing
    for r in _by_type(resources, "aws_security_group_rule"):
        if r.attrs.get("type") == "ingress":
            yield r, r.attrs
    for r in _by_type(resources, "aws_vpc_security_group_ingress_rule"):
        yield r, {"from_port": r.attrs.get("from_port"), "to_port": r.attrs.get("to_port"),
                  "cidr_blocks": [r.attrs.get("cidr_ipv4"), r.attrs.get("cidr_ipv6")], "protocol": r.attrs.get("ip_protocol")}


def _ports(ing):
    try:
        lo, hi = int(ing.get("from_port", 0)), int(ing.get("to_port", 0))
    except (TypeError, ValueError):
        return 0, 65535
    if str(ing.get("protocol", "")) == "-1":
        return 0, 65535
    return lo, hi


def _open(ing):
    cidrs = list(ing.get("cidr_blocks") or []) + list(ing.get("ipv6_cidr_blocks") or [])
    return any(c in OPEN_CIDRS for c in cidrs)


@rule("SG_ADMIN_PORT_OPEN", "critical", "CIS 5.2 / 5.3",
      "Restrict SSH/RDP to your office or VPN IP range, or remove it and use AWS Systems Manager Session Manager.")
def sg_admin_ports(resources):
    for r, ing in _ingress_rules(resources):
        if not _open(ing):
            continue
        lo, hi = _ports(ing)
        for port, name in ADMIN_PORTS.items():
            if lo <= port <= hi and (hi - lo) < 1000:
                yield r, f"{name} (port {port}) is open to the whole internet."


@rule("SG_ALL_PORTS_OPEN", "critical", "CIS 5.2",
      "Open only the specific ports the application needs, to the narrowest source range possible.")
def sg_all_ports(resources):
    for r, ing in _ingress_rules(resources):
        lo, hi = _ports(ing)
        if _open(ing) and hi - lo >= 1000:
            yield r, f"Ports {lo}-{hi} are open to the whole internet."


@rule("SG_DATABASE_PORT_OPEN", "high", "AWS best practice (keep databases private)",
      "Only allow database ports from the application's security group, never from 0.0.0.0/0.")
def sg_db_ports(resources):
    for r, ing in _ingress_rules(resources):
        lo, hi = _ports(ing)
        if _open(ing) and hi - lo < 1000:
            for port, name in RISKY_PORTS.items():
                if lo <= port <= hi:
                    yield r, f"{name} (port {port}) is reachable from the whole internet."


# ---------------- Databases and disks ----------------
@rule("RDS_PUBLIC", "high", "CIS 2.3.3",
      "Set publicly_accessible = false and reach the database from inside the VPC.")
def rds_public(resources):
    for r in _by_type(resources, "aws_db_instance") + _by_type(resources, "aws_rds_cluster_instance"):
        if r.attrs.get("publicly_accessible") is True:
            yield r, "The database has a public IP address."


@rule("RDS_UNENCRYPTED", "high", "CIS 2.3.1",
      "Set storage_encrypted = true (this needs a new instance, so plan a migration).")
def rds_encryption(resources):
    for r in _by_type(resources, "aws_db_instance") + _by_type(resources, "aws_rds_cluster"):
        if r.attrs.get("storage_encrypted") is not True:
            yield r, "Database storage is not encrypted at rest."


@rule("EBS_UNENCRYPTED", "medium", "CIS 2.2.1",
      "Set encrypted = true, and turn on aws_ebs_encryption_by_default for the account.")
def ebs_encryption(resources):
    for r in _by_type(resources, "aws_ebs_volume"):
        if r.attrs.get("encrypted") is not True:
            yield r, "EBS volume is not encrypted."
    for r in _by_type(resources, "aws_instance"):
        for disk in _blocks(r.attrs.get("root_block_device")) + _blocks(r.attrs.get("ebs_block_device")):
            if disk.get("encrypted") is not True:
                yield r, "An instance disk is not encrypted."
                break


# ---------------- Identity and secrets ----------------
_WILDCARD = re.compile(r'"?Action"?\s*[:=]\s*(?:\[\s*)?"\*"', re.I)
_WILDRES = re.compile(r'"?Resource"?\s*[:=]\s*(?:\[\s*)?"\*"', re.I)


@rule("IAM_ADMIN_WILDCARD", "critical", "CIS 1.16",
      "Grant only the actions and resources each role needs (least privilege) instead of *:*.")
def iam_wildcard(resources):
    for r in resources:
        if r.type in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
            p = str(r.attrs.get("policy", ""))
            if _WILDCARD.search(p) and _WILDRES.search(p):
                yield r, 'Policy allows every action ("*") on every resource ("*"): full admin rights.'


_SECRET_KEYS = ("password", "secret", "secret_key", "access_key", "token", "master_password", "api_key")


@rule("HARDCODED_SECRET", "high", "AWS best practice (use Secrets Manager)",
      "Move the value to AWS Secrets Manager or a sensitive Terraform variable. Never commit secrets to Git.")
def hardcoded_secrets(resources):
    for r in resources:
        for k, v in r.attrs.items():
            if any(k == s or k.endswith("_" + s) for s in _SECRET_KEYS) and isinstance(v, str) and v and not v.startswith("${"):
                yield r, f'"{k}" is written in plain text in the code.'


# ---------------- Logging and keys ----------------
@rule("CLOUDTRAIL_SINGLE_REGION", "medium", "CIS 3.1",
      "Set is_multi_region_trail = true so activity in every region is logged.")
def cloudtrail_multi(resources):
    for r in _by_type(resources, "aws_cloudtrail"):
        if r.attrs.get("is_multi_region_trail") is not True:
            yield r, "CloudTrail only records one region, so attackers can work unseen in others."


@rule("CLOUDTRAIL_NO_VALIDATION", "low", "CIS 3.2",
      "Set enable_log_file_validation = true so tampering with logs can be detected.")
def cloudtrail_validation(resources):
    for r in _by_type(resources, "aws_cloudtrail"):
        if r.attrs.get("enable_log_file_validation") is not True:
            yield r, "Log file validation is off."


@rule("KMS_NO_ROTATION", "low", "AWS best practice (CIS key rotation control)",
      "Set enable_key_rotation = true.")
def kms_rotation(resources):
    for r in _by_type(resources, "aws_kms_key"):
        if r.attrs.get("enable_key_rotation") is not True:
            yield r, "Automatic yearly key rotation is off."


def scan(resources: list[Resource]) -> list[Finding]:
    findings = []
    for fn in RULES:
        for res, msg in fn(resources):
            findings.append(Finding(message=msg, resource=res.address, file=res.file, line=res.line, **fn.meta))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
