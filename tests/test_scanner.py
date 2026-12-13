from collections import Counter
from pathlib import Path

import pytest

from scanner.__main__ import main
from scanner.parser import load_path, normalize
from scanner.report import score
from scanner.rules import RULES, scan
from scanner.parser import Resource

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def tf(tmp_path, text):
    p = tmp_path / "main.tf"
    p.write_text(text)
    return scan(load_path(p))


def rules_hit(findings):
    return {f.rule for f in findings}


def test_normalize_strips_hcl_quotes():
    assert normalize({'"aws_s3_bucket"': {'"x"': {"acl": '"private"', "__is_block__": True}}}) == \
        {"aws_s3_bucket": {"x": {"acl": "private"}}}


def test_insecure_sample_counts():
    findings = scan(load_path(SAMPLES / "insecure"))
    assert Counter(f.severity for f in findings) == {"critical": 4, "high": 6, "medium": 5, "low": 4}


def test_insecure_sample_triggers_every_rule():
    findings = scan(load_path(SAMPLES / "insecure"))
    assert rules_hit(findings) == {fn.meta["rule"] for fn in RULES}


def test_secure_sample_is_clean():
    assert scan(load_path(SAMPLES / "secure")) == []


def test_public_acl(tmp_path):
    assert "S3_PUBLIC_ACL" in rules_hit(tf(tmp_path, 'resource "aws_s3_bucket" "b" {\n acl = "public-read-write"\n}'))
    assert "S3_PUBLIC_ACL" not in rules_hit(tf(tmp_path, 'resource "aws_s3_bucket" "b" {\n acl = "private"\n}'))


def test_ssh_open_vs_restricted(tmp_path):
    open_sg = 'resource "aws_security_group" "s" {\n ingress {\n from_port = 22\n to_port = 22\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"]\n }\n}'
    closed = open_sg.replace("0.0.0.0/0", "10.0.0.0/8")
    assert "SG_ADMIN_PORT_OPEN" in rules_hit(tf(tmp_path, open_sg))
    assert rules_hit(tf(tmp_path, closed)) == set()


def test_rdp_over_ipv6(tmp_path):
    t = 'resource "aws_security_group" "s" {\n ingress {\n from_port = 3389\n to_port = 3389\n protocol = "tcp"\n ipv6_cidr_blocks = ["::/0"]\n }\n}'
    assert any("RDP" in f.message for f in tf(tmp_path, t))


def test_https_open_is_fine(tmp_path):
    t = 'resource "aws_security_group" "s" {\n ingress {\n from_port = 443\n to_port = 443\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"]\n }\n}'
    assert tf(tmp_path, t) == []


def test_secret_from_variable_is_not_flagged(tmp_path):
    t = 'resource "aws_db_instance" "d" {\n password = var.pw\n storage_encrypted = true\n}'
    assert "HARDCODED_SECRET" not in rules_hit(tf(tmp_path, t))


def test_iam_least_privilege_not_flagged(tmp_path):
    t = 'resource "aws_iam_policy" "p" {\n policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "*" }] })\n}'
    assert "IAM_ADMIN_WILDCARD" not in rules_hit(tf(tmp_path, t))


def test_score():
    assert score([]) == (100, "A")
    findings = scan(load_path(SAMPLES / "insecure"))
    assert score(findings)[1] == "F"


def test_cli_exit_codes(tmp_path):
    assert main([str(SAMPLES / "insecure"), "--html", str(tmp_path / "r.html")]) == 1
    assert "Cloud misconfiguration report" in (tmp_path / "r.html").read_text()
    assert main([str(SAMPLES / "secure")]) == 0


def test_missing_folder(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_path(tmp_path)
