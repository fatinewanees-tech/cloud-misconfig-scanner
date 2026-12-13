# Cloud Misconfiguration Scanner

[![tests](https://github.com/fatinewanees-tech/cloud-misconfig-scanner/actions/workflows/scan.yml/badge.svg)](https://github.com/fatinewanees-tech/cloud-misconfig-scanner/actions/workflows/scan.yml)

A Python tool that reads **AWS Terraform** code and flags the security mistakes behind most real cloud breaches *before* anything is deployed: public S3 buckets, SSH open to the internet, unencrypted databases, admin-everything IAM policies, secrets committed to Git, and weak logging. Each finding comes with a severity, a plain-English fix, and the matching **CIS AWS Foundations Benchmark** control. Results come as a terminal report, JSON, or an HTML report with a 0–100 security score.

No AWS account is needed. It only reads `.tf` files.

![HTML report](docs/report.png)

## Try it

**Windows:** double-click `run.bat`. It installs the one dependency, scans the insecure sample and opens the HTML report.

Or in a terminal in the project folder (`python3` on macOS/Linux):

```
py -m pip install -r requirements.txt
py -m scanner samples/insecure --html report.html
py -m scanner samples/secure
```

To scan your own Terraform: `py -m scanner path\to\terraform-folder`.

## Samples

| Folder | What it is | Result |
| --- | --- | --- |
| `samples/insecure/` | A rushed startup AWS setup: 13 resources (S3, security groups, EC2, RDS, IAM, CloudTrail, KMS) | **19 findings**: 4 critical, 6 high, 5 medium, 4 low. Score 0/100, grade F |
| `samples/secure/` | The same infrastructure with every issue fixed | **0 findings**, score 100/100, grade A |

Comparing the two folders file by file is a quick way to see what each fix looks like in real Terraform.

## Rules (15)

| Rule | Severity | Catches | Reference |
| --- | --- | --- | --- |
| `S3_PUBLIC_ACL` | Critical | Bucket ACL `public-read` / `public-read-write` | CIS 2.1.4 |
| `S3_NO_PUBLIC_ACCESS_BLOCK` | High | Missing or partial S3 public access block | CIS 2.1.4 |
| `S3_NO_ENCRYPTION` | Medium | Bucket with no server-side encryption config | AWS best practice |
| `S3_NO_VERSIONING` | Low | Versioning off (no recovery from deletes or ransomware) | AWS best practice |
| `SG_ADMIN_PORT_OPEN` | Critical | SSH (22) or RDP (3389) open to `0.0.0.0/0` or `::/0` | CIS 5.2 / 5.3 |
| `SG_ALL_PORTS_OPEN` | Critical | All or huge port ranges open to the internet | CIS 5.2 |
| `SG_DATABASE_PORT_OPEN` | High | MySQL, PostgreSQL, SQL Server, MongoDB, Redis, Elasticsearch open to the internet | AWS best practice |
| `RDS_PUBLIC` | High | `publicly_accessible = true` | CIS 2.3.3 |
| `RDS_UNENCRYPTED` | High | Database storage not encrypted | CIS 2.3.1 |
| `EBS_UNENCRYPTED` | Medium | Unencrypted EBS volumes and instance disks | CIS 2.2.1 |
| `IAM_ADMIN_WILDCARD` | Critical | Policies allowing `Action "*"` on `Resource "*"` | CIS 1.16 |
| `HARDCODED_SECRET` | High | Passwords, keys and tokens written in plain text | AWS best practice |
| `CLOUDTRAIL_SINGLE_REGION` | Medium | CloudTrail not logging every region | CIS 3.1 |
| `CLOUDTRAIL_NO_VALIDATION` | Low | Log file validation off | CIS 3.2 |
| `KMS_NO_ROTATION` | Low | KMS key rotation off | AWS best practice |

CIS numbers follow the CIS AWS Foundations Benchmark v3.0.0. Other versions number some controls differently.

**Security score:** starts at 100 and loses 25 points per critical, 10 per high, 4 per medium and 1 per low finding.

## Use it as a CI gate

`--fail-on <severity>` makes the command exit with code 1 when a finding is that severe or worse, so a pipeline can block risky infrastructure changes. This repo's own GitHub Actions workflow does that: it runs the tests on Python 3.10–3.14 (Linux and Windows) and then requires `samples/secure` to pass with `--fail-on high`.

```
py -m scanner infra/ --fail-on high
```

## How it works

```
scanner/parser.py   .tf files -> Resource objects (python-hcl2, plus normalizing its quoted output)
scanner/rules.py    15 rules, each a small function registered with @rule(...)
scanner/report.py   terminal, JSON and HTML output, security score
scanner/__main__.py command line
tests/              13 pytest tests (each rule's true and false positives, both samples, CLI exit codes)
```

Some rules work across resources. A bucket only counts as protected if an `aws_s3_bucket_public_access_block` or encryption resource elsewhere points at it, which is how modern Terraform (AWS provider v4+) splits up S3 settings.

## Limitations

- Reads code only, not a live AWS account, so it can't see changes made by hand in the console. Scanning a live account with boto3 would be the next step.
- Values that come from variables or modules aren't resolved. For example, `cidr_blocks = [var.cidr]` is assumed safe.
- AWS only, with 15 rules. Tools like Checkov or tfsec cover hundreds of rules across clouds. This project shows how such a tool works inside.
