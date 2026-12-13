# A startup's first AWS setup, written in a hurry. Every resource here has a common mistake.

resource "aws_s3_bucket" "customer_uploads" {
  bucket = "acme-customer-uploads"
  acl    = "public-read"
}

resource "aws_s3_bucket" "app_logs" {
  bucket = "acme-app-logs"
}

resource "aws_s3_bucket_public_access_block" "app_logs" {
  bucket                  = aws_s3_bucket.app_logs.id
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = false
}

resource "aws_s3_bucket_versioning" "app_logs" {
  bucket = aws_s3_bucket.app_logs.id
  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "ca-central-1a"
  size              = 100
}
