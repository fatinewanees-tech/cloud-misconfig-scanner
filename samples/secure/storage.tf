# The same setup with each issue fixed.

resource "aws_s3_bucket" "customer_uploads" {
  bucket = "acme-customer-uploads"
}

resource "aws_s3_bucket_public_access_block" "customer_uploads" {
  bucket                  = aws_s3_bucket.customer_uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "customer_uploads" {
  bucket = aws_s3_bucket.customer_uploads.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.app.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "customer_uploads" {
  bucket = aws_s3_bucket.customer_uploads.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "ca-central-1a"
  size              = 100
  encrypted         = true
}
