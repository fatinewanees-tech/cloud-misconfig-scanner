resource "aws_iam_policy" "deploy" {
  name = "deploy-app-only"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:PutObject", "s3:GetObject"]
      Resource = "${aws_s3_bucket.customer_uploads.arn}/*"
    }]
  })
}

resource "aws_cloudtrail" "main" {
  name                       = "main-trail"
  s3_bucket_name             = aws_s3_bucket.customer_uploads.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_kms_key" "app" {
  description         = "App encryption key"
  enable_key_rotation = true
}
