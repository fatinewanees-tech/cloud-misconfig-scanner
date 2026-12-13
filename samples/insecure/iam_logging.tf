resource "aws_iam_policy" "deploy" {
  name = "deploy-everything"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_cloudtrail" "main" {
  name           = "main-trail"
  s3_bucket_name = aws_s3_bucket.app_logs.id
}

resource "aws_kms_key" "app" {
  description = "App encryption key"
}
