resource "aws_s3_bucket" "records" {
  #checkov:skip=CKV_AWS_18:Server access logging needs additional log storage outside the one-bucket no-spend design.
  #checkov:skip=CKV_AWS_144:Cross-region replication adds storage cost and is barred by the single-region scope.
  #checkov:skip=CKV_AWS_145:Customer-managed KMS keys are prohibited; SSE-S3 is configured below.
  #checkov:skip=CKV2_AWS_62:No additional S3 notifications or paid consumers; detection is through EventBridge.
  bucket        = "blackbox-records-${local.account}-${var.aws_region}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "records" {
  bucket                  = aws_s3_bucket.records.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "records" {
  bucket = aws_s3_bucket.records.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "records" {
  bucket = aws_s3_bucket.records.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "records" {
  bucket = aws_s3_bucket.records.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "records" {
  bucket = aws_s3_bucket.records.id
  rule {
    id     = "short-retention"
    status = "Enabled"
    filter {}
    expiration {
      days = 7
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
  depends_on = [aws_s3_bucket_versioning.records]
}

resource "aws_s3_bucket_policy" "records" {
  bucket = aws_s3_bucket.records.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.records.arn, "${aws_s3_bucket.records.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "CloudTrailCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.records.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.records.arn}/AWSLogs/${local.account}/*"
        Condition = { StringEquals = {
          "aws:SourceArn" = local.trail_arn
          "s3:x-amz-acl"  = "bucket-owner-full-control"
        } }
      }
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.records, aws_s3_bucket_ownership_controls.records]
}

resource "aws_cloudtrail" "management" {
  #checkov:skip=CKV_AWS_35:Customer-managed KMS keys are prohibited; the destination uses SSE-S3.
  #checkov:skip=CKV_AWS_252:SNS delivery notifications are prohibited.
  #checkov:skip=CKV2_AWS_10:CloudWatch delivery adds ingestion cost; the trail delivers to S3 instead.
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.records.id
  enable_logging                = true
  enable_log_file_validation    = true
  include_global_service_events = true
  is_multi_region_trail         = true
  is_organization_trail         = false

  event_selector {
    read_write_type           = "WriteOnly"
    include_management_events = true
  }
  depends_on = [aws_s3_bucket_policy.records, aws_s3_bucket_lifecycle_configuration.records, aws_s3_bucket_server_side_encryption_configuration.records]
}
