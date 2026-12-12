# Archives, scan results and change contents. Everything expires after one
# day; nothing here is the record of anything.
resource "aws_s3_bucket" "scan" {
  bucket        = "autopilot-scan-${var.env}-${data.aws_caller_identity.me.account_id}"
  force_destroy = !var.deletion_protection
}

resource "aws_s3_bucket_public_access_block" "scan" {
  bucket                  = aws_s3_bucket.scan.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "scan" {
  bucket = aws_s3_bucket.scan.id
  rule { object_ownership = "BucketOwnerEnforced" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "scan" {
  bucket = aws_s3_bucket.scan.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "scan" {
  bucket = aws_s3_bucket.scan.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration { days = 1 }
    abort_incomplete_multipart_upload { days_after_initiation = 1 }
  }
}

resource "aws_s3_bucket_policy" "scan" {
  bucket = aws_s3_bucket.scan.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "TLSOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.scan.arn, "${aws_s3_bucket.scan.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        # Objects are read and written with the worker's credentials,
        # directly or through the presigned links it hands the sandbox;
        # nobody else's.
        Sid       = "WorkerOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:GetObject", "s3:PutObject"]
        Resource  = "${aws_s3_bucket.scan.arn}/*"
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = aws_iam_role.worker.arn } }
      },
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.scan]
}
