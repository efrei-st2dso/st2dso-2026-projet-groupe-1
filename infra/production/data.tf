########################################################################
# Data layer of the production stack.
# Defines the private, encrypted S3 bucket for case documents (protected
# against destruction) and the DynamoDB table indexing cases by owner and
# by purge date.
########################################################################

# Bucket storing case documents, protected against deletion.
resource "aws_s3_bucket" "documents" {
  bucket        = local.documents
  force_destroy = false
  lifecycle {
    prevent_destroy = true
  }
}

# Blocks every form of public access on the documents bucket.
resource "aws_s3_bucket_public_access_block" "documents" {
  bucket                  = aws_s3_bucket.documents.bucket
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# Disables ACLs so the bucket owner owns every object.
resource "aws_s3_bucket_ownership_controls" "documents" {
  bucket = aws_s3_bucket.documents.bucket
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Encrypts documents at rest with AES256.
resource "aws_s3_bucket_server_side_encryption_configuration" "documents" {
  bucket = aws_s3_bucket.documents.bucket
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Denies any access to the documents bucket that is not over TLS.
resource "aws_s3_bucket_policy" "documents" {
  bucket = aws_s3_bucket.documents.bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = "s3:*",
      Resource  = [local.docs_arn, "${local.docs_arn}/*"],
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.documents]
}

# Cases table with owner and purge-date indexes, point-in-time recovery and deletion protection.
resource "aws_dynamodb_table" "cases" {
  name                        = "portelune-cases"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "case_id"
  deletion_protection_enabled = true
  attribute {
    name = "case_id"
    type = "S"
  }
  attribute {
    name = "owner"
    type = "S"
  }
  attribute {
    name = "purge_partition"
    type = "S"
  }
  attribute {
    name = "purge_at"
    type = "N"
  }
  global_secondary_index {
    name            = "by-owner"
    hash_key        = "owner"
    projection_type = "ALL"
  }
  global_secondary_index {
    name            = "by-purge"
    hash_key        = "purge_partition"
    range_key       = "purge_at"
    projection_type = "KEYS_ONLY"
  }
  point_in_time_recovery {
    enabled = true
  }
}
