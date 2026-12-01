# ABOUTME: A DynamoDB table on the app key (CKV_AWS_119) with point-in-time recovery (CKV_AWS_28),
# ABOUTME: billed on demand so an idle table costs its storage only (standards/12).

resource "aws_dynamodb_table" "this" {
  name         = var.name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = var.hash_key
  range_key    = var.range_key

  dynamic "attribute" {
    for_each = var.attributes
    content {
      name = attribute.key
      type = attribute.value
    }
  }

  dynamic "ttl" {
    for_each = var.ttl_attribute == null ? [] : [1]
    content {
      attribute_name = var.ttl_attribute
      enabled        = true
    }
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = var.kms_key_arn
  }

  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = var.deletion_protection

  # psd:backup only (standards/08 "Backups"); every other tag comes from the caller's default_tags.
  tags = var.tags

  # standards/08 "prevent_destroy": a literal in every environment, since a lifecycle block can't
  # read a variable. Removing a dev table on purpose means `terraform state rm` first.
  lifecycle {
    prevent_destroy = true
  }
}
