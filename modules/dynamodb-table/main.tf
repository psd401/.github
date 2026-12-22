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

  # Each index's keys go in key_schema blocks; the provider marks the index's hash_key and range_key
  # arguments deprecated in favor of key_schema (hashicorp/aws dynamodb_table docs, 6.68.0).
  dynamic "global_secondary_index" {
    for_each = var.global_secondary_indexes
    content {
      name               = global_secondary_index.value.name
      projection_type    = global_secondary_index.value.projection_type
      non_key_attributes = global_secondary_index.value.non_key_attributes

      key_schema {
        attribute_name = global_secondary_index.value.hash_key
        key_type       = "HASH"
      }

      dynamic "key_schema" {
        for_each = global_secondary_index.value.range_key == null ? [] : [global_secondary_index.value.range_key]
        content {
          attribute_name = key_schema.value
          key_type       = "RANGE"
        }
      }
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
