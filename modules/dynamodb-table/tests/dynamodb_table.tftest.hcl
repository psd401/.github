# ABOUTME: Offline terraform test for the dynamodb-table module against a mocked aws provider.

mock_provider "aws" {
}

variables {
  name        = "demo-dev-items"
  kms_key_arn = "arn:aws:kms:us-west-2:111122223333:key/k"
  hash_key    = "pk"
  attributes  = { pk = "S" }
}

run "defaults" {
  command = apply
  assert {
    condition     = aws_dynamodb_table.this.server_side_encryption[0].enabled && aws_dynamodb_table.this.server_side_encryption[0].kms_key_arn == var.kms_key_arn
    error_message = "on the app key (CKV_AWS_119)"
  }
  assert {
    condition     = aws_dynamodb_table.this.point_in_time_recovery[0].enabled
    error_message = "point-in-time recovery (CKV_AWS_28)"
  }
  assert {
    condition     = aws_dynamodb_table.this.billing_mode == "PAY_PER_REQUEST" && aws_dynamodb_table.this.deletion_protection_enabled
    error_message = "on demand, deletion protection on"
  }
  assert {
    condition     = length(aws_dynamodb_table.this.ttl) == 0
    error_message = "no TTL unless asked"
  }
}

run "bad_attribute_type" {
  command = plan
  variables {
    attributes = { pk = "STRING" }
  }
  expect_failures = [var.attributes]
}

run "attribute_no_key_uses" {
  command = plan
  variables {
    attributes = { pk = "S", gsi1pk = "S" }
  }
  expect_failures = [var.attributes]
}

run "range_key_missing_from_attributes" {
  command = plan
  variables {
    range_key = "sk"
  }
  expect_failures = [var.attributes]
}

run "no_tags_by_default" {
  command = apply
  assert {
    condition     = length(coalesce(aws_dynamodb_table.this.tags, {})) == 0
    error_message = "no resource tags unless asked; the rest come from the caller's default_tags"
  }
}

run "backup_tag" {
  command = apply
  variables {
    tags = { "psd:backup" = "daily-14d" }
  }
  assert {
    condition     = aws_dynamodb_table.this.tags["psd:backup"] == "daily-14d" && length(aws_dynamodb_table.this.tags) == 1
    error_message = "psd:backup lands on the table (08 Backups)"
  }
}

run "tag_other_than_backup" {
  command = plan
  variables {
    tags = { "psd:backup" = "daily-14d", "psd:owner" = "someone" }
  }
  expect_failures = [var.tags]
}

run "backup_value_not_listed" {
  command = plan
  variables {
    tags = { "psd:backup" = "weekly" }
  }
  expect_failures = [var.tags]
}
