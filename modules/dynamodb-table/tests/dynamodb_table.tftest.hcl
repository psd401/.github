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
    tags = { "psd:backup" = "daily-14d", "psd:owner" = "none" }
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

run "no_indexes_by_default" {
  command = apply
  assert {
    condition     = length(aws_dynamodb_table.this.global_secondary_index) == 0
    error_message = "no global secondary index unless asked"
  }
}

run "five_indexes" {
  command = apply
  variables {
    hash_key = "serial"
    attributes = {
      serial        = "S"
      pending       = "S"
      locked_at     = "N"
      pin_held      = "S"
      lock_wanted   = "S"
      prestage_open = "S"
      ipad_lost     = "S"
    }
    global_secondary_indexes = [
      { name = "pending-locks", hash_key = "pending", range_key = "locked_at", projection_type = "INCLUDE", non_key_attributes = ["command_id"] },
      { name = "pin-held", hash_key = "pin_held", projection_type = "INCLUDE", non_key_attributes = ["lock_state", "destiny_status"] },
      { name = "lock-wanted", hash_key = "lock_wanted", projection_type = "INCLUDE", non_key_attributes = ["destiny_status", "lock_item_id"] },
      { name = "prestage-open", hash_key = "prestage_open", projection_type = "KEYS_ONLY" },
      { name = "ipad-lost", hash_key = "ipad_lost", projection_type = "ALL" },
    ]
  }
  assert {
    condition     = length(aws_dynamodb_table.this.global_secondary_index) == 5
    error_message = "five indexes"
  }
  assert {
    condition = anytrue([for g in aws_dynamodb_table.this.global_secondary_index :
      g.name == "pending-locks" && g.projection_type == "INCLUDE" && toset(g.non_key_attributes) == toset(["command_id"]) &&
      toset([for k in g.key_schema : "${k.key_type}:${k.attribute_name}"]) == toset(["HASH:pending", "RANGE:locked_at"])
    ])
    error_message = "pending-locks: hash pending, range locked_at, INCLUDE command_id, in key_schema blocks"
  }
  assert {
    condition = anytrue([for g in aws_dynamodb_table.this.global_secondary_index :
      g.name == "ipad-lost" && g.projection_type == "ALL" && length(coalesce(g.non_key_attributes, [])) == 0 &&
      toset([for k in g.key_schema : "${k.key_type}:${k.attribute_name}"]) == toset(["HASH:ipad_lost"])
    ])
    error_message = "ipad-lost: hash only, ALL"
  }
  assert {
    condition     = alltrue([for g in aws_dynamodb_table.this.global_secondary_index : g.hash_key == null && g.range_key == null])
    error_message = "the deprecated hash_key and range_key arguments stay unset; key_schema carries the keys"
  }
}

run "index_key_missing_from_attributes" {
  command = plan
  variables {
    global_secondary_indexes = [{ name = "by-x", hash_key = "x", projection_type = "ALL" }]
  }
  expect_failures = [var.attributes]
}

run "index_projection_type_unknown" {
  command = plan
  variables {
    attributes               = { pk = "S", x = "S" }
    global_secondary_indexes = [{ name = "by-x", hash_key = "x", projection_type = "SOME" }]
  }
  expect_failures = [var.global_secondary_indexes]
}

run "include_without_attributes" {
  command = plan
  variables {
    attributes               = { pk = "S", x = "S" }
    global_secondary_indexes = [{ name = "by-x", hash_key = "x", projection_type = "INCLUDE" }]
  }
  expect_failures = [var.global_secondary_indexes]
}

run "attributes_without_include" {
  command = plan
  variables {
    attributes               = { pk = "S", x = "S" }
    global_secondary_indexes = [{ name = "by-x", hash_key = "x", projection_type = "ALL", non_key_attributes = ["y"] }]
  }
  expect_failures = [var.global_secondary_indexes]
}

run "duplicate_index_names" {
  command = plan
  variables {
    attributes = { pk = "S", x = "S" }
    global_secondary_indexes = [
      { name = "by-x", hash_key = "x", projection_type = "ALL" },
      { name = "by-x", hash_key = "x", projection_type = "KEYS_ONLY" },
    ]
  }
  expect_failures = [var.global_secondary_indexes]
}

run "empty_attributes_without_include" {
  command = plan
  variables {
    attributes               = { pk = "S", x = "S" }
    global_secondary_indexes = [{ name = "by-x", hash_key = "x", projection_type = "ALL", non_key_attributes = [] }]
  }
  expect_failures = [var.global_secondary_indexes]
}

run "destiny_five_indexes" {
  command = apply
  variables {
    hash_key = "serial"
    attributes = {
      serial = "S", pending = "S", locked_at = "S", pin_held = "S", lock_wanted = "S", prestage_open = "S", ipad_lost = "S"
    }
    global_secondary_indexes = [
      { name = "pending-locks", hash_key = "pending", range_key = "locked_at", projection_type = "INCLUDE", non_key_attributes = ["command_id"] },
      { name = "pin-held", hash_key = "pin_held", projection_type = "INCLUDE", non_key_attributes = ["lock_state", "destiny_status", "cleared_at", "updated_at", "locked_at", "lock_wanted", "waiting_since", "computer_id", "asset_tag_mismatch_at", "rechecked_check_in", "long_wait_reported_at"] },
      { name = "lock-wanted", hash_key = "lock_wanted", projection_type = "INCLUDE", non_key_attributes = ["destiny_status", "lock_item_id"] },
      { name = "prestage-open", hash_key = "prestage_open", projection_type = "INCLUDE", non_key_attributes = ["destiny_status", "prestage_kind", "prestage_home", "prestage_home_name"] },
      { name = "ipad-lost", hash_key = "ipad_lost", projection_type = "INCLUDE", non_key_attributes = ["destiny_status", "destiny_status_now", "lost_since", "updated_at", "relocked_at"] },
    ]
  }
  assert {
    condition     = length(aws_dynamodb_table.this.global_secondary_index) == 5 && alltrue([for g in aws_dynamodb_table.this.global_secondary_index : g.projection_type == "INCLUDE"])
    error_message = "the psd-destiny-device-lock table's five INCLUDE indexes"
  }
  assert {
    condition = anytrue([for g in aws_dynamodb_table.this.global_secondary_index :
    g.name == "pin-held" && length(g.non_key_attributes) == 11])
    error_message = "pin-held projects its eleven attributes"
  }
}
