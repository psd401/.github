# ABOUTME: Inputs for the dynamodb-table module.

variable "name" {
  description = "Table name, <repo>-<env>-<purpose>."
  type        = string
}

variable "kms_key_arn" {
  description = "The app key (modules/app-key key_arn)."
  type        = string
}

variable "hash_key" {
  type = string
}

variable "range_key" {
  type    = string
  default = null
}

variable "attributes" {
  description = "The table's key attributes, name -> S, N or B: the hash key and the range key, nothing else. The module makes no secondary indexes yet, and DynamoDB rejects an attribute no key uses."
  type        = map(string)

  validation {
    condition     = alltrue([for t in values(var.attributes) : contains(["S", "N", "B"], t)])
    error_message = "Each attribute type is S, N or B."
  }

  validation {
    condition     = toset(keys(var.attributes)) == toset(compact([var.hash_key, var.range_key]))
    error_message = "attributes names exactly the hash key and the range key."
  }
}

variable "ttl_attribute" {
  description = "Attribute holding an expiry time in epoch seconds, or null for no TTL."
  type        = string
  default     = null
}

variable "deletion_protection" {
  description = "On by default; turn it off only to delete the table on purpose, which also needs the table taken out of state first (the module sets prevent_destroy)."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Tags on the table itself, merged over the caller's provider default_tags: psd:backup only, set to daily-14d, daily-35d or none (standards/08 \"Backups\"). Every other tag comes from default_tags (08 \"Tags\"). Empty by default; a prod root sets psd:backup."
  type        = map(string)
  default     = {}
  nullable    = false

  validation {
    condition     = alltrue([for k in keys(var.tags) : k == "psd:backup"])
    error_message = "tags takes psd:backup only; every other tag comes from the provider's default_tags."
  }

  validation {
    condition     = alltrue([for v in values(var.tags) : contains(["daily-14d", "daily-35d", "none"], v)])
    error_message = "psd:backup is daily-14d, daily-35d or none."
  }
}
