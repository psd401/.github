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
  description = "The table's key attributes, name -> S, N or B: the hash key, the range key and each global secondary index's keys, nothing else: the provider docs say an attribute no key uses causes an infinite plan loop."
  type        = map(string)

  validation {
    condition     = alltrue([for t in values(var.attributes) : contains(["S", "N", "B"], t)])
    error_message = "Each attribute type is S, N or B."
  }

  validation {
    condition = toset(keys(var.attributes)) == toset(compact(concat([var.hash_key, var.range_key],
    flatten([for g in var.global_secondary_indexes : [g.hash_key, g.range_key]]))))
    error_message = "attributes names exactly the hash key, the range key and each global secondary index's keys."
  }
}

variable "global_secondary_indexes" {
  description = "Global secondary indexes, none by default. projection_type is ALL, KEYS_ONLY or INCLUDE; non_key_attributes is set with INCLUDE only. Each key also goes in attributes."
  type = list(object({
    name               = string
    hash_key           = string
    range_key          = optional(string)
    projection_type    = string
    non_key_attributes = optional(list(string))
  }))
  default  = []
  nullable = false

  validation {
    condition     = alltrue([for g in var.global_secondary_indexes : contains(["ALL", "KEYS_ONLY", "INCLUDE"], g.projection_type)])
    error_message = "projection_type is ALL, KEYS_ONLY or INCLUDE."
  }

  validation {
    condition     = alltrue([for g in var.global_secondary_indexes : g.projection_type == "INCLUDE" ? length(coalesce(g.non_key_attributes, [])) > 0 : g.non_key_attributes == null])
    error_message = "non_key_attributes is set with INCLUDE, and only with INCLUDE."
  }

  validation {
    condition     = length(distinct([for g in var.global_secondary_indexes : g.name])) == length(var.global_secondary_indexes)
    error_message = "Each index has its own name."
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
