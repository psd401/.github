# ABOUTME: Inputs for the s3-bucket module.

variable "name" {
  description = "Bucket name, <repo>-<env>-<purpose>; psd-aws-infra's boundary allows <repo>-* buckets."
  type        = string
}

variable "kms_key_arn" {
  description = "The app key (modules/app-key key_arn)."
  type        = string
}

variable "access_log_bucket" {
  description = "The account's S3 server access log bucket, from psd-aws-infra (psd-s3-access-logs-<account alias>-<region>). Its bucket policy lets the logging service write for any bucket in the account. Logs land under <name>/."
  type        = string

  validation {
    condition     = var.access_log_bucket != var.name
    error_message = "A bucket can't log to itself."
  }
}

variable "noncurrent_version_days" {
  description = "Days a replaced or deleted object version is kept (standards/12 rule 6)."
  type        = number
  default     = 30

  validation {
    condition     = var.noncurrent_version_days >= 1
    error_message = "noncurrent_version_days is at least 1."
  }
}

variable "current_version_days" {
  description = "Days after creation a current object version expires; null (the default) keeps objects until deleted. On this versioned bucket an expired object becomes a noncurrent version behind a delete marker, removed after noncurrent_version_days."
  type        = number
  default     = null

  validation {
    condition     = var.current_version_days == null || try(var.current_version_days >= 1, false)
    error_message = "current_version_days is null or at least 1."
  }
}

variable "policy_statements" {
  description = "More bucket policy statements, after the module's TLS-only deny."
  type        = list(any)
  default     = []
}

variable "tags" {
  description = "Tags on the bucket itself, merged over the caller's provider default_tags: psd:backup only, set to daily-14d, daily-35d or none (standards/08 \"Backups\"). Every other tag comes from default_tags (08 \"Tags\"). Empty by default; a prod root sets psd:backup."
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
