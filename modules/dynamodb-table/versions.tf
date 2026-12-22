# ABOUTME: Terraform and provider constraints for the dynamodb-table module.
# ABOUTME: hashicorp/aws ~> 6.37 for the index key_schema fixes, locked at 6.68.0 like the other app modules, which stay on ~> 6.0.
terraform {
  required_version = ">= 1.16"

  required_providers {
    aws = {
      source = "hashicorp/aws"
      # 6.37.0 is the first release with the three key_schema fixes this module relies on, the last being
      # "Fix GSI removal with key_schema syntax deleting all GSIs" (#46602, provider CHANGELOG).
      version = "~> 6.37"
    }
  }
}
