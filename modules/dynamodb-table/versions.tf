# ABOUTME: Terraform and provider constraints for the dynamodb-table module.
# ABOUTME: Matches templates/terraform-app (hashicorp/aws ~> 6.0, locked at 6.68.0).
terraform {
  required_version = ">= 1.16"

  required_providers {
    aws = {
      source = "hashicorp/aws"
      # 6.37.0 is the first release with every fix for index key_schema blocks, the last being
      # "Fix GSI removal with key_schema syntax deleting all GSIs" (#46602, provider CHANGELOG).
      version = "~> 6.37"
    }
  }
}
