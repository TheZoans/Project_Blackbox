terraform {
  required_version = ">= 1.6.0, < 2.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.75.0, < 7.0.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.6"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = { Project = "blackbox", ManagedBy = "terraform" }
  }
}

provider "aws" {
  alias  = "iam_event_region"
  region = "us-east-1"
  default_tags {
    tags = { Project = "blackbox", ManagedBy = "terraform" }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account       = data.aws_caller_identity.current.account_id
  partition     = data.aws_partition.current.partition
  trail_name    = "blackbox-management-writes"
  trail_arn     = "arn:${local.partition}:cloudtrail:${var.aws_region}:${local.account}:trail/${local.trail_name}"
  responder     = "blackbox-responder"
  read_api      = "blackbox-read-api"
  index         = "GSI_Chronological"
  public_fields = ["detected_at", "contained_at", "total_latency_ms", "api_event", "incident_summary", "evidence_sha256", "policy_version", "status"]
}
