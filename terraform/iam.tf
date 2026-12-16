resource "aws_iam_user" "target" {
  #checkov:skip=CKV_AWS_273:IAM Identity Center is outside the allowed service list; this required IAM canary has no baseline credential or permissions.
  name                 = "blackbox-target-user"
  permissions_boundary = data.aws_iam_policy.canary_user_boundary.arn

  lifecycle {
    precondition {
      condition     = jsondecode(data.aws_iam_policy.canary_user_boundary.policy) == jsondecode(file("${path.module}/../policies/boundaries/blackbox-canary-user-boundary.json"))
      error_message = "blackbox-canary-user-boundary in IAM does not match the reviewed policies/boundaries/blackbox-canary-user-boundary.json."
    }
  }
}

resource "aws_iam_role" "target" {
  name                 = "blackbox-target-role"
  permissions_boundary = data.aws_iam_policy.canary_boundary.arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
      Action    = "sts:AssumeRole"
      Condition = { ArnEquals = { "aws:PrincipalArn" = aws_iam_user.target.arn } }
    }]
  })

  lifecycle {
    precondition {
      condition     = jsondecode(data.aws_iam_policy.canary_boundary.policy) == jsondecode(file("${path.module}/../policies/boundaries/blackbox-canary-boundary.json"))
      error_message = "blackbox-canary-boundary in IAM does not match the reviewed policies/boundaries/blackbox-canary-boundary.json."
    }
  }
}

locals {
  lambda_trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role" "responder" {
  name                 = "${local.responder}-execution"
  assume_role_policy   = local.lambda_trust
  permissions_boundary = data.aws_iam_policy.lambda_boundary.arn

  lifecycle {
    precondition {
      condition     = jsondecode(data.aws_iam_policy.lambda_boundary.policy) == jsondecode(file("${path.module}/../policies/boundaries/blackbox-lambda-execution-boundary.json"))
      error_message = "blackbox-lambda-execution-boundary in IAM does not match the reviewed policies/boundaries/blackbox-lambda-execution-boundary.json."
    }
  }
}

resource "aws_iam_role" "read_api" {
  name                 = "${local.read_api}-execution"
  assume_role_policy   = local.lambda_trust
  permissions_boundary = data.aws_iam_policy.lambda_boundary.arn

  lifecycle {
    precondition {
      condition     = jsondecode(data.aws_iam_policy.lambda_boundary.policy) == jsondecode(file("${path.module}/../policies/boundaries/blackbox-lambda-execution-boundary.json"))
      error_message = "blackbox-lambda-execution-boundary in IAM does not match the reviewed policies/boundaries/blackbox-lambda-execution-boundary.json."
    }
  }
}

resource "aws_iam_role_policy" "responder" {
  name = "blackbox-containment"
  role = aws_iam_role.responder.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "iam:GetUser", "iam:ListAttachedUserPolicies", "iam:ListUserPolicies", "iam:GetUserPolicy",
          "iam:ListAccessKeys", "iam:ListMFADevices", "iam:UpdateAccessKey",
          "iam:PutUserPolicy", "iam:SimulatePrincipalPolicy"
        ]
        Resource = aws_iam_user.target.arn
      },
      {
        Effect = "Allow"
        Action = [
          "iam:GetRole", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:GetRolePolicy",
          "iam:PutRolePolicy", "iam:SimulatePrincipalPolicy"
        ]
        Resource = aws_iam_role.target.arn
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:GetItem"]
        Resource = aws_dynamodb_table.incidents.arn
      },
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetObject"]
        Resource = "${aws_s3_bucket.records.arn}/forensics/*"
      },
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.lambda.arn
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.responder.arn}:log-stream:*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "read_api" {
  name = "blackbox-index-read"
  role = aws_iam_role.read_api.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "dynamodb:Query"
        Resource = "${aws_dynamodb_table.incidents.arn}/index/${local.index}"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.read_api.arn}:log-stream:*"
      }
    ]
  })
}

resource "aws_iam_role" "iam_event_relay" {
  count = var.enable_iam_event_relay ? 1 : 0
  name  = "blackbox-iam-event-relay"

  permissions_boundary = data.aws_iam_policy.lambda_boundary.arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        ArnEquals    = { "aws:SourceArn" = aws_cloudwatch_event_rule.iam_relay[0].arn }
        StringEquals = { "aws:SourceAccount" = local.account }
      }
    }]
  })
}

resource "aws_iam_role_policy" "iam_event_relay" {
  count = var.enable_iam_event_relay ? 1 : 0
  name  = "forward-to-stockholm-default"
  role  = aws_iam_role.iam_event_relay[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "events:PutEvents"
      Resource = local.stockholm_default_bus_arn
    }]
  })
}
