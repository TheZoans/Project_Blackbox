mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "iam_event_region"
}

mock_provider "archive" {}

override_data {
  target          = data.aws_iam_policy.lambda_boundary
  override_during = plan
  values = {
    arn    = "arn:aws:iam::123456789012:policy/blackbox-lambda-execution-boundary"
    policy = <<-JSON
      {
        "Version": "2012-10-17",
        "Statement": [
          {
            "Sid": "ResponderReadsAndQuarantinesCanaryUser",
            "Effect": "Allow",
            "Action": [
              "iam:GetUser",
              "iam:ListAttachedUserPolicies",
              "iam:ListUserPolicies",
              "iam:GetUserPolicy",
              "iam:ListAccessKeys",
              "iam:ListMFADevices",
              "iam:UpdateAccessKey",
              "iam:PutUserPolicy",
              "iam:SimulatePrincipalPolicy"
            ],
            "Resource": "arn:aws:iam::$${aws:PrincipalAccount}:user/blackbox-target-user"
          },
          {
            "Sid": "ResponderReadsAndQuarantinesCanaryRole",
            "Effect": "Allow",
            "Action": [
              "iam:GetRole",
              "iam:ListAttachedRolePolicies",
              "iam:ListRolePolicies",
              "iam:GetRolePolicy",
              "iam:PutRolePolicy",
              "iam:SimulatePrincipalPolicy"
            ],
            "Resource": "arn:aws:iam::$${aws:PrincipalAccount}:role/blackbox-target-role"
          },
          {
            "Sid": "IncidentLedger",
            "Effect": "Allow",
            "Action": ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:GetItem"],
            "Resource": "arn:aws:dynamodb:eu-north-1:$${aws:PrincipalAccount}:table/blackbox-incidents"
          },
          {
            "Sid": "IncidentIndexRead",
            "Effect": "Allow",
            "Action": "dynamodb:Query",
            "Resource": "arn:aws:dynamodb:eu-north-1:$${aws:PrincipalAccount}:table/blackbox-incidents/index/GSI_Chronological"
          },
          {
            "Sid": "ForensicEvidence",
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject"],
            "Resource": "arn:aws:s3:::blackbox-records-$${aws:PrincipalAccount}-eu-north-1/forensics/*"
          },
          {
            "Sid": "AsyncFailureDestination",
            "Effect": "Allow",
            "Action": "sqs:SendMessage",
            "Resource": "arn:aws:sqs:eu-north-1:$${aws:PrincipalAccount}:blackbox-lambda-failure-dlq"
          },
          {
            "Sid": "FunctionLogs",
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [
              "arn:aws:logs:eu-north-1:$${aws:PrincipalAccount}:log-group:/aws/lambda/blackbox-responder:log-stream:*",
              "arn:aws:logs:eu-north-1:$${aws:PrincipalAccount}:log-group:/aws/lambda/blackbox-read-api:log-stream:*"
            ]
          },
          {
            "Sid": "OptionalIamEventRelay",
            "Effect": "Allow",
            "Action": "events:PutEvents",
            "Resource": "arn:aws:events:eu-north-1:$${aws:PrincipalAccount}:event-bus/default"
          }
        ]
      }
    JSON
  }
}

override_data {
  target          = data.aws_iam_policy.canary_boundary
  override_during = plan
  values = {
    arn    = "arn:aws:iam::123456789012:policy/blackbox-canary-boundary"
    policy = <<-JSON
      {
        "Version": "2012-10-17",
        "Statement": [
          {
            "Sid": "CanaryCeilingIdentityCheckOnly",
            "Effect": "Allow",
            "Action": "sts:GetCallerIdentity",
            "Resource": "*"
          },
          {
            "Sid": "DenyAllExceptIdentityCheck",
            "Effect": "Deny",
            "NotAction": ["sts:GetCallerIdentity"],
            "Resource": "*"
          }
        ]
      }
    JSON
  }
}

override_data {
  target          = data.aws_iam_policy.canary_user_boundary
  override_during = plan
  values = {
    arn    = "arn:aws:iam::123456789012:policy/blackbox-canary-user-boundary"
    policy = <<-JSON
      {
        "Version": "2012-10-17",
        "Statement": [
          {
            "Sid": "CanaryUserCeilingIdentityCheckOnly",
            "Effect": "Allow",
            "Action": "sts:GetCallerIdentity",
            "Resource": "*"
          },
          {
            "Sid": "DenyAllExceptIdentityCheck",
            "Effect": "Deny",
            "NotAction": ["sts:GetCallerIdentity"],
            "Resource": "*"
          }
        ]
      }
    JSON
  }
}

override_resource {
  target          = aws_iam_user.target
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:user/blackbox-target-user" }
}

variables {
  budget_alert_email = "operator@example.com"
}

run "disabled_by_default" {
  command = plan

  assert {
    condition     = output.read_api_function_url == null && length(aws_lambda_alias.read_api_url) == 0
    error_message = "No public function URL or alias should exist by default."
  }

  assert {
    condition     = length(aws_cloudwatch_event_rule.iam_relay) == 0 && length(aws_cloudwatch_event_target.iam_relay) == 0 && length(aws_iam_role.iam_event_relay) == 0
    error_message = "No cross-region infrastructure should exist by default."
  }
}

run "optional_features_enabled" {
  command = plan

  variables {
    enable_read_api_function_url = true
    enable_iam_event_relay       = true
    github_pages_origin          = "https://example.github.io"
  }

  assert {
    condition = (
      aws_lambda_function_url.read_api[0].authorization_type == "NONE" &&
      aws_lambda_function_url.read_api[0].qualifier == "public-test" &&
      one(aws_lambda_function_url.read_api[0].cors).allow_origins == toset(["https://example.github.io"]) &&
      one(aws_lambda_function_url.read_api[0].cors).allow_methods == toset(["GET"])
    )
    error_message = "The optional URL must use the dedicated alias, requested origin and GET-only CORS."
  }

  assert {
    condition = (
      aws_cloudwatch_event_target.iam_relay[0].arn == "arn:aws:events:eu-north-1:123456789012:event-bus/default" &&
      jsondecode(aws_iam_role_policy.iam_event_relay[0].policy).Statement[0].Resource == aws_cloudwatch_event_target.iam_relay[0].arn &&
      jsondecode(aws_iam_role_policy.iam_event_relay[0].policy).Statement[0].Action == "events:PutEvents" &&
      jsondecode(aws_cloudwatch_event_rule.iam_relay[0].event_pattern).source == ["aws.iam"] &&
      jsondecode(aws_cloudwatch_event_rule.iam_relay[0].event_pattern).detail.errorCode[0].exists == false
    )
    error_message = "The relay must match only successful IAM events and may publish only to this account's Stockholm default bus."
  }
}

run "relay_refuses_other_destination_region" {
  command = plan

  variables {
    aws_region             = "eu-west-1"
    enable_iam_event_relay = true
  }

  expect_failures = [aws_cloudwatch_event_rule.iam_relay]
}
