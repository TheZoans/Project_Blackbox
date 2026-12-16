data "archive_file" "responder" {
  type        = "zip"
  output_path = "${path.module}/build/responder.zip"

  source {
    content  = file("${path.module}/../lambda/responder/responder.py")
    filename = "responder.py"
  }
  source {
    content  = file("${path.module}/../lambda/responder/policy_engine.py")
    filename = "policy_engine.py"
  }
  source {
    content  = file("${path.module}/../policies/containment_rules.json")
    filename = "policies/containment_rules.json"
  }
}

data "archive_file" "read_api" {
  type        = "zip"
  output_path = "${path.module}/build/read-api.zip"
  source_file = "${path.module}/../lambda/read_api/read_api.py"
}

resource "aws_cloudwatch_log_group" "responder" {
  #checkov:skip=CKV_AWS_158:Customer-managed KMS keys are prohibited.
  #checkov:skip=CKV_AWS_338:Longer storage is intentionally excluded by the seven-day cost limit.
  name              = "/aws/lambda/${local.responder}"
  retention_in_days = 7
}

resource "aws_cloudwatch_log_group" "read_api" {
  #checkov:skip=CKV_AWS_158:Customer-managed KMS keys are prohibited.
  #checkov:skip=CKV_AWS_338:Longer storage is intentionally excluded by the seven-day cost limit.
  name              = "/aws/lambda/${local.read_api}"
  retention_in_days = 7
}

resource "aws_lambda_function" "responder" {
  #checkov:skip=CKV_AWS_50:X-Ray tracing is excluded from the service and cost scope.
  #checkov:skip=CKV_AWS_116:The requested async failure destination replaces a legacy DLQ (which would duplicate delivery plumbing).
  #checkov:skip=CKV_AWS_117:Private subnets would require excluded paid NAT or VPC endpoints.
  #checkov:skip=CKV_AWS_173:Only non-secret identifiers are configured; customer-managed KMS keys are prohibited.
  #checkov:skip=CKV_AWS_272:AWS Signer is excluded from the service scope.
  #checkov:skip=CKV_AWS_115:Reservation defaults to -1 under the 10-concurrency quota; quota changes or paid capacity are out of scope.
  function_name                  = local.responder
  role                           = aws_iam_role.responder.arn
  runtime                        = "python3.12"
  handler                        = "responder.handler"
  filename                       = data.archive_file.responder.output_path
  source_code_hash               = data.archive_file.responder.output_base64sha256
  memory_size                    = 256
  timeout                        = 30
  architectures                  = ["arm64"]
  reserved_concurrent_executions = var.responder_reserved_concurrency

  environment {
    variables = {
      INCIDENTS_TABLE    = aws_dynamodb_table.incidents.name
      EVIDENCE_BUCKET    = aws_s3_bucket.records.bucket
      TARGET_USER_ARN    = aws_iam_user.target.arn
      TARGET_ROLE_ARN    = aws_iam_role.target.arn
      RESPONDER_ROLE_ARN = aws_iam_role.responder.arn
      READ_API_ROLE_ARN  = aws_iam_role.read_api.arn
      BREAK_GLASS_ARNS   = join(",", sort(tolist(var.break_glass_arns)))
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.responder.name
  }
  depends_on = [aws_iam_role_policy.responder]
}

resource "aws_lambda_function_event_invoke_config" "responder" {
  function_name                = aws_lambda_function.responder.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 900
  destination_config {
    on_failure {
      destination = aws_sqs_queue.lambda.arn
    }
  }
}

resource "aws_lambda_function" "read_api" {
  #checkov:skip=CKV_AWS_50:X-Ray tracing is excluded from the service and cost scope.
  #checkov:skip=CKV_AWS_116:This endpoint is synchronous; a legacy async delivery queue is intentionally excluded.
  #checkov:skip=CKV_AWS_117:Private subnets would require excluded paid NAT or VPC endpoints.
  #checkov:skip=CKV_AWS_173:Only non-secret identifiers are configured; customer-managed KMS keys are prohibited.
  #checkov:skip=CKV_AWS_272:AWS Signer is excluded from the service scope.
  #checkov:skip=CKV_AWS_115:Reservation defaults to -1 under the 10-concurrency quota; quota changes or paid capacity are out of scope.
  function_name                  = local.read_api
  role                           = aws_iam_role.read_api.arn
  runtime                        = "python3.12"
  handler                        = "read_api.handler"
  filename                       = data.archive_file.read_api.output_path
  source_code_hash               = data.archive_file.read_api.output_base64sha256
  memory_size                    = 128
  timeout                        = 10
  architectures                  = ["arm64"]
  reserved_concurrent_executions = var.read_api_reserved_concurrency
  publish                        = var.enable_read_api_function_url

  environment {
    variables = { INCIDENTS_TABLE = aws_dynamodb_table.incidents.name }
  }
  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.read_api.name
  }
  depends_on = [aws_iam_role_policy.read_api]
}

resource "aws_lambda_alias" "read_api_url" {
  count            = var.enable_read_api_function_url ? 1 : 0
  name             = "public-test"
  function_name    = aws_lambda_function.read_api.function_name
  function_version = aws_lambda_function.read_api.version
}

resource "aws_lambda_function_url" "read_api" {
  count              = var.enable_read_api_function_url ? 1 : 0
  function_name      = aws_lambda_function.read_api.function_name
  qualifier          = aws_lambda_alias.read_api_url[0].name
  authorization_type = "NONE"

  cors {
    allow_origins = [var.github_pages_origin]
    allow_methods = ["GET"]
  }
}
