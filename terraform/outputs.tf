output "target_user_arn" {
  description = "ARN of the only monitored IAM user."
  value       = aws_iam_user.target.arn
}

output "target_role_arn" {
  description = "ARN of the only monitored IAM role."
  value       = aws_iam_role.target.arn
}

output "read_api_function_url" {
  description = "Unauthenticated read endpoint, null when disabled."
  value       = one(aws_lambda_function_url.read_api[*].function_url)
}

output "github_pages_origin" {
  description = "Configured portfolio publishing origin; the stack does not send requests there."
  value       = var.github_pages_origin
}

output "incidents_table_name" {
  description = "DynamoDB table name for the operator's local snapshot export."
  value       = aws_dynamodb_table.incidents.name
}

output "eventbridge_dlq_url" {
  description = "Queue for EventBridge delivery failures."
  value       = aws_sqs_queue.eventbridge.url
}

output "eventbridge_rule_arn" {
  description = "Exact Stockholm rule ARN for the owner-managed responder invocation grant."
  value       = aws_cloudwatch_event_rule.containment.arn
}

output "lambda_failure_dlq_url" {
  description = "Queue for failed Lambda runs."
  value       = aws_sqs_queue.lambda.url
}

output "evidence_bucket_name" {
  description = "Private bucket for CloudTrail and forensic evidence."
  value       = aws_s3_bucket.records.bucket
}
