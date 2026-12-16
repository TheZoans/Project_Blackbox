resource "aws_sqs_queue" "eventbridge" {
  #checkov:skip=CKV_AWS_27:SSE-SQS is enabled; customer-managed KMS keys are prohibited.
  #checkov:skip=CKV_AWS_400:This queue is already the terminal DLQ; additional queues are excluded.
  name                      = "blackbox-eventbridge-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "lambda" {
  #checkov:skip=CKV_AWS_27:SSE-SQS is enabled; customer-managed KMS keys are prohibited.
  #checkov:skip=CKV_AWS_400:This queue is already the terminal DLQ; additional queues are excluded.
  name                      = "blackbox-lambda-failure-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue_policy" "eventbridge" {
  queue_url = aws_sqs_queue.eventbridge.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.eventbridge.arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.containment.arn } }
    }]
  })
}
