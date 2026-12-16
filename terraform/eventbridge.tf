resource "aws_cloudwatch_event_rule" "containment" {
  name        = "blackbox-identity-writes"
  description = "Route successful monitored canary IAM writes and console logins"
  event_pattern = jsonencode({
    detail = {
      errorCode = [{ exists = false }]
      "$or" = [
        {
          eventSource       = ["iam.amazonaws.com"]
          eventName         = ["CreateAccessKey", "DeleteAccessKey", "UpdateLoginProfile", "PutUserPolicy", "AttachUserPolicy"]
          requestParameters = { userName = [aws_iam_user.target.name] }
        },
        {
          eventSource       = ["iam.amazonaws.com"]
          eventName         = ["PutRolePolicy", "AttachRolePolicy"]
          requestParameters = { roleName = [aws_iam_role.target.name] }
        },
        {
          eventSource       = ["iam.amazonaws.com"]
          eventName         = ["CreateAccessKey", "DeleteAccessKey", "UpdateLoginProfile"]
          requestParameters = { userName = [{ exists = false }] }
          userIdentity      = { arn = [aws_iam_user.target.arn] }
        },
        {
          eventSource  = ["signin.amazonaws.com"]
          eventName    = ["ConsoleLogin"]
          userIdentity = { arn = [aws_iam_user.target.arn] }
        }
      ]
    }
    source        = ["aws.iam", "aws.signin"]
    "detail-type" = ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"]
  })
}

resource "aws_cloudwatch_event_target" "responder" {
  rule = aws_cloudwatch_event_rule.containment.name
  arn  = aws_lambda_function.responder.arn
  retry_policy {
    maximum_event_age_in_seconds = 900
    maximum_retry_attempts       = 3
  }
  dead_letter_config {
    arn = aws_sqs_queue.eventbridge.arn
  }
  depends_on = [aws_lambda_permission.events, aws_sqs_queue_policy.eventbridge]
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowBlackboxEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.containment.arn
}
