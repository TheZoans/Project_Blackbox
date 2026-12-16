resource "aws_budgets_budget" "prototype" {
  name         = "blackbox-monthly-cost-watch"
  budget_type  = "COST"
  limit_amount = "0.50"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = toset(["ACTUAL", "FORECASTED"])
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = 0.50
      threshold_type             = "ABSOLUTE_VALUE"
      notification_type          = notification.value
      subscriber_email_addresses = [var.budget_alert_email]
    }
  }
}
