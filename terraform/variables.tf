variable "aws_region" {
  description = "AWS region allowed by the operator's account policy."
  type        = string
  default     = "eu-north-1"
}

variable "budget_alert_email" {
  description = "Operator email for both budget alerts."
  type        = string
  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$", var.budget_alert_email))
    error_message = "Set an email address for the AWS Budget alerts."
  }
}

variable "github_pages_origin" {
  description = "Optional Function URL CORS origin (not used by the dashboard)."
  type        = string
  default     = "https://thezoans.github.io"
  validation {
    condition     = can(regex("^https://[A-Za-z0-9.-]+(:[0-9]+)?$", var.github_pages_origin))
    error_message = "Set exactly one HTTPS origin without a path or wildcard."
  }
}

variable "enable_read_api_function_url" {
  description = "Temporarily enable a public, unauthenticated GET-only URL on the sanitized read function."
  type        = bool
  default     = false
}

variable "enable_iam_event_relay" {
  description = "Forward matched IAM events from us-east-1 to the Stockholm default bus after confirming SCP and cost eligibility."
  type        = bool
  default     = false
}

variable "responder_reserved_concurrency" {
  description = "Responder reserved concurrency; -1 leaves it unreserved."
  type        = number
  default     = -1
  validation {
    condition     = var.responder_reserved_concurrency >= -1 && floor(var.responder_reserved_concurrency) == var.responder_reserved_concurrency
    error_message = "Reserved concurrency must be an integer greater than or equal to -1."
  }
}

variable "read_api_reserved_concurrency" {
  description = "Read API reserved concurrency; -1 leaves it unreserved."
  type        = number
  default     = -1
  validation {
    condition     = var.read_api_reserved_concurrency >= -1 && floor(var.read_api_reserved_concurrency) == var.read_api_reserved_concurrency
    error_message = "Reserved concurrency must be an integer greater than or equal to -1."
  }
}

variable "break_glass_arns" {
  description = "Operator-approved IAM actor ARNs that must never trigger containment."
  type        = set(string)
  default     = []
  validation {
    condition     = alltrue([for arn in var.break_glass_arns : can(regex("^arn:aws(-[a-z0-9-]+)?:iam::[0-9]{12}:(user|role)/[a-zA-Z0-9_+=,.@/-]+$", arn)) && !strcontains(arn, ",")])
    error_message = "Provide canonical IAM user or role ARNs without commas."
  }
}
