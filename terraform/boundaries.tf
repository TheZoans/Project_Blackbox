# Boundary policies are created once by the account owner from policies/boundaries/*.json,
# never by the deployer, so a deployer session cannot widen the ceiling it is held to.
locals {
  lambda_boundary_name = "blackbox-lambda-execution-boundary"
  canary_boundary_name = "blackbox-canary-boundary"
  user_boundary_name   = "blackbox-canary-user-boundary"
  lambda_boundary_arn  = "arn:${local.partition}:iam::${local.account}:policy/${local.lambda_boundary_name}"
  canary_boundary_arn  = "arn:${local.partition}:iam::${local.account}:policy/${local.canary_boundary_name}"
  user_boundary_arn    = "arn:${local.partition}:iam::${local.account}:policy/${local.user_boundary_name}"
}

data "aws_iam_policy" "lambda_boundary" {
  arn = local.lambda_boundary_arn
}

data "aws_iam_policy" "canary_boundary" {
  arn = local.canary_boundary_arn
}

data "aws_iam_policy" "canary_user_boundary" {
  arn = local.user_boundary_arn
}
