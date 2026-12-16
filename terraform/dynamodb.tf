resource "aws_dynamodb_table" "incidents" {
  #checkov:skip=CKV_AWS_28:Continuous point-in-time backups are an excluded paid feature for the short-lived prototype.
  #checkov:skip=CKV_AWS_119:Customer-managed KMS keys are prohibited; DynamoDB uses its default AWS-owned encryption.
  name         = "blackbox-incidents"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "incident_id"

  attribute {
    name = "incident_id"
    type = "S"
  }
  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }

  global_secondary_index {
    name               = local.index
    projection_type    = "INCLUDE"
    non_key_attributes = local.public_fields
    key_schema {
      attribute_name = "pk"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "sk"
      key_type       = "RANGE"
    }
  }
}
