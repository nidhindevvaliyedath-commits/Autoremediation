############################################
# Single file: EBS remediation + AWS Config (managed) + Email Approval gate
############################################

terraform {
  required_providers {
    aws     = { source = "hashicorp/aws",   version = ">= 5.0" }
    archive = { source = "hashicorp/archive", version = ">= 2.4.0" }
    random  = { source = "hashicorp/random",  version = ">= 3.5.0" }
  }
}

############################################
# Vars
############################################
variable "region" {
  type    = string
  default = "us-east-1"
}

variable "from_email" {
  type        = string
  description = "SES verified sender (verify if SES sandbox)"
}

variable "to_email" {
  type        = string
  description = "Recipient email (verify if SES sandbox)"
}

# Optional: pin ENCRYPTED_VOLUMES to a specific KMS key
variable "kms_key_id" {
  type        = string
  default     = ""
  description = "Optional KMS key ID/ARN to require for EBS encryption (leave blank to allow any key)"
}

provider "aws" {
  region = var.region
}

locals {
  encrypted_vol_input = var.kms_key_id == "" ? null : jsonencode({ kmsId = var.kms_key_id })
}

############################################
# SNS for notifications (used by remediator)
############################################
resource "aws_sns_topic" "ebs_encryption_sns" {
  name = "ebs-encryption-alerts"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.ebs_encryption_sns.arn
  protocol  = "email"
  endpoint  = var.to_email
}

############################################
# (Optional) SES identities (comment out if already verified)
############################################
resource "aws_ses_email_identity" "from_id" { email = var.from_email }
resource "aws_ses_email_identity" "to_id"   { email = var.to_email   }

############################################
# DynamoDB approvals table
############################################
resource "aws_dynamodb_table" "approvals" {
  name         = "ebs-remediation-approvals"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "token"

  attribute {
    name = "token"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  tags = { Purpose = "HumanApproval" }
}

############################################
# IAM Role & Policy: Remediation Lambda
############################################
resource "aws_iam_role" "remed_lambda_role" {
  name = "ebs-remediation-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Action = "sts:AssumeRole",
      Effect = "Allow",
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "remed_lambda_policy" {
  role = aws_iam_role.remed_lambda_role.name

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "ec2:DescribeVolumes",
          "ec2:DescribeSnapshots",
          "ec2:CreateSnapshot",
          "ec2:CopySnapshot",
          "ec2:CreateVolume",
          "ec2:AttachVolume",
          "ec2:DetachVolume",
          "ec2:DeleteVolume",
          "ec2:DeleteSnapshot",
          "ec2:StopInstances",
          "ec2:StartInstances",
          "ec2:DescribeInstances",
          "ec2:CreateTags"
        ],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:GenerateDataKey*",
          "kms:CreateGrant",
          "kms:RetireGrant",
          "kms:DescribeKey"
        ],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = ["sns:Publish"],
        Resource = aws_sns_topic.ebs_encryption_sns.arn
      },
      {
        Effect = "Allow",
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "config:PutEvaluations"
        ],
        Resource = "*"
      }
    ]
  })
}

############################################
# Package: Remediation Lambda (your existing code)
# Put your ebs_encryption_remediator.py at ./lambda/remediate/main.py
############################################
data "archive_file" "remed_lambda_zip" {
  type        = "zip"
  source_dir  = "${path.module}/lambda/remediate"
  output_path = "${path.module}/remediate_lambda.zip"
}

resource "aws_lambda_function" "ebs_remediate" {
  function_name    = "ebs-encryption-remediate"
  filename         = data.archive_file.remed_lambda_zip.output_path
  source_code_hash = data.archive_file.remed_lambda_zip.output_base64sha256
  role             = aws_iam_role.remed_lambda_role.arn
  handler          = "main.lambda_handler"
  runtime          = "python3.11"
  timeout          = 900

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.ebs_encryption_sns.arn
    }
  }

  depends_on = [
    aws_ses_email_identity.from_id,
    aws_ses_email_identity.to_id
  ]
}

resource "aws_cloudwatch_log_group" "remed_logs" {
  name              = "/aws/lambda/${aws_lambda_function.ebs_remediate.function_name}"
  retention_in_days = 14
}

############################################
# IAM Role & Policy: Approval Requester Lambda
############################################
resource "aws_iam_role" "approval_lambda_role" {
  name = "ebs-approval-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Action = "sts:AssumeRole",
      Effect = "Allow",
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "approval_lambda_policy" {
  role = aws_iam_role.approval_lambda_role.name

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = ["ses:SendEmail", "ses:SendRawEmail"],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem"],
        Resource = aws_dynamodb_table.approvals.arn
      },
      {
        Effect = "Allow",
        Action = ["lambda:InvokeFunction"],
        Resource = aws_lambda_function.ebs_remediate.arn
      },
      {
        Effect = "Allow",
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ],
        Resource = "*"
      }
    ]
  })
}

############################################
# Package: Approval Requester Lambda
# Put approval_requester.py at ./lambda/approval/main.py
############################################
data "archive_file" "approval_lambda_zip" {
  type        = "zip"
  source_dir  = "${path.module}/lambda/approval"
  output_path = "${path.module}/approval_lambda.zip"
}

resource "aws_lambda_function" "approval_requester" {
  function_name    = "ebs-approval-requester"
  filename         = data.archive_file.approval_lambda_zip.output_path
  source_code_hash = data.archive_file.approval_lambda_zip.output_base64sha256
  role             = aws_iam_role.approval_lambda_role.arn
  handler          = "main.lambda_handler"
  runtime          = "python3.11"
  timeout          = 60

  environment {
    variables = {
      APPROVAL_TABLE            = aws_dynamodb_table.approvals.name
      FROM_EMAIL                = var.from_email
      TO_EMAIL                  = var.to_email
      REMEDIATION_FUNCTION_NAME = aws_lambda_function.ebs_remediate.function_name
      APPROVAL_TTL_HOURS        = "24"
      APPROVAL_API_BASE         = "https://${aws_apigatewayv2_api.approval_api.api_endpoint}"
    }
  }

  depends_on = [
    aws_ses_email_identity.from_id,
    aws_ses_email_identity.to_id
  ]
}

resource "aws_cloudwatch_log_group" "approval_logs" {
  name              = "/aws/lambda/${aws_lambda_function.approval_requester.function_name}"
  retention_in_days = 14
}

############################################
# HTTP API (Approval callbacks): /approve and /reject -> approval_requester
############################################
resource "aws_apigatewayv2_api" "approval_api" {
  name          = "ebs-approval-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "approval_lambda_proxy" {
  api_id                 = aws_apigatewayv2_api.approval_api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.approval_requester.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "approve" {
  api_id    = aws_apigatewayv2_api.approval_api.id
  route_key = "GET /approve"
  target    = "integrations/${aws_apigatewayv2_integration.approval_lambda_proxy.id}"
}

resource "aws_apigatewayv2_route" "reject" {
  api_id    = aws_apigatewayv2_api.approval_api.id
  route_key = "GET /reject"
  target    = "integrations/${aws_apigatewayv2_integration.approval_lambda_proxy.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.approval_api.id
  name        = "$default"
  auto_deploy = true
}

resource "aws_lambda_permission" "allow_api_to_invoke_approval" {
  statement_id  = "AllowAPIGatewayInvokeApproval"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.approval_requester.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.approval_api.execution_arn}/*/*"
}

############################################
# AWS Config: Recorder + Delivery + Managed Rule
############################################
resource "aws_iam_role" "aws_config_role" {
  name = "aws-config-recorder-role-approval"

  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect    = "Allow",
      Principal = { Service = "config.amazonaws.com" },
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "aws_config_policy" {
  role = aws_iam_role.aws_config_role.name

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = ["s3:PutObject", "s3:GetBucketAcl", "s3:ListBucket"],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = ["sns:Publish"],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = [
          "config:Put*","config:Get*","config:Describe*",
          "iam:Get*","iam:List*",
          "ec2:Describe*"
        ],
        Resource = "*"
      }
    ]
  })
}

resource "random_id" "bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "config_logs" {
  bucket = "aws-config-logs-${random_id.bucket_suffix.hex}"
}

# Allow AWS Config service to deliver to the bucket
resource "aws_s3_bucket_policy" "config_logs_policy" {
  bucket = aws_s3_bucket.config_logs.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Sid: "AWSConfigBucketPermissionsCheck",
        Effect: "Allow",
        Principal: { Service: "config.amazonaws.com" },
        Action: ["s3:GetBucketAcl", "s3:ListBucket"],
        Resource: "arn:aws:s3:::${aws_s3_bucket.config_logs.bucket}"
      },
      {
        Sid: "AWSConfigBucketDelivery",
        Effect: "Allow",
        Principal: { Service: "config.amazonaws.com" },
        Action: "s3:PutObject",
        Resource: "arn:aws:s3:::${aws_s3_bucket.config_logs.bucket}/AWSLogs/*",
        Condition: {
          StringEquals: {
            "s3:x-amz-acl": "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

resource "aws_config_configuration_recorder" "main" {
  name     = "default"
  role_arn = aws_iam_role.aws_config_role.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "default"
  s3_bucket_name = aws_s3_bucket.config_logs.bucket
  depends_on     = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# Use the MANAGED rule to detect unencrypted in-use volumes
resource "aws_config_config_rule" "ebs_encryption_managed" {
  name = "encrypted-volumes"

  source {
    owner             = "AWS"
    source_identifier = "ENCRYPTED_VOLUMES"
  }

  # Restrict scope to EC2 Volumes
  scope {
    compliance_resource_types = ["AWS::EC2::Volume"]
  }

  # Optional KMS key requirement
  input_parameters = local.encrypted_vol_input

  depends_on = [
    aws_config_configuration_recorder_status.main,
    aws_s3_bucket_policy.config_logs_policy
  ]
}

############################################
# EventBridge: trigger approval on NON_COMPLIANT from Config
############################################
resource "aws_cloudwatch_event_rule" "config_noncompliant_ebs" {
  name        = "ebs-noncompliant-config"
  description = "Trigger approval on EBS NON_COMPLIANT from AWS Config"
  event_pattern = jsonencode({
    source       = ["aws.config"],
    "detail-type" = ["Config Rules Compliance Change"],
    detail = {
      configRuleName = [aws_config_config_rule.ebs_encryption_managed.name],
      newEvaluationResult = { complianceType = ["NON_COMPLIANT"] }
    }
  })
}

resource "aws_cloudwatch_event_target" "config_to_approval_lambda" {
  rule      = aws_cloudwatch_event_rule.config_noncompliant_ebs.name
  target_id = "SendToApprovalLambda"
  arn       = aws_lambda_function.approval_requester.arn
}

resource "aws_lambda_permission" "allow_eventbridge_to_invoke_approval" {
  statement_id  = "AllowExecutionFromEventBridgeApproval"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.approval_requester.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.config_noncompliant_ebs.arn
}

# (Optional) Also listen to CreateVolume to pre-stage approvals if you want
resource "aws_cloudwatch_event_rule" "create_volume_rule" {
  name        = "ebs-createvolume"
  description = "Optionally send approvals on CreateVolume events"
  event_pattern = jsonencode({
    source        = ["aws.ec2"],
    "detail-type" = ["AWS API Call via CloudTrail"],
    detail = {
      eventSource = ["ec2.amazonaws.com"],
      eventName   = ["CreateVolume"]
    }
  })
}

resource "aws_cloudwatch_event_target" "create_volume_to_approval" {
  rule      = aws_cloudwatch_event_rule.create_volume_rule.name
  target_id = "SendCreateVolumeToApprovalLambda"
  arn       = aws_lambda_function.approval_requester.arn
}

resource "aws_lambda_permission" "allow_eventbridge_createvolume_to_invoke_approval" {
  statement_id  = "AllowExecutionFromEventBridgeCreateVolume"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.approval_requester.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.create_volume_rule.arn
}

############################################
# Outputs
############################################
output "approval_api_base_url" {
  value = "${aws_apigatewayv2_api.approval_api.api_endpoint}"
}

output "sns_topic_arn" {
  value = aws_sns_topic.ebs_encryption_sns.arn
}
