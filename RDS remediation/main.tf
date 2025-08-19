provider "aws" {
  region = "us-east-1"
}

######################################
# 1. SNS Topic (Optional Notification)
######################################
resource "aws_sns_topic" "rds_remediation_sns" {
  name = "rds-remediation-alerts"
}

resource "aws_sns_topic_subscription" "email_subscriber" {
  topic_arn = aws_sns_topic.rds_remediation_sns.arn
  protocol  = "email"
  endpoint  = "capstoneproject7@outlook.com" #  Replace with your actual email
}

######################################
# 2. S3 Bucket for AWS Config
######################################
resource "aws_s3_bucket" "config_bucket" {
  bucket = "my-config-bucket-unique-name-12345" # Change to globally unique name
}

######################################
# 3. IAM Role for AWS Config Recorder
######################################
resource "aws_iam_role" "aws_config_role" {
  name = "aws-config-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect = "Allow",
      Principal = {
        Service = "config.amazonaws.com"
      },
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "aws_config_inline_policy" {
  name = "aws-config-inline-policy"
  role = aws_iam_role.aws_config_role.id

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [

      # S3 Delivery Permissions
      {
        Sid    = "AllowS3Delivery",
        Effect = "Allow",
        Action = [
          "s3:GetBucketAcl",
          "s3:PutObject"
        ],
        Resource = [
          "arn:aws:s3:::${aws_s3_bucket.config_bucket.bucket}",
          "arn:aws:s3:::${aws_s3_bucket.config_bucket.bucket}/*"
        ]
      },

      # IAM Global Resource Recording
      {
        Sid    = "AllowIAMAccess",
        Effect = "Allow",
        Action = [
          "iam:Get*",
          "iam:List*",
          "iam:Simulate*"
        ],
        Resource = "*"
      },

      # CloudWatch & Logs
      {
        Sid    = "AllowCloudWatchRead",
        Effect = "Allow",
        Action = [
          "cloudwatch:Get*",
          "cloudwatch:Describe*",
          "cloudwatch:List*",
          "logs:Get*",
          "logs:Describe*",
          "logs:List*",
          "ec2:Describe*",
          "rds:Describe*"
        ],
        Resource = "*"
      },

      # AWS Config APIs
      {
        Sid    = "AllowConfigAccess",
        Effect = "Allow",
        Action = [
          "config:Put*",
          "config:Get*",
          "config:Describe*",
          "config:Deliver*"
        ],
        Resource = "*"
      },

      # IAM PassRole for Custom Checks
      {
        Sid    = "AllowIAMPassRole",
        Effect = "Allow",
        Action = [
          "iam:PassRole",
          "iam:GetRole",
          "iam:Simulate*"
        ],
        Resource = "*"
      },
      {
        Sid    = "AllowRDSDescribe",
        Effect = "Allow",
        Action = [
          "rds:Describe*",
          "rds:ListTagsForResource"
        ],
        Resource = "*"
      }
    ]
  })
}

######################################
# 4. AWS Config Recorder & Channel
######################################
resource "aws_config_configuration_recorder" "config_recorder" {
  name     = "default"
  role_arn = aws_iam_role.aws_config_role.arn

  recording_group {
    all_supported             = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "config_channel" {
  name           = "default"
  s3_bucket_name = aws_s3_bucket.config_bucket.bucket
}

resource "aws_config_configuration_recorder_status" "recorder_status" {
  name       = aws_config_configuration_recorder.config_recorder.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.config_channel]
}

######################################
# 5. IAM Role for Config Check Lambda
######################################
resource "aws_iam_role" "rds_config_checker_role" {
  name = "rds-config-checker-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect = "Allow",
      Principal = {
        Service = "lambda.amazonaws.com"
      },
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "rds_config_checker_policy" {
  name = "rds-config-checker-policy"
  role = aws_iam_role.rds_config_checker_role.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "rds:DescribeDBInstances",
          "config:PutEvaluations",
          "logs:*"
        ],
        Resource = "*"
      }
    ]
  })
}

######################################
# 6. IAM Role for Remediation Lambda
######################################
resource "aws_iam_role" "rds_remediation_role" {
  name = "rds-remediation-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect = "Allow",
      Principal = {
        Service = "lambda.amazonaws.com"
      },
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "rds_remediation_policy" {
  name = "rds-remediation-policy"
  role = aws_iam_role.rds_remediation_role.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "rds:DescribeDBInstances",
          "rds:ModifyDBInstance",
          "rds:ListTagsForResource",
          "rds:AddTagsToResource",
          "config:PutEvaluations",
          "logs:*",
          "kms:RetireGrant",
          "config:StartConfigRulesEvaluation"
        ],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = "sns:Publish",
        Resource = aws_sns_topic.rds_remediation_sns.arn
      }
    ]
  })
}

######################################
# 7. Lambda for Config Evaluation
######################################
resource "aws_lambda_function" "rds_config_checker" {
  function_name = "rds-config-checker"
  role          = aws_iam_role.rds_config_checker_role.arn
  handler       = "rds_config_check.lambda_handler"
  runtime       = "python3.12"
  timeout       = 300
  filename      = "rds_config_check.zip"
  source_code_hash = filebase64sha256("rds_config_check.zip")
}

resource "aws_lambda_permission" "allow_config_to_invoke" {
  statement_id  = "AllowExecutionFromConfig"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.rds_config_checker.function_name
  principal     = "config.amazonaws.com"
}

######################################
# 8. Lambda for RDS Public Remediation
######################################
resource "aws_lambda_function" "rds_remediation" {
  function_name = "rds-remediation-handler"
  role          = aws_iam_role.rds_remediation_role.arn
  handler       = "lambda_rds_remediate.lambda_handler"
  runtime       = "python3.12"
  timeout       = 300
  memory_size   = 256
  filename      = "rds_remediate.zip"
  source_code_hash = filebase64sha256("rds_remediate.zip")

  environment {
    variables = {
      SNS_TOPIC_ARN        = aws_sns_topic.rds_remediation_sns.arn
      AWS_CONFIG_RULE_NAME = aws_config_config_rule.custom_rds_public_check.name
    }
  }
}

######################################
# 9. Custom AWS Config Rule (uses Lambda)
######################################
resource "aws_config_config_rule" "custom_rds_public_check" {
  name = "custom-rds-public-check"

  source {
    owner             = "CUSTOM_LAMBDA"
    source_identifier = aws_lambda_function.rds_config_checker.arn

    source_detail {
      event_source = "aws.config"
      message_type = "ScheduledNotification"
      maximum_execution_frequency = "One_Hour"
    }
  }

  depends_on = [
    aws_lambda_permission.allow_config_to_invoke,
    aws_config_configuration_recorder_status.recorder_status
  ]
}


######################################
# 10. EventBridge Rule to Trigger Remediation
######################################
resource "aws_cloudwatch_event_rule" "rds_config_event" {
  name        = "custom-rds-remediation-event"
  description = "Trigger Lambda on custom RDS Config public access violation"

  event_pattern = jsonencode({
    "source": ["aws.config"],
    "detail-type": ["Config Rules Compliance Change"],
    "detail": {
      "configRuleName": [aws_config_config_rule.custom_rds_public_check.name],
      "newEvaluationResult": {
        "complianceType": ["NON_COMPLIANT"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "rds_remediation_target" {
  rule      = aws_cloudwatch_event_rule.rds_config_event.name
  target_id = "rds-remediation"
  arn       = aws_lambda_function.rds_remediation.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.rds_remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.rds_config_event.arn
}

######################################
# 11. CloudWatch Log Groups for Lambdas
######################################
resource "aws_cloudwatch_log_group" "config_checker_log" {
  name              = "/aws/lambda/${aws_lambda_function.rds_config_checker.function_name}"
  retention_in_days = 14
  depends_on        = [aws_lambda_function.rds_config_checker]
}

resource "aws_cloudwatch_log_group" "remediation_log" {
  name              = "/aws/lambda/${aws_lambda_function.rds_remediation.function_name}"
  retention_in_days = 14
  depends_on        = [aws_lambda_function.rds_remediation]
}

resource "aws_s3_bucket_policy" "allow_config_write" {
  bucket = aws_s3_bucket.config_bucket.id

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Sid = "AWSConfigBucketPermissionsCheck",
        Effect = "Allow",
        Principal = {
          Service = "config.amazonaws.com"
        },
        Action = "s3:GetBucketAcl",
        Resource = "arn:aws:s3:::${aws_s3_bucket.config_bucket.bucket}"
      },
      {
        Sid = " AWSConfigBucketDelivery",
        Effect = "Allow",
        Principal = {
          Service = "config.amazonaws.com"
        },
        Action = "s3:PutObject",
        Resource = "arn:aws:s3:::${aws_s3_bucket.config_bucket.bucket}/AWSLogs/${data.aws_caller_identity.current.account_id}/*",
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

data "aws_caller_identity" "current" {}





