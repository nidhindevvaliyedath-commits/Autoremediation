provider "aws" {
  region = "us-east-1"
}

#########################
# SNS for Notification
#########################
resource "aws_sns_topic" "remediation_alerts" {
  name = "s3-remediation-alerts"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.remediation_alerts.arn
  protocol  = "email"
  endpoint  = "your-email@example.com" # <-- Replace
}

#########################
# IAM Role for Lambda
#########################
resource "aws_iam_role" "lambda_exec" {
  name = "s3-remediation-lambda-role"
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

resource "aws_iam_role_policy" "lambda_policy" {
  role = aws_iam_role.lambda_exec.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "s3:GetBucketAcl",
          "s3:GetBucketPolicy",
          "s3:PutBucketAcl",
          "s3:DeleteBucketPolicy",
          "s3:ListBucket"
        ],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = [
          "sns:Publish"
        ],
        Resource = aws_sns_topic.remediation_alerts.arn
      },
      {
        Effect = "Allow",
        Action = [
          "config:PutEvaluations"
        ],
        Resource = "*"
      }
    ]
  })
}

#########################
# Lambda Function
#########################
resource "aws_lambda_function" "s3_remediation" {
  filename         = "s3_remediation.zip"
  function_name    = "s3-remediation"
  role             = aws_iam_role.lambda_exec.arn
  handler          = "s3_remediation.lambda_handler"
  runtime          = "python3.11"
  timeout          = 60
  source_code_hash = filebase64sha256("s3_remediation.zip")

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.remediation_alerts.arn
    }
  }
}

#########################
# CloudWatch Log Group
#########################
resource "aws_cloudwatch_log_group" "lambda_logs" {
  name              = "/aws/lambda/s3-remediation"
  retention_in_days = 14
}

#########################
# AWS Config Setup
#########################
resource "aws_s3_bucket" "config_logs" {
  bucket = "s3-config-log-bucket-nonpublic"
}

resource "aws_iam_role" "config_role" {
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

resource "aws_iam_role_policy" "config_policy" {
  role = aws_iam_role.config_role.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "s3:Get*",
          "s3:List*",
          "config:Put*",
          "config:Get*",
          "config:Describe*"
        ],
        Resource = "*"
      }
    ]
  })
}

resource "aws_s3_bucket_policy" "config_logs_policy" {
  bucket = aws_s3_bucket.config_logs.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Principal = { Service = "config.amazonaws.com" },
        Action = [
          "s3:GetBucketAcl",
          "s3:ListBucket"
        ],
        Resource = "arn:aws:s3:::${aws_s3_bucket.config_logs.id}"
      },
      {
        Effect = "Allow",
        Principal = { Service = "config.amazonaws.com" },
        Action = "s3:PutObject",
        Resource = "arn:aws:s3:::${aws_s3_bucket.config_logs.id}/*",
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

resource "aws_config_configuration_recorder" "recorder" {
  name     = "config-recorder"
  role_arn = aws_iam_role.config_role.arn
  recording_group {
    all_supported = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "channel" {
  name           = "default"
  s3_bucket_name = aws_s3_bucket.config_logs.bucket
  depends_on     = [aws_config_configuration_recorder.recorder]
}

resource "aws_config_configuration_recorder_status" "recorder_status" {
  name       = aws_config_configuration_recorder.recorder.name
  is_enabled = true
  depends_on = [
    aws_config_delivery_channel.channel
  ]
}

#########################
# Config Rule (Built-in)
#########################
resource "aws_config_config_rule" "public_access_rule" {
  name = "s3-public-access-check"
  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
  }

  scope {
    compliance_resource_types = ["AWS::S3::Bucket"]
  }

  maximum_execution_frequency = "One_Hour"

  depends_on = [
    aws_config_configuration_recorder_status.recorder_status
  ]
}

#########################
# EventBridge Rule for Trigger
#########################
resource "aws_cloudwatch_event_rule" "trigger_lambda_on_violation" {
  name        = "s3-public-access-event"
  description = "Trigger Lambda on S3 public access non-compliance"

  event_pattern = jsonencode({
    source = ["aws.config"],
    "detail-type" = ["Config Rules Compliance Change"],
    detail = {
      configRuleName = [aws_config_config_rule.public_access_rule.name],
      newEvaluationResult = {
        complianceType = ["NON_COMPLIANT"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "lambda_target" {
  rule      = aws_cloudwatch_event_rule.trigger_lambda_on_violation.name
  target_id = "S3RemediationTarget"
  arn       = aws_lambda_function.s3_remediation.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.s3_remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.trigger_lambda_on_violation.arn
}