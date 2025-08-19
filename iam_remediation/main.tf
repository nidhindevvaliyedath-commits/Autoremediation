provider "aws" {
  region = "us-east-1"
}

#########################
# S3 for AWS Config Logs
#########################
resource "aws_s3_bucket" "config_bucket" {
  bucket = "my-org-config-logs-bucket"
}

###########################
# IAM Role for AWS Config
###########################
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

resource "aws_iam_role_policy" "aws_config_policy" {
  role = aws_iam_role.aws_config_role.id

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = ["s3:PutObject"],
        Resource = "${aws_s3_bucket.config_bucket.arn}/*"
      },
      {
        Effect = "Allow",
        Action = ["s3:GetBucketAcl"],
        Resource = aws_s3_bucket.config_bucket.arn
      },
      {
        Effect = "Allow",
        Action = ["config:Put*", "config:Get*", "config:Describe*"],
        Resource = "*"
      }
    ]
  })
}

###################################
# AWS Config Recorder & Channel
###################################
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
  s3_bucket_name = aws_s3_bucket.config_bucket.bucket
  depends_on     = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

#########################
# SNS Setup
#########################
resource "aws_sns_topic" "config_alerts" {
  name = "config-compliance-alerts"
}

resource "aws_sns_topic_subscription" "email_sub" {
  topic_arn = aws_sns_topic.config_alerts.arn
  protocol  = "email"
  endpoint  = "your_email@example.com" # Replace with your email
}

###############################
# IAM Role for Lambda
###############################
resource "aws_iam_role" "config_lambda_exec_role" {
  name = "iam-config-lambda-exec-role"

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

resource "aws_iam_role_policy" "config_lambda_policy" {
  name = "iam-config-lambda-policy"
  role = aws_iam_role.config_lambda_exec_role.id

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "iam:ListPolicies",
          "iam:GetPolicyVersion",
          "iam:ListEntitiesForPolicy",
          "iam:DetachUserPolicy",
          "iam:DetachRolePolicy",
          "iam:ListUsers",
          "iam:ListAccessKeys",
          "iam:GetAccessKeyLastUsed",
          "iam:GetLoginProfile",
          "iam:UpdateAccessKey",
          "config:PutEvaluations",
          "sns:Publish"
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
      }
    ]
  })
}

############################################
# Lambda: Wildcard Remediation
############################################
resource "aws_lambda_function" "wildcard_remediation" {
  function_name = "wildcard-permission-remediation"
  handler       = "wildcard_remediation.lambda_handler"
  runtime       = "python3.11"
  role          = aws_iam_role.config_lambda_exec_role.arn
  filename      = "${path.module}/lambda/wildcard_remediation.zip"
  timeout       = 30

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.config_alerts.arn
    }
  }
}

resource "aws_lambda_function" "unused_user_remediation" {
  function_name = "unused-user-remediation"
  handler       = "unused_user_key_check.lambda_handler"
  runtime       = "python3.11"
  role          = aws_iam_role.config_lambda_exec_role.arn
  filename      = "${path.module}/lambda/unused_user_key_check.zip"
  timeout       = 30

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.config_alerts.arn
    }
  }
}

##########################
# AWS Config Custom Rules
##########################
resource "aws_config_config_rule" "wildcard_rule" {
  name = "wildcard-permission-rule"
  source {
    owner             = "CUSTOM_LAMBDA"
    source_identifier = aws_lambda_function.wildcard_remediation.arn
  }
  scope {
    compliance_resource_types = ["AWS::IAM::Policy"]
  }
  maximum_execution_frequency = "One_Hour"
}

resource "aws_config_config_rule" "iam_unused_user_rule" {
  name = "iam-unused-user-rule"
  source {
    owner             = "CUSTOM_LAMBDA"
    source_identifier = aws_lambda_function.unused_user_remediation.arn
  }
  scope {
    compliance_resource_types = ["AWS::IAM::User"]
  }
  maximum_execution_frequency = "One_Hour"
}
