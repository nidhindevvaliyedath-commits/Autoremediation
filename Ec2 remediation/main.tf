provider "aws" {
  region = "us-east-1" # Change to your preferred region
}

#-----------------------------
# Random suffix for unique bucket name
#-----------------------------
resource "random_id" "suffix" {
  byte_length = 4
}

#-----------------------------
# S3 Bucket for AWS Config Logs
#-----------------------------
resource "aws_s3_bucket" "config_logs" {
  bucket = "ec2-remediation-config-logs-${random_id.suffix.hex}"
  #acl    = "private"
}

resource "aws_s3_bucket_policy" "config_logs_policy" {
  bucket = aws_s3_bucket.config_logs.id

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Sid       = "AWSConfigBucketPermissionsCheck",
        Effect    = "Allow",
        Principal = {
          Service = "config.amazonaws.com"
        },
        Action = "s3:GetBucketAcl",
        Resource = aws_s3_bucket.config_logs.arn
      },
      {
        Sid       = "AWSConfigBucketDelivery",
        Effect    = "Allow",
        Principal = {
          Service = "config.amazonaws.com"
        },
        Action = "s3:PutObject",
        Resource = "${aws_s3_bucket.config_logs.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*",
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

#-----------------------------
# IAM Role for AWS Config
#-----------------------------
resource "aws_iam_role" "config_role" {
  name = "ec2-remediation-config-role"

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
  name = "ec2-remediation-config-policy"
  role = aws_iam_role.config_role.id

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "s3:PutObject",
          "s3:GetBucketAcl",
          "s3:GetBucketLocation"
        ],
        Resource = "${aws_s3_bucket.config_logs.arn}/*"
      },
       {
        Effect = "Allow",
        Action = [
          "config:Put*",
          "config:Describe*",
          "config:Get*",
          "ec2:Describe*",
          "iam:Get*",
          "iam:List*",
          "cloudtrail:DescribeTrails",
          "cloudtrail:GetTrailStatus",
          "cloudtrail:LookupEvents"
        ],
        Resource = "*"
      }
    ]
  })
}

#-----------------------------
# AWS Config Recorder & Channel
#-----------------------------
resource "aws_config_configuration_recorder" "main" {
  name     = "ec2-remediation-recorder"
  role_arn = aws_iam_role.config_role.arn
}

resource "aws_config_delivery_channel" "main" {
  name           = "ec2-remediation-delivery-channel"
  s3_bucket_name = aws_s3_bucket.config_logs.bucket

  depends_on = [
    aws_config_configuration_recorder.main,
    aws_s3_bucket_policy.config_logs_policy
  ]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.main]
}

#-----------------------------
# SNS Topic and Email Notification
#-----------------------------
resource "aws_sns_topic" "ec2_remediation_sns" {
  name = "ec2-remediation-sns-topic"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.ec2_remediation_sns.arn
  protocol  = "email"
  endpoint  = "capstoneproject7@outlook.com" # Replace with your email
}

#-----------------------------
# IAM Role for Lambda
#-----------------------------
resource "aws_iam_role" "lambda_role" {
  name = "ec2-remediation-lambda-role"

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

resource "aws_iam_policy" "lambda_policy" {
  name = "ec2-remediation-lambda-policy"

  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "ec2:DescribeInstances",
          "ec2:DescribeNetworkInterfaces",
          "ec2:DisassociateAddress",
          "ec2:StartInstances",
          "ec2:DescribeAddresses",
          "ec2:StopInstances"
        ],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = "sns:Publish",
        Resource = aws_sns_topic.ec2_remediation_sns.arn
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
          "kms:RetireGrant"
        ],
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_policy_attach" {
  role       = aws_iam_role.lambda_role.name
  policy_arn = aws_iam_policy.lambda_policy.arn
}

#-----------------------------
# Lambda Function
#-----------------------------
data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "lambda/ec2_remediate_public_ip.py"
  output_path = "lambda/ec2_remediate_public_ip.zip"
}

resource "aws_lambda_function" "remediation_lambda" {
  function_name = "ec2-remediation-lambda"
  role          = aws_iam_role.lambda_role.arn
  handler       = "ec2_remediate_public_ip.lambda_handler"
  runtime       = "python3.12"

  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.ec2_remediation_sns.arn
    }
  }
}

#-----------------------------
# EventBridge Rule and Permission
#-----------------------------
resource "aws_cloudwatch_event_rule" "event_rule" {
  name        = "ec2-remediation-event-rule"
  description = "Triggers Lambda on EC2 public IP non-compliance"

  event_pattern = jsonencode({
    source = ["aws.config"],
    "detail-type" = ["Config Rules Compliance Change"],
    detail = {
      configRuleName = ["ec2-remediation-config-rule"],
      newEvaluationResult = {
        complianceType = ["NON_COMPLIANT"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "event_target" {
  rule      = aws_cloudwatch_event_rule.event_rule.name
  target_id = "ec2-remediation-lambda-target"
  arn       = aws_lambda_function.remediation_lambda.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation_lambda.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.event_rule.arn
}

#-----------------------------
# AWS Config Rule to Detect EC2 Public IP
#-----------------------------
resource "aws_config_config_rule" "config_rule" {
  name = "ec2-remediation-config-rule"

  source {
    owner             = "AWS"
    source_identifier = "EC2_INSTANCE_NO_PUBLIC_IP"
  }

  scope {
    compliance_resource_types = ["AWS::EC2::Instance"]
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}
