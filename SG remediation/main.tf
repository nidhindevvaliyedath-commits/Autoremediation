provider "aws" {
  region = "us-east-1"
}

data "aws_caller_identity" "current" {}

# ----------------------------------------
# SNS Topic
# ----------------------------------------
resource "aws_sns_topic" "remediation_alerts" {
  name = "sg-remediation-alerts"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.remediation_alerts.arn
  protocol  = "email"
  endpoint  = "capstoneproject7@outlook.com" # <<-- Change this to your email
}

# ----------------------------------------
# IAM Role for Lambda
# ----------------------------------------
resource "aws_iam_role" "lambda_exec" {
  name = "sg-remediation-lambda-role"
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
  name = "sg-remediation-policy"
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Action = [
          "ec2:DescribeSecurityGroups",
          "ec2:RevokeSecurityGroupIngress"
        ],
        Resource = "*"
      },
      {
        Effect = "Allow",
        Action = "sns:Publish",
        Resource = aws_sns_topic.remediation_alerts.arn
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

resource "aws_iam_role_policy_attachment" "lambda_attach" {
  role       = aws_iam_role.lambda_exec.name
  policy_arn = aws_iam_policy.lambda_policy.arn
}

# ----------------------------------------
# Lambda Function
# ----------------------------------------
resource "aws_lambda_function" "sg_remediation" {
  function_name = "sg-remediation"
  filename      = "lambda/sg_remediation.zip"
  handler       = "sg_remediation.lambda_handler"
  runtime       = "python3.11"
  source_code_hash = filebase64sha256("lambda/sg_remediation.zip")
  role          = aws_iam_role.lambda_exec.arn
  timeout       = 60

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.remediation_alerts.arn
    }
  }
}

# ----------------------------------------
# EventBridge Rule to trigger Lambda
# ----------------------------------------
resource "aws_cloudwatch_event_rule" "config_sg_event" {
  name        = "config-sg-compliance-change"
  description = "Triggers SG remediation on NON_COMPLIANT result"
  event_pattern = jsonencode({
    source = ["aws.config"],
    "detail-type" = ["Config Rules Compliance Change"],
    detail = {
      configRuleName = ["restricted-ssh", "vpc-sg-port-restriction-check"],
      newEvaluationResult = {
        complianceType = ["NON_COMPLIANT"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "sg_target" {
  rule      = aws_cloudwatch_event_rule.config_sg_event.name
  target_id = "LambdaSgRemediation"
  arn       = aws_lambda_function.sg_remediation.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.sg_remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.config_sg_event.arn
}

# ----------------------------------------
# AWS Config Setup (Recorder, Channel, Role)
# ----------------------------------------
resource "aws_iam_role" "aws_config_role" {
  name = "aws-config-recorder-role"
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
  name = "aws-config-policy"
  role = aws_iam_role.aws_config_role.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect = "Allow",
      Action = [
        "s3:*",
        "sns:*",
        "ec2:Describe*",
        "config:*"
      ],
      Resource = "*"
    }]
  })
}

resource "aws_s3_bucket" "config_logs" {
  bucket = "config-logs-${data.aws_caller_identity.current.account_id}"
}

resource "aws_config_configuration_recorder" "main" {
  name     = "default"
  role_arn = aws_iam_role.aws_config_role.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = false
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "default"
  s3_bucket_name = aws_s3_bucket.config_logs.bucket
  depends_on = [aws_config_configuration_recorder.main]

}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# ----------------------------------------
# AWS Config Rule (restricted-ssh)
# ----------------------------------------
resource "aws_config_config_rule" "restricted_ssh" {
  name = "restricted-ssh"
  source {
    owner             = "AWS"
    source_identifier = "INCOMING_SSH_DISABLED"
  }

  scope {
    compliance_resource_types = ["AWS::EC2::SecurityGroup"]
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# ----------------------------------------
# AWS Config Rule: vpc-sg-port-restriction-check
# ----------------------------------------
resource "aws_config_config_rule" "vpc_sg_port_restriction_check" {
  name = "vpc-sg-port-restriction-check"
  source {
    owner             = "AWS"
    source_identifier = "VPC_SG_OPEN_ONLY_TO_AUTHORIZED_PORTS"
  }

  scope {
    compliance_resource_types = ["AWS::EC2::SecurityGroup"]
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}
