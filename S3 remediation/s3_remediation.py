import boto3
import os
import json
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

s3 = boto3.client('s3')
config = boto3.client('config')
sns = boto3.client('sns')
sns_topic_arn = os.environ['SNS_TOPIC_ARN']

def lambda_handler(event, context):
    logger.info("Event received: %s", json.dumps(event))

    try:
        rule_name = event['detail']['configRuleName']
        result = event['detail']['newEvaluationResult']
        bucket_name = result['evaluationResultIdentifier']['evaluationResultQualifier']['resourceId']

        # Remove policy if exists
        try:
            s3.delete_bucket_policy(Bucket=bucket_name)
            logger.info(f"Deleted bucket policy from {bucket_name}")
        except s3.exceptions.from_code("NoSuchBucketPolicy"):
            logger.info(f"No bucket policy to delete on {bucket_name}")

        # Set ACL to private
        s3.put_bucket_acl(Bucket=bucket_name, ACL='private')
        logger.info(f"Set ACL to private for {bucket_name}")

        # Send SNS Notification
        sns.publish(
            TopicArn=sns_topic_arn,
            Subject="Remediated Public Access",
            Message=f"S3 bucket {bucket_name} was public and has been remediated."
        )

        # Report compliance back to AWS Config
        config.put_evaluations(
            Evaluations=[
                {
                    'ComplianceResourceType': 'AWS::S3::Bucket',
                    'ComplianceResourceId': bucket_name,
                    'ComplianceType': 'COMPLIANT',
                    'Annotation': 'Public access remediated by Lambda.',
                    'OrderingTimestamp': result['resultRecordedTime']
                }
            ],
            ResultToken=event['detail']['resultToken']
        )
        logger.info("Compliance updated to COMPLIANT")

    except Exception as e:
        logger.error("Error during remediation: %s", str(e))
        raise