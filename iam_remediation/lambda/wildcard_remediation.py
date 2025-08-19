import json
import boto3
import os

config = boto3.client("config")
iam = boto3.client("iam")
sns = boto3.client("sns")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")

def lambda_handler(event, context):
    invoking_event = json.loads(event['invokingEvent'])
    result_token = event['resultToken']
    config_item = invoking_event['configurationItem']
    policy_arn = config_item['ARN']
    resource_id = config_item['resourceId']
    resource_type = config_item['resourceType']

    try:
        version_id = iam.get_policy(PolicyArn=policy_arn)['Policy']['DefaultVersionId']
        policy_version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
        document = policy_version['PolicyVersion']['Document']

        non_compliant = False
        for statement in document.get("Statement", []):
            if "*" in str(statement.get("Action", "")) or "*" in str(statement.get("Resource", "")):
                non_compliant = True
                break

        if non_compliant:
            entities = iam.list_entities_for_policy(PolicyArn=policy_arn)
            for role in entities.get("PolicyRoles", []):
                iam.detach_role_policy(RoleName=role["RoleName"], PolicyArn=policy_arn)
            for user in entities.get("PolicyUsers", []):
                iam.detach_user_policy(UserName=user["UserName"], PolicyArn=policy_arn)

            compliance_type = "NON_COMPLIANT"
            annotation = "Wildcard permission found and remediated"
            sns.publish(
                TopicArn=SNS_TOPIC_ARN,
                Subject="AWS Config Auto Remediation Alert",
                Message=f"Remediation performed for {resource_type} {resource_id}: {annotation}"
            )
        else:
            compliance_type = "COMPLIANT"
            annotation = "No wildcard permissions found"

    except Exception as e:
        compliance_type = "NON_COMPLIANT"
        annotation = f"Exception occurred: {str(e)}"
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="AWS Config Remediation Error",
            Message=f"Remediation failed for {resource_type} {resource_id}: {str(e)}"
        )

    config.put_evaluations(
        Evaluations=[
            {
                "ComplianceResourceType": config_item['resourceType'],
                "ComplianceResourceId": config_item['resourceId'],
                "ComplianceType": compliance_type,
                "Annotation": annotation[:256],
                "OrderingTimestamp": config_item['configurationItemCaptureTime']
            }
        ],
        ResultToken=result_token
    )
