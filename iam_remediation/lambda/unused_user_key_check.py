import json
import boto3
import os
import datetime

sns = boto3.client("sns")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
config = boto3.client("config")
iam = boto3.client("iam")

def lambda_handler(event, context):
    invoking_event = json.loads(event["invokingEvent"])
    config_item = invoking_event["configurationItem"]
    resource_type = config_item["resourceType"]
    resource_id = config_item["resourceId"]
    result_token = event["resultToken"]
    username = config_item["resourceName"]
    now = datetime.datetime.now(datetime.timezone.utc)

    try:
        # Check if user has login profile
        user_has_login = True
        try:
            iam.get_login_profile(UserName=username)
        except iam.exceptions.NoSuchEntityException:
            user_has_login = False

        access_keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
        key_active = False
        key_old = False

        for key in access_keys:
            key_age = (now - key["CreateDate"]).days
            if key["Status"] == "Active":
                key_active = True
                if key_age > 90:
                    key_old = True
                    # Remediation: disable the old key
                    iam.update_access_key(
                        UserName=username,
                        AccessKeyId=key["AccessKeyId"],
                        Status="Inactive"
                    )

        # Compliance logic
        if not user_has_login and not access_keys:
            compliance_type = "COMPLIANT"
            annotation = "User unused: no console login or access keys."
        elif key_old:
            compliance_type = "NON_COMPLIANT"
            annotation = "Access key older than 90 days and was disabled."
        elif not key_active and not user_has_login:
            compliance_type = "NON_COMPLIANT"
            annotation = "User has not used access keys or login recently."
        else:
            compliance_type = "COMPLIANT"
            annotation = "User is in use or compliant."

        if compliance_type == "NON_COMPLIANT":
            sns.publish(
                TopicArn=SNS_TOPIC_ARN,
                Subject="AWS Config Auto Remediation Alert",
                Message=f"Remediation performed for {resource_type} {resource_id}: {annotation}"
            )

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
                "ComplianceResourceType": resource_type,
                "ComplianceResourceId": resource_id,
                "ComplianceType": compliance_type,
                "Annotation": annotation[:256],
                "OrderingTimestamp": config_item["configurationItemCaptureTime"]
            }
        ],
        ResultToken=result_token
    )
