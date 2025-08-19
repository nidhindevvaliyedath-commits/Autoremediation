import boto3
import os
import json

rds = boto3.client('rds')
sns = boto3.client('sns')
config = boto3.client('config')

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
CONFIG_RULE_NAME = os.environ.get("AWS_CONFIG_RULE_NAME", "custom-rds-public-check")

def lambda_handler(event, context):
    print("Received event:", json.dumps(event))
    
    try:
        rds_instances = rds.describe_db_instances()['DBInstances']
    except Exception as e:
        print(f"Error fetching RDS instances: {e}")
        return

    for instance in rds_instances:
        db_instance_id = instance['DBInstanceIdentifier']
        db_instance_arn = instance['DBInstanceArn']
        create_time = instance['InstanceCreateTime']
        public_access = instance['PubliclyAccessible']

        # Get existing tags
        tags = {}
        try:
            tag_response = rds.list_tags_for_resource(ResourceName=db_instance_arn)
            tags = {tag['Key']: tag['Value'] for tag in tag_response['TagList']}
        except Exception as e:
            print(f"Error getting tags for {db_instance_id}: {e}")

        if tags.get("RemediationStarted", "").lower() == "true":
            print(f"Skipping {db_instance_id} - already remediated.")
            continue

        if public_access:
            print(f"Remediating public access for: {db_instance_id}")
            
            # Tag to prevent reprocessing
            try:
                rds.add_tags_to_resource(
                    ResourceName=db_instance_arn,
                    Tags=[{'Key': 'RemediationStarted', 'Value': 'true'}]
                )
            except Exception as e:
                print(f"Error tagging {db_instance_id}: {e}")

            try:
                rds.modify_db_instance(
                    DBInstanceIdentifier=db_instance_id,
                    PubliclyAccessible=False,
                    ApplyImmediately=True
                )
                print(f"Successfully disabled public access on {db_instance_id}")
            except Exception as e:
                print(f"Failed to modify RDS instance {db_instance_id}: {e}")
                continue

            # Send SNS alert
            if SNS_TOPIC_ARN:
                try:
                    sns.publish(
                        TopicArn=SNS_TOPIC_ARN,
                        Subject="RDS Remediation - Public Access Disabled",
                        Message=f"Public access disabled for RDS instance: {db_instance_id}"
                    )
                except Exception as e:
                    print(f"Failed to send SNS notification: {e}")

            # Report COMPLIANT if resultToken exists
            result_token = event.get("resultToken")
            if result_token:
                try:
                    config.put_evaluations(
                        Evaluations=[
                            {
                                'ComplianceResourceType': 'AWS::RDS::DBInstance',
                                'ComplianceResourceId': db_instance_id,
                                'ComplianceType': 'COMPLIANT',
                                'Annotation': 'Remediated by Lambda function',
                                'OrderingTimestamp': create_time
                            }
                        ],
                        ResultToken=result_token
                    )
                    print(f"Reported COMPLIANT to AWS Config for {db_instance_id}")
                except Exception as e:
                    print(f"Error reporting compliance: {e}")
            else:
                print("No resultToken found — skipping Config compliance report.")

            # ✅ Force rule re-evaluation
            try:
                config.start_config_rules_evaluation(
                    ConfigRuleNames=[CONFIG_RULE_NAME]
                )
                print(f"Triggered AWS Config re-evaluation for rule: {CONFIG_RULE_NAME}")
            except Exception as e:
                print(f"Failed to trigger rule re-evaluation: {e}")