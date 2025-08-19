import boto3
import os
import json
from botocore.exceptions import ClientError

ec2 = boto3.client('ec2')
sns = boto3.client('sns')

def lambda_handler(event, context):
    print("Event received:", json.dumps(event))

    instance_id = event['detail']['resourceId']
    print(f"Checking EC2 instance: {instance_id}")

    try:
        response = ec2.describe_instances(InstanceIds=[instance_id])
        for reservation in response['Reservations']:
            for instance in reservation['Instances']:
                public_ip = instance.get('PublicIpAddress')
                if public_ip:
                    print(f"Public IP detected: {public_ip}")

                    # Stop the instance
                    print(f"Stopping instance {instance_id}...")
                    ec2.stop_instances(InstanceIds=[instance_id])
                    waiter = ec2.get_waiter('instance_stopped')
                    waiter.wait(InstanceIds=[instance_id])
                    print("Instance stopped.")

                    # Try to disassociate public IP (works only for Elastic IPs)
                    try:
                        addr_info = ec2.describe_addresses(PublicIps=[public_ip])
                        if addr_info['Addresses']:
                            association_id = addr_info['Addresses'][0].get('AssociationId')
                            if association_id:
                                print(f"Disassociating Elastic IP: {association_id}")
                                ec2.disassociate_address(AssociationId=association_id)
                                print("Disassociation successful.")
                            else:
                                print("Elastic IP found but no association ID.")
                        else:
                            print("No address found for the given IP.")

                    except ClientError as e:
                        if e.response['Error']['Code'] == 'InvalidAddress.NotFound':
                            print("Public IP is auto-assigned. Cannot disassociate.")
                        else:
                            raise

                    # Start the instance again
                    print(f"Starting instance {instance_id}...")
                    ec2.start_instances(InstanceIds=[instance_id])
                    print("Instance started.")

                    # Send notification
                    msg = f"""EC2 Public IP Remediation:
Instance: {instance_id}
Public IP: {public_ip}

Action Taken:
- Instance stopped
- Public IP disassociated (if Elastic IP)
- Instance started
"""
                    sns.publish(
                        TopicArn=os.environ['SNS_TOPIC_ARN'],
                        Subject="EC2 Public IP Auto-Remediation",
                        Message=msg
                    )
                    return {"status": "remediated"}

        print("No public IP found. No remediation required.")
        return {"status": "no remediation needed"}

    except Exception as e:
        print(f"ERROR: {str(e)}")
        raise
