import boto3
import os
import json

ec2 = boto3.client('ec2')
sns = boto3.client('sns')
SNS_TOPIC_ARN = os.environ['SNS_TOPIC_ARN']

# Ports you want to block if exposed to 0.0.0.0/0
BLOCKED_PORTS = [22, 3389]  # SSH and RDP

def lambda_handler(event, context):
    print("Event received:")
    print(json.dumps(event, indent=2))

    try:
        raw_resource = event["detail"]["resourceId"]
        sg_id = raw_resource.split("/")[-1] if "/" in raw_resource else raw_resource
        print(f"Target Security Group: {sg_id}")
    except Exception as e:
        error_msg = f"Could not extract SG ID: {e}"
        print(error_msg)
        sns.publish(TopicArn=SNS_TOPIC_ARN, Message=error_msg, Subject="SG Remediation Error")
        return {"status": "error", "message": error_msg}

    try:
        response = ec2.describe_security_groups(GroupIds=[sg_id])
        sg = response["SecurityGroups"][0]
        permissions_to_revoke = []

        for permission in sg.get("IpPermissions", []):
            ip_ranges = permission.get("IpRanges", [])
            open_ranges = [ip for ip in ip_ranges if ip.get("CidrIp") == "0.0.0.0/0"]

            proto = permission["IpProtocol"]
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")

            # Determine if this permission should be revoked
            should_revoke = False

            if proto == "-1":  # All traffic
                should_revoke = True
            elif proto == "tcp" and from_port == to_port and from_port in BLOCKED_PORTS:
                should_revoke = True

            if should_revoke and open_ranges:
                permission_entry = {
                    "IpProtocol": proto,
                    "IpRanges": open_ranges
                }
                if proto != "-1":
                    permission_entry["FromPort"] = from_port
                    permission_entry["ToPort"] = to_port

                permissions_to_revoke.append(permission_entry)

        if permissions_to_revoke:
            print("Revoking the following ingress rules:")
            print(json.dumps(permissions_to_revoke, indent=2))
            ec2.revoke_security_group_ingress(GroupId=sg_id, IpPermissions=permissions_to_revoke)
            msg = f"Revoked insecure rules (0.0.0.0/0) from SG: {sg_id}"
        else:
            msg = f"No insecure open rules (SSH/RDP/All) found in SG: {sg_id}"

        print(msg)
        sns.publish(TopicArn=SNS_TOPIC_ARN, Message=msg, Subject="SG Auto-Remediation")
        return {"status": "success", "message": msg}

    except Exception as e:
        error_msg = f"Failed to process SG {sg_id}: {e}"
        print(error_msg)
        sns.publish(TopicArn=SNS_TOPIC_ARN, Message=error_msg, Subject="SG Remediation Failed")
        return {"status": "error", "message": error_msg}
