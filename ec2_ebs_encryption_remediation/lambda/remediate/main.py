import boto3
import os
import datetime
from botocore.exceptions import ClientError

ec2 = boto3.client('ec2')
sns = boto3.client('sns')
config = boto3.client('config')

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")


def _publish_sns(subject: str, message: str):
    if not SNS_TOPIC_ARN:
        print("SNS_TOPIC_ARN not set; skipping SNS publish.")
        return
    try:
        sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject, Message=message)
    except Exception as e:
        print(f"SNS publish failed: {e}")


def _safe_put_config(volume_id: str, compliance_type: str, annotation: str, result_token: str | None):
    """
    Put evaluation only when we actually have a Config resultToken.
    In EventBridge/approval path there usually isn't one.
    """
    if not result_token:
        print("No Config resultToken present; skipping Config.put_evaluations().")
        return
    try:
        config.put_evaluations(
            Evaluations=[{
                'ComplianceResourceType': 'AWS::EC2::Volume',
                'ComplianceResourceId': volume_id,
                'ComplianceType': compliance_type,
                'Annotation': annotation,
                'OrderingTimestamp': datetime.datetime.now()
            }],
            ResultToken=result_token
        )
        print(f"Reported {compliance_type} for volume {volume_id}")
    except Exception as e:
        print(f"Config reporting failed: {str(e)}")


def _region_from_az(az: str | None) -> str | None:
    if not az:
        return None
    # Typical AZ format 'us-east-1a' -> region 'us-east-1'
    return az[:-1]


def _remediate_volume(vol: dict, result_token: str | None):
    volume_id = vol['VolumeId']
    encrypted = vol.get('Encrypted', False)
    if encrypted:
        print(f"Volume {volume_id} already encrypted. Skipping.")
        _safe_put_config(volume_id, 'COMPLIANT', 'Already encrypted.', result_token)
        return

    # Idempotency: skip if flow already started
    tags = {t['Key']: t['Value'] for t in vol.get('Tags', [])}
    if tags.get("RemediationStarted", "").lower() == "true":
        print(f"Volume {volume_id} already being remediated. Skipping.")
        return

    # Early tag to avoid reprocessing
    try:
        ec2.create_tags(
            Resources=[volume_id],
            Tags=[{'Key': 'RemediationStarted', 'Value': 'true'}]
        )
        print(f"Tagged volume {volume_id} as 'RemediationStarted=true'")
    except ClientError as e:
        print(f"Failed to tag volume {volume_id}: {e}")

    attachments = vol.get('Attachments', [])
    instance_id = attachments[0]['InstanceId'] if attachments else None
    device = attachments[0]['Device'] if attachments else None
    az = vol['AvailabilityZone']
    vol_type = vol['VolumeType']

    try:
        # 1) Snapshot original (unencrypted) volume
        snapshot = ec2.create_snapshot(
            VolumeId=volume_id,
            Description="Snapshot for encryption remediation"
        )
        snapshot_id = snapshot['SnapshotId']
        print(f"Created snapshot {snapshot_id} from volume {volume_id}")

        waiter = ec2.get_waiter('snapshot_completed')
        waiter.wait(SnapshotIds=[snapshot_id])
        print(f"Snapshot {snapshot_id} completed")

        # 2) Copy & encrypt snapshot
        source_region = _region_from_az(az) or ec2.meta.region_name
        encrypted_snapshot = ec2.copy_snapshot(
            SourceSnapshotId=snapshot_id,
            SourceRegion=source_region,
            Encrypted=True,
            Description="Encrypted snapshot"
        )
        encrypted_snapshot_id = encrypted_snapshot['SnapshotId']
        print(f"Encrypted snapshot copy: {encrypted_snapshot_id}")

        waiter.wait(SnapshotIds=[encrypted_snapshot_id])
        print(f"Encrypted snapshot {encrypted_snapshot_id} completed")

        # 3) Create encrypted volume from encrypted snapshot
        new_volume = ec2.create_volume(
            SnapshotId=encrypted_snapshot_id,
            AvailabilityZone=az,
            VolumeType=vol_type,
            Encrypted=True
        )
        new_volume_id = new_volume['VolumeId']
        print(f"New encrypted volume: {new_volume_id}")

        vol_waiter = ec2.get_waiter('volume_available')
        vol_waiter.wait(VolumeIds=[new_volume_id])

        # 4) If attached, detach old and attach new (stop/start if it's the root)
        if instance_id and device:
            print(f"Remediating volume attached to instance {instance_id} at {device}")

            is_root = device in ["/dev/xvda", "/dev/sda1"]
            if is_root:
                print(f"Stopping instance {instance_id} (root device replacement)")
                ec2.stop_instances(InstanceIds=[instance_id])
                ec2.get_waiter('instance_stopped').wait(InstanceIds=[instance_id])

            # Detach old
            try:
                ec2.detach_volume(VolumeId=volume_id, InstanceId=instance_id, Force=True)
                vol_waiter.wait(VolumeIds=[volume_id])
                print(f"Detached original volume {volume_id}")
            except ClientError as e:
                print(f"Detach failed for {volume_id}: {e}")
                raise

            # Attach new
            ec2.attach_volume(VolumeId=new_volume_id, InstanceId=instance_id, Device=device)
            print(f"Attached new volume {new_volume_id} to {instance_id} at {device}")

            if is_root:
                ec2.start_instances(InstanceIds=[instance_id])
                print(f"Started instance {instance_id}")

        # 5) Delete old volume
        try:
            ec2.delete_volume(VolumeId=volume_id)
            print(f"Deleted original volume {volume_id}")
        except ClientError as e:
            print(f"Failed to delete original volume {volume_id}: {e}")
            # continue anyway

        # 6) Tag new volume as remediated
        try:
            ec2.create_tags(
                Resources=[new_volume_id],
                Tags=[{'Key': 'Remediated', 'Value': 'true'}]
            )
        except ClientError as e:
            print(f"Failed to tag new volume {new_volume_id}: {e}")

        # 7) Notify
        _publish_sns(
            subject="EBS Encryption Remediation",
            message=f"Volume {volume_id} was replaced with encrypted volume {new_volume_id} "
                    f"on instance {instance_id or 'N/A'} at {device or 'N/A'}"
        )

        # 8) Verify deletion & report to Config (if token is available)
        try:
            ec2.describe_volumes(VolumeIds=[volume_id])
            volume_deleted = False
        except ClientError as e:
            volume_deleted = "InvalidVolume.NotFound" in str(e)

        if volume_deleted:
            compliance_type = 'NOT_APPLICABLE'
            annotation = 'Volume deleted after remediation.'
        else:
            compliance_type = 'COMPLIANT'
            annotation = 'Volume encrypted successfully.'

        _safe_put_config(volume_id, compliance_type, annotation, result_token)

    except Exception as e:
        print(f"Remediation failed for {volume_id}: {str(e)}")
        _publish_sns(
            subject="EBS Encryption Remediation FAILED",
            message=f"Volume {volume_id} remediation failed: {e}"
        )
        # Optional: report failure as NON_COMPLIANT if token exists
        _safe_put_config(volume_id, 'NON_COMPLIANT', f"Remediation failed: {e}", result_token)


def lambda_handler(event, context):
    """
    Two modes:
    1) Approval path (recommended): event like {"action": "REMEDIATE", "volume_id": "...", "resultToken": "...?"}
       -> Only remediate that specific volume.
    2) Legacy scan path: No volume_id provided -> remediate all unencrypted volumes found.
    """
    print("Received event:", event)

    payload_volume = None
    result_token = None

    if isinstance(event, dict) and event.get("action") == "REMEDIATE" and event.get("volume_id"):
        payload_volume = event["volume_id"]
        result_token = event.get("resultToken")
    else:
        # If invoked by Config custom rule directly, resultToken may be present
        result_token = event.get("resultToken")

    # Gather target volumes
    if payload_volume:
        try:
            resp = ec2.describe_volumes(VolumeIds=[payload_volume])
            volumes = resp.get('Volumes', [])
        except ClientError as e:
            print(f"DescribeVolumes failed for {payload_volume}: {e}")
            return
    else:
        resp = ec2.describe_volumes(Filters=[{"Name": "encrypted", "Values": ["false"]}])
        volumes = resp.get('Volumes', [])

    if not volumes:
        print("No target volumes to remediate.")
        return

    for vol in volumes:
        _remediate_volume(vol, result_token)