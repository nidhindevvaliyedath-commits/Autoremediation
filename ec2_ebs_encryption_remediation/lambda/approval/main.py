import os
import json
import time
import uuid
import urllib.parse
import boto3
from datetime import datetime, timedelta
from botocore.exceptions import ClientError

# --- Clients
dynamodb = boto3.resource("dynamodb")
ses = boto3.client("ses")
lambda_client = boto3.client("lambda")

# --- Env
TABLE_NAME = os.environ.get("APPROVAL_TABLE")                 # ebs-remediation-approvals
FROM_EMAIL = os.environ.get("FROM_EMAIL")
TO_EMAIL = os.environ.get("TO_EMAIL")
APPROVAL_API_BASE = os.environ.get("APPROVAL_API_BASE")       # https://<apigw>
REMEDIATION_FUNCTION_NAME = os.environ.get("REMEDIATION_FUNCTION_NAME")  # ebs-encryption-remediate
TTL_HOURS = int(os.environ.get("APPROVAL_TTL_HOURS", "24"))   # link expiry

table = dynamodb.Table(TABLE_NAME)


def _now_epoch():
    return int(time.time())


def _ttl_epoch(hours):
    return int((datetime.utcnow() + timedelta(hours=hours)).timestamp())


def _make_token():
    return uuid.uuid4().hex


def _build_link(path, **params):
    query = urllib.parse.urlencode(params)
    return f"{APPROVAL_API_BASE}{path}?{query}"


def _send_email(volume_id, instance_id, device, token, reason, az, result_token=None):
    approve_url = _build_link("/approve", token=token)
    reject_url  = _build_link("/reject", token=token)

    subject = f"Approval Needed – Encrypt EBS Volume {volume_id}"
    lines = [
        f"Volume ID: {volume_id}",
        f"Detected reason: {reason}",
        f"AvailabilityZone: {az}",
        f"Instance: {instance_id or 'N/A'}",
        f"Device: {device or 'N/A'}",
        "",
        f"Approve: {approve_url}",
        f"Reject:  {reject_url}",
        "",
        "This link will expire in {} hours.".format(TTL_HOURS),
    ]
    body = "\n".join(lines)

    ses.send_email(
        Source=FROM_EMAIL,
        Destination={"ToAddresses": [TO_EMAIL]},
        Message={
            "Subject": {"Data": subject},
            "Body": {"Text": {"Data": body}}
        }
    )


def _put_pending_item(token, volume_id, instance_id, device, az, reason, result_token):
    item = {
        "token": token,
        "status": "PENDING",
        "created_at": _now_epoch(),
        "ttl": _ttl_epoch(TTL_HOURS),
        "volume_id": volume_id,
        "instance_id": instance_id or "",
        "device": device or "",
        "az": az or "",
        "reason": reason or "NON_COMPLIANT",
    }
    if result_token:
        item["config_result_token"] = result_token

    table.put_item(Item=item)


def _mark_item(token, status, note=None):
    expr = "SET #s = :s"
    names = {"#s": "status"}
    vals = {":s": status}
    if note:
        expr += ", note = :n"
        vals[":n"] = note
    table.update_item(
        Key={"token": token},
        UpdateExpression=expr,
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=vals
    )


def _get_item(token):
    resp = table.get_item(Key={"token": token})
    return resp.get("Item")


def _invoke_remediator(volume_id, result_token=None):
    payload = {
        "action": "REMEDIATE",
        "volume_id": volume_id
    }
    if result_token:
        payload["resultToken"] = result_token

    lambda_client.invoke(
        FunctionName=REMEDIATION_FUNCTION_NAME,
        InvocationType="Event",  # async
        Payload=json.dumps(payload).encode("utf-8")
    )


# -------------------- Event parsing helpers --------------------

def _parse_config_event(event):
    """
    Handles two shapes:
    - AWS Config custom rule Lambda evaluation (invoked directly by Config)
    - EventBridge event with detail from Config compliance change
    Returns: dict with {volume_id, instance_id, device, az, reason, result_token}
    """
    # 1) Direct custom-rule invocation (CUSTOM_LAMBDA)
    if "invokingEvent" in event:
        try:
            invoking = json.loads(event["invokingEvent"])
            ci = invoking.get("configurationItem") or {}
            resource_type = ci.get("resourceType")
            if resource_type != "AWS::EC2::Volume":
                return None
            volume_id = ci.get("resourceId")
            az = ci.get("availabilityZone")
            # Attachments are not in CI; we can leave instance/device blank
            return {
                "volume_id": volume_id,
                "instance_id": None,
                "device": None,
                "az": az,
                "reason": "AWS Config custom rule: NON_COMPLIANT",
                "result_token": event.get("resultToken")
            }
        except Exception:
            return None

    # 2) EventBridge forward of Config compliance change
    if "detail" in event and event.get("source") == "aws.config":
        detail = event["detail"]
        if detail.get("newEvaluationResult", {}).get("complianceType") != "NON_COMPLIANT":
            return None
        # Try to extract volume id from resourceId or resourceName
        vol = detail.get("resourceId") or detail.get("resourceName")
        if not vol:
            return None
        return {
            "volume_id": vol,
            "instance_id": None,
            "device": None,
            "az": None,
            "reason": f"Config rule {detail.get('configRuleName')} NON_COMPLIANT",
            "result_token": None  # not available via EB
        }

    return None


def _parse_cloudtrail_createvolume(event):
    """
    If you also wire CreateVolume events. Extract volumeId and AZ if present.
    """
    if event.get("source") == "aws.ec2" and event.get("detail-type") == "AWS API Call via CloudTrail":
        d = event.get("detail", {})
        if d.get("eventName") == "CreateVolume":
            vol_id = (d.get("responseElements") or {}).get("volumeId")
            az = (d.get("requestParameters") or {}).get("availabilityZone")
            if vol_id:
                return {
                    "volume_id": vol_id,
                    "instance_id": None,
                    "device": None,
                    "az": az,
                    "reason": "CreateVolume event (pre-check)",
                    "result_token": None
                }
    return None


def _handle_detection(event):
    """
    Called when a detection (Config or EB) asks for human approval.
    """
    parsed = (
        _parse_config_event(event) or
        _parse_cloudtrail_createvolume(event)
    )
    if not parsed:
        print("No actionable detection found in event; ignoring.")
        return {"statusCode": 200, "body": json.dumps({"message": "ignored"})}

    token = _make_token()
    _put_pending_item(
        token=token,
        volume_id=parsed["volume_id"],
        instance_id=parsed["instance_id"],
        device=parsed["device"],
        az=parsed["az"],
        reason=parsed["reason"],
        result_token=parsed["result_token"]
    )
    _send_email(
        volume_id=parsed["volume_id"],
        instance_id=parsed["instance_id"],
        device=parsed["device"],
        token=token,
        reason=parsed["reason"],
        az=parsed["az"],
        result_token=parsed["result_token"]
    )
    return {"statusCode": 200, "body": json.dumps({"message": "approval_requested"})}


def _handle_callback(event):
    """
    Handles API Gateway HTTP API callbacks: /approve or /reject?token=...
    """
    # HTTP API (payload v2.0)
    route = (event.get("requestContext") or {}).get("http", {}).get("path", "")
    qs = event.get("queryStringParameters") or {}
    token = qs.get("token")
    if not token:
        return {"statusCode": 400, "body": "Missing token"}

    item = _get_item(token)
    if not item:
        return {"statusCode": 404, "body": "Invalid or expired token"}

    if item.get("status") != "PENDING":
        return {"statusCode": 200, "body": f"Already {item.get('status')}"}

    if route.endswith("/reject"):
        _mark_item(token, "REJECTED")
        return {"statusCode": 200, "body": "Rejected. No action will be taken."}

    # Approve path
    _mark_item(token, "APPROVED")
    volume_id = item["volume_id"]
    result_token = item.get("config_result_token")

    try:
        _invoke_remediator(volume_id, result_token=result_token)
    except ClientError as e:
        _mark_item(token, "ERROR", note=str(e))
        return {"statusCode": 500, "body": "Failed to kick off remediation."}

    return {"statusCode": 200, "body": f"Approved. Remediation started for {volume_id}."}


def lambda_handler(event, context):
    """
    Router:
    - If it's an HTTP callback (/approve or /reject) -> _handle_callback
    - Else treat as a detection event -> _handle_detection
    """
    # Heuristic: HTTP API Gateway v2 events have requestContext.http.method
    rc = event.get("requestContext") or {}
    if rc.get("http"):
        return _handle_callback(event)

    # Otherwise, treat as detector (Config/EB)
    return _handle_detection(event)