import boto3
import json

rds = boto3.client('rds')
config = boto3.client('config')

def evaluate_compliance(db_instance):
    if db_instance['PubliclyAccessible']:
        return 'NON_COMPLIANT'
    return 'COMPLIANT'

def lambda_handler(event, context):
    print("Received event:", json.dumps(event))

    invoking_event = json.loads(event['invokingEvent'])
    result_token = event['resultToken']

    try:
        rds_instances = rds.describe_db_instances()['DBInstances']
    except Exception as e:
        print(f"Error describing RDS instances: {e}")
        return

    evaluations = []

    for db in rds_instances:
        db_id = db['DBInstanceIdentifier']
        compliance_type = evaluate_compliance(db)

        evaluations.append({
            'ComplianceResourceType': 'AWS::RDS::DBInstance',
            'ComplianceResourceId': db_id,
            'ComplianceType': compliance_type,
            'OrderingTimestamp': db['InstanceCreateTime'],
            'Annotation': f"Instance is {'' if compliance_type == 'NON_COMPLIANT' else 'not '}publicly accessible"
        })

        print(f"{db_id}: {compliance_type}")

    # Report back to AWS Config
    try:
        config.put_evaluations(
            Evaluations=evaluations,
            ResultToken=result_token
        )
        print("Successfully sent evaluations to AWS Config")
    except Exception as e:
        print(f"Error putting evaluations: {e}")
