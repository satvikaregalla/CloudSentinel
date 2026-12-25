# CloudSentinel

Rule-based AWS security event monitoring (no machine learning).

```mermaid
flowchart LR
  A[AWS activity] --> T[CloudTrail] --> E[EventBridge] --> L[Lambda detector]
  T --> S3[(S3 logs)]
  L --> D[(DynamoDB)] --> UI[Streamlit]
  L --> N[SNS email]
  L --> W[CloudWatch logs and alarm]
```

**Status:** tested locally only. The AWS template has not been deployed.

## Run locally (PowerShell)
    py -3.13 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
    .\.venv\Scripts\python.exe -m pytest
    .\.venv\Scripts\python.exe scripts\simulate.py
    .\.venv\Scripts\python.exe -m streamlit run dashboard\app.py

## Deploy to us-east-1
Needs AWS CLI v2, AWS SAM CLI, and temporary credentials (`aws configure sso`; never access keys in code).
Deploying needs rights to create CloudFormation, IAM roles, Lambda, DynamoDB, SNS, EventBridge, CloudTrail, S3, CloudWatch and Budgets resources. Check current pricing and your Free Plan first. A budget alerts you; it does not stop spending.

    aws sso login --profile sentinel
    sam build -t infrastructure\template.yaml
    sam deploy --guided --profile sentinel --region us-east-1 --capabilities CAPABILITY_IAM

Use stack name `cloudsentinel`. Then confirm the SNS subscription email.

Send simulated events through AWS (this writes to DynamoDB and sends real emails marked SIMULATED):

    $env:AWS_PROFILE="sentinel"; $env:AWS_DEFAULT_REGION="us-east-1"
    .\.venv\Scripts\python.exe scripts\simulate.py --function <FunctionName output>

Dashboard on AWS data (run locally; identity needs only dynamodb:Scan and dynamodb:UpdateItem on the table):

    $env:TABLE_NAME="<TableName output>"; $env:DASHBOARD_PASSWORD="<choose one>"
    .\.venv\Scripts\python.exe -m streamlit run dashboard\app.py

## Cleanup
Empty the bucket (BucketName output) in the S3 console, then:

    sam delete --stack-name cloudsentinel --profile sentinel --region us-east-1

Check that the trail, table and bucket are gone. To recover, deploy again (old data is not restored).

## Limitations
- Simultaneous or out-of-order failed sign-ins can be undercounted; simultaneous duplicates could email twice.
- Read-only API calls are not delivered by this EventBridge rule, including root read calls.
- After Lambda retries are exhausted an event is dropped (no dead-letter queue); the alarm reports errors.
- The dashboard scans the whole table and has one shared password. Do not host it publicly with real data.
- Rule event names live in both `config.json` and `template.yaml`; change both.
- Single account; expect false positives.

## Resume description (use after you have deployed and verified it)
Built a serverless AWS security monitoring pipeline (CloudTrail, EventBridge, Lambda, DynamoDB, SNS) in Python with configurable risk scoring and a Streamlit dashboard.

## Demo video outline
Problem, architecture, run the simulator, show the email alert, filter and resolve an incident, state limitations.
