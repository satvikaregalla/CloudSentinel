# Test report

Environment: Linux, Python 3.12.3. `pytest`: 16 passed. `cfn-lint` on the template: no errors.

Covered locally: rules, root use, repeated failures, duplicates, invalid events, simulated database and SNS failures, dashboard load and severity filter.

**Not tested:** Windows, any AWS deployment, real CloudTrail/EventBridge delivery, DynamoDB, SNS email, IAM permissions, CloudWatch alarm. No screenshots yet.
