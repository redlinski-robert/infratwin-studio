# AWS S3 US-EAST-1 Service Disruption (2017-02-28)

- **Case ID:** `aws-2017-s3-outage` (`v1.0.0`)
- **Reconstruction Scope:** `partial_reconstruction` (`completeness_status: partial`)
- **Primary Source:**
  - [Summary of the Amazon S3 Service Disruption in the Northern Virginia (US-EAST-1) Region](https://aws.amazon.com/message/41926/) (Amazon Web Services, 2017-03-02)

## Validated Aspects
- Cascading impact of S3 Index and Placement subsystem capacity loss across S3 APIs, EC2 new instance launches, EBS hydration, AWS Lambda, and the S3 Management Console.
- Hidden administrative dependency of the AWS Service Health Dashboard on S3 US-EAST-1 (verified via counterfactual decoupling in sensitivity analysis).
- Explicit negative-control isolation: already-running EC2 instances and other AWS regions remain operational.

## Explicitly Unsupported
- Cold-start S3 index rebuild recovery duration (~4h 17m) (`UNSUPPORTED`).
