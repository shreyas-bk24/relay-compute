# Relay demo access API

Lets visitors to the Relay site request access to the live demo on EC2, which stays behind an IP allowlist.

1. A visitor fills in the form on the site. The API records their IP as API Gateway sees it, so they don't type it.
2. You get an email with their name, email, company, IP and reason, plus a review link.
3. The review link opens a page with **Approve** and **Reject** buttons. It's a form post, so mail scanners that prefetch links can't approve anything. Each link works once.
4. On approve, the Lambda adds `<their IP>/32` to the demo security group on the demo ports for 48 hours. The visitor's page then shows the demo link.
5. Every 15 minutes a scheduled run removes access that has expired.

Stack: API Gateway HTTP API → one Python Lambda → DynamoDB, with SES for the email. It fits easily in the free tier.

## Before you deploy

- **Give the instance an Elastic IP.** Without one, the public IP changes on every stop/start and the demo link breaks. EC2 → Elastic IPs → Allocate → Associate with the instance. Use it in `DemoUrl`.
- **Verify your email in SES** (SES console → Identities → Create identity → Email address, then click the link). The SES sandbox only sends to verified addresses. That's fine here, because the only email goes to you.
- **Know your demo port(s)** (e.g. `80` for the UI, or `80,8000` if the UI calls the coordinator directly from the browser).
- **Install the AWS SAM CLI** and have AWS credentials configured (`aws configure`).

## Deploy

```bash
cd access-api
sam build
sam deploy --guided
#   Stack name:       relay-demo-access
#   Region:           the region your EC2 instance is in
#   SecurityGroupId:  sg-... (the demo instance's group)
#   DemoPorts:        80
#   OwnerEmail:       you@gmail.com   (verified in SES)
#   DemoUrl:          http://<elastic-ip>/
```

The output `ApiUrl` is what the site needs: set `API_BASE` near the bottom of `index.html` to it, then commit and push.

## Test it yourself

Open the site from a network that isn't allowlisted (phone on mobile data works), submit the form, approve from the email, and check that the page shows the demo link and the demo loads.

## Tests

```bash
pip install "moto[dynamodb,ec2,ses]" pytest
python -m pytest -q tests
```

## Notes

- You can still add IPs by hand in the console. The scheduled cleanup only touches rules this API created, tracked in DynamoDB.
- Access length: the `AccessHours` parameter (default 48).
- Spam: one open request per IP, a hidden honeypot field, and API throttling (2 req/s). Nothing reaches your firewall without your click.
