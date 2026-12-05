# Relay demo access API

Lets visitors to the Relay site request access to the live demo on EC2, which stays behind an IP allowlist.

1. A visitor fills in the form on the site. The API records their IP as API Gateway sees it, so they don't type it.
2. You get a **Telegram message with Approve / Reject buttons**, and an email with a review link. Use whichever is closer; the other updates itself.
3. The review link opens a page with **Approve** and **Reject** buttons. It's a form post, so mail scanners that prefetch links can't approve anything. Each link works once.
4. On approve, the Lambda adds `<their IP>/32` to the demo security group on the demo ports for 48 hours. The visitor's page then shows the demo link, and they get an email with it.
5. Every 15 minutes a scheduled run removes access that has expired.

Stack: API Gateway HTTP API → one Python Lambda → DynamoDB, with SES for email.

### Emails sent (all from "Relay Compute" via SES)

| When | To | What |
| --- | --- | --- |
| Request submitted | You (Telegram) | Details + Approve / Reject buttons |
| Request submitted | You (email) | Details + review link |
| Request submitted | Visitor | "We got your request" |
| Approved | Visitor | Demo link + when access ends; replies come to you |
| Rejected | Visitor | Short note offering a walkthrough instead |

If a visitor email fails (for example while SES is still in sandbox mode), the approval still goes through. The confirmation page tells you the email didn't send, so you can email them yourself. Set `NotifyVisitors=false` to turn visitor emails off. It fits easily in the free tier.

## Before you deploy

- **Give the instance an Elastic IP.** Without one, the public IP changes on every stop/start and the demo link breaks. EC2 → Elastic IPs → Allocate → Associate with the instance. Use it in `DemoUrl`.
- **Verify your sender email in SES** (SES console → Identities → Create identity → Email address, then click the link). Do this in the same region as the EC2 instance.
- **Request SES production access** (SES → Account dashboard → Request production access → Transactional). Until AWS approves it (usually about a day), SES only sends to verified addresses: your own emails work, but visitor emails don't.
- **Know your demo port(s)** (e.g. `80` for the UI, or `80,8000` if the UI calls the coordinator directly from the browser).
- **Install the AWS SAM CLI** and have AWS credentials configured (`aws configure`).

## Telegram alerts (optional, recommended)

1. In Telegram, message **@BotFather** → `/newbot` → pick a name (e.g. *Relay Demo Alerts*). It replies with a **bot token** like `123456:ABC...`.
2. Message **@userinfobot**. It replies with your numeric **user id**: that's `TelegramChatId`.
3. Open your new bot and press **Start** (a bot can't message you until you do).
4. Pick a random **webhook secret**, e.g. run `openssl rand -hex 24`.

The bot only accepts button taps from your user id, and Telegram's calls are checked against the secret.

## Start and stop the instance automatically (optional)

Set `InstanceId` (e.g. `i-0abc...`) and the demo server only runs while someone has access:

- **Approve** a request and the instance starts if it's stopped. The visitor's page says "starting the demo" for about 2 minutes, then shows the link.
- **When the last visitor's access expires,** the instance stops. This only happens if this API started it. If you started it yourself (console or `/demo on`), it's left running.
- **Telegram:** `/demo on`, `/demo off`, and `/demo` for status and who has access.

This needs an **Elastic IP** on the instance so the demo address doesn't change, and your app must start on boot. After setting `InstanceId`, open the `/telegram/setup` link once more so the bot also receives commands.

## Your own machines (trusted, always allowed)

Your home and mobile IPs change, so instead of fixed rules each machine gets a name and a private link:

1. In Telegram, send `/demo link home-pc`. The bot replies with that machine's link.
2. Open the link **on that machine** and bookmark it. Its current IP is allowed on the `OwnerPorts` (default `8000,50051`), labelled `relay-owner home-pc`.
3. When your IP changes and the demo stops loading, open the bookmark again. The new IP replaces the old one, and Telegram tells you.

Headless GPU node: the bot also gives a `curl` line. Run it at boot and every 15 minutes (cron or a systemd timer).

Other commands: `/demo machines` lists them, and `/demo forget home-pc` removes one; its link stops working for good. Visitor cleanup never removes an owner rule, even when a visitor shares your IP. Add `22` to `OwnerPorts` if you want SSH too.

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
#   SenderEmail:      leave empty to send from OwnerEmail
#   SenderName:       Relay Compute
#   DemoUrl:          http://<elastic-ip>/
#   TelegramBotToken:      123456:ABC...   (from BotFather)
#   TelegramChatId:        your numeric user id
#   TelegramWebhookSecret: the random string from step 4
```

Then connect the bot once by opening this in a browser:

```
<ApiUrl>/telegram/setup?key=<TelegramWebhookSecret>
```

You should get "Relay demo alerts are connected" in Telegram.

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
