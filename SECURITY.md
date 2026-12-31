# Security and responsible use

WebScout Agent is a **defensive** security tool. Use it only against systems you own or have **explicit written permission** to test. Scanning a system without authorisation may be illegal in your country.

## Built-in safeguards

- **Ownership verification** is required before any scan (a DNS TXT record, a file served by the target, or a meta tag in the `<head>` of its home page).
- **Scope lock:** the agent can only send requests to the verified target. Off-site redirects are not followed.
- **Non-destructive checks only:** no denial-of-service, brute-force, or data-modifying tests by default.
- **Risky links** that look like they change something are never opened, logged in or not, and the AI can only fetch pages already found.
- **Rate limiting** protects the target from overload.
- **Audit log** records every request the tool makes.
- **Untrusted content** from scanned pages is treated as data, never as instructions to the agent.

## Reporting a vulnerability in this project

If you find a security issue in WebScout Agent itself, please [report it privately](https://github.com/Yashvardhan0505/webscout-agent/security/advisories/new) rather than in a public issue.

## Secrets

Never commit API keys, passwords or credentials. Keep them in a local `.env` file, which is excluded from version control.
