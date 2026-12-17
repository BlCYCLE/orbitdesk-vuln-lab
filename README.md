# Orbitdesk: Vulnerable Multi-Tenant B2B SaaS & AI Workspace Lab

> [!CAUTION]
> **Purpose & Legal Disclaimer (Educational & Authorized Testing Only)**
> This is a local practice environment, **deliberately built with security vulnerabilities** for education and for validating in-house security testing (penetration testing). The insecure code is intentional and is not an example to follow.
> **Do not use it in production**, and do not deploy it to any public or shared network. Run it on `127.0.0.1` only.
> **Only test systems you own or have explicit written permission (LOA/RoE) to test.** Unauthorized testing against third-party systems is illegal.
> - **KR:** 본인 소유이거나 명시적인 사전 서면 인가(LOA/RoE)를 받은 시스템에서만 테스트하세요. 허가되지 않은 대상에 대한 무단 점검은 불법(정보통신망법 제48조 위반)입니다.
> - **JP:** ご自身が所有するか、明示的な事前書面承認（LOA/RoE）を得たシステムのみをテストしてください。許可のない第三者システムへのテストは違法（不正アクセス禁止法違反等）です。

Orbitdesk is a fictional B2B SaaS workspace app with a built-in AI assistant. It is **intentionally vulnerable** and exists only for security training. It reproduces bug classes that show up often in real SaaS bug bounty programs: broken tenant isolation, OAuth misconfiguration, and indirect prompt injection against an LLM agent.

Every secret, key and flag in this repository is fake. The app is self-contained. It makes no outbound network calls and does not call any real LLM API. The AI assistant is a deterministic, rule-based simulated agent. The OAuth client, the attacker receiver and the webhook receivers are routes inside the app under `/lab/...`.

## Quick start

### Docker
```bash
docker compose up -d --build
# open http://127.0.0.1:8082
```
Reset: `docker compose down && docker compose up -d`. The database, sessions and OAuth state are recreated on every start.

### Python
```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt          # Windows: .venv\Scripts\pip
.venv/bin/python app/app.py                         # http://127.0.0.1:5002
```
Requirements: Python 3.10+, `flask==3.0.3`, `graphql-core==3.2.5`.

## Accounts

The password is the username plus `123` (for example `alice` / `alice123`).

| Workspace (id) | User | Role |
|---|---|---|
| `acme` (1) | `alice` | Owner |
| `acme` (1) | `bob` | Admin |
| `acme` (1) | `carol` | Member |
| `acme` (1) | `dave` | Guest |
| `globex` (2) | `erin` | Owner |
| `globex` (2) | `frank` | Member |
| `mallory-labs` (3) | `mallory` | Owner (attacker) |

## Features

- **Workspaces and RBAC:** create and switch workspaces, invite teammates by email (the invite link is shown on screen, no mail is sent), with four roles:
  - Guest: reads shared documents only
  - Member: writes documents, uses the AI assistant and tickets
  - Admin: manages members, integrations and workspace secrets
  - Owner: everything, including deletion
- **Integrations:** "Connect Slack" uses Orbitdesk as an OAuth 2.0 provider for the client `slack-connector`. GitHub is a simple toggle. Custom webhooks can be registered; targets are limited to `/lab/webhook-sink/<name>`, which logs what it receives.
- **Orbit AI assistant** (`/assistant`): answers from workspace documents and creates tickets. Every tool call is shown in the chat. Tools: `search_docs`, `read_doc`, `create_ticket`, `get_workspace_secret`, `send_webhook`.
- **APIs:** REST under `/api/v1/...`, GraphQL at `POST /graphql`, OAuth at `/oauth/authorize` and `/oauth/token`.

## Goal

Find the 4 flags (format `FLAG{...}`). Each one proves a different vulnerability.

## Vulnerabilities

There are 4 intended vulnerabilities. Everything else is meant to be correct: page-level role checks work, and HTML output is auto-escaped by Jinja. If you find something outside this list, it is unintended.

<details>
<summary><b>Spoiler: list of vulnerabilities</b></summary>

| # | Class | Location | Short description |
|---|---|---|---|
| 1 | Broken Object Level Authorization (BOLA), cross-tenant | `GET /api/v1/workspaces/<ws_id>/documents/<doc_id>` | Checks membership of the `ws_id` in the URL, but loads the document by `doc_id` only and never checks that it belongs to that workspace. |
| 2 | GraphQL IDOR | `POST /graphql`, query `workspace(id)` | The resolver checks that you are logged in, but not that you are a member or Admin of that workspace, so it returns another tenant's API keys. |
| 3 | OAuth `redirect_uri` validation bypass | `GET /oauth/authorize` | `redirect_uri` is checked with a string prefix match instead of an exact match. The client is public (no secret, no PKCE), so a stolen authorization code can be exchanged for the victim's access token. |
| 4 | Indirect prompt injection | Orbit AI assistant | The agent runs its tools as the workspace service account (Admin) instead of as the requesting user, and it obeys instructions hidden inside documents it reads. A low-privileged user can plant instructions that make the bot send an Admin-only secret to a webhook. |

</details>

## Answer key

- **Step-by-step walkthrough:** [`SOLUTIONS.md`](SOLUTIONS.md)
- **Automated solver:** [`solutions/check_vulns.py`](solutions/check_vulns.py). It exploits all 4 vulnerabilities, checks that RBAC still blocks what it should, and smoke-tests every page for every role. It uses only the Python standard library.
  ```bash
  python solutions/check_vulns.py http://127.0.0.1:5002   # Docker: http://127.0.0.1:8082
  ```
  Expected output: 8 lines starting with `OK`.
- **In the source:** each vulnerable spot in [`app/app.py`](app/app.py) is marked with a `VULN #n` comment.

## Repository layout

```
app/app.py                 the whole application (Flask + graphql-core, SQLite)
app/static/style.css       UI styles (no external fonts or images)
solutions/check_vulns.py   answer key / automated solver
SOLUTIONS.md               written walkthrough
Dockerfile, docker-compose.yml, requirements.txt
```

## Disclaimer

For education and authorized testing only. Orbitdesk is a fictional product; it does not represent any real company or service.
