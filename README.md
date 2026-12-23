# ScopeGate — MCP Security & Least-Privilege Policy Workbench

> **🔗 Live demo:** `<add your AWS Amplify Hosting URL here>` — signed-out visitors can run a scan and watch Auto-Harden lift a server from grade F to B with no account.
> **🎬 Demo video:** `<add your sub-3-minute video link here>`

Built for the **AWS Builder Center "Amplify Your Ideas" Hackathon** (Category: **Commercial Potential**).

**ScopeGate** analyzes Model Context Protocol (MCP) server manifests and tool schemas **deterministically** (no LLM calls in the analyzer), detects **toxic capability combinations** (secret exfiltration, lethal trifecta, IAM escalation, shell+VCS mutation), draws a bipartite **risk graph**, and outputs a downloadable **`scopegate/v1` least-privilege policy diff**.

Persistence, multi-tenant isolation, and audit logging run on **AWS Amplify Gen 3** (managed **PostgreSQL 17**, **Better Auth**, and **PostgREST Data API**).

## Architecture

| Layer | Implementation | Security Control |
|---|---|---|
| Hosting & SSR | Next.js 15 App Router + `@aws-amplifygen3/adapter-nextjs` | HTTPS, managed AWS WAF, CSP (`connect-src` scoped to `AMPLIFY_BACKEND_URL`), HSTS, `X-Frame-Options: DENY` |
| Auth | Managed Better Auth (`amplify.jsonc` `backend.auth`) | Email/password sign-in, `text` user IDs referencing `auth."user"(id)`, client-side profile upsert |
| Database | Managed serverless PostgreSQL 17 (`migrations/`) | Forward-only SQL migrations, GIN indexes on `jsonb`, CHECK constraints |
| Tenant Isolation | `private.my_org_ids()` + per-operation RLS | `SECURITY DEFINER SET search_path = ''` hidden outside `/rest/rpc`; `(select auth.uid())` everywhere |
| Audit Trail | `public.audit_logs` | Append-only: zero `UPDATE`/`DELETE` grants + `BEFORE UPDATE OR DELETE` trigger |
| Public Showcase | `public.benchmark_scans` | `anon` read-only policy seeded inside migration so judges can test immediately |

## Quick Start

```bash
npm install
npm test          # Runs deterministic policy engine unit tests
npm run typecheck
npm run build
```

### Deploy Preview Backend (`amplifygen3`)
```bash
aws amplifygen3 app list --profile your-profile --region ap-south-1
aws amplifygen3 deploy --profile your-profile --region ap-south-1
```
*(Without `-e`, Amplify Gen 3 deploys to `preview`.)*

To run the Next.js dev server against your deployed `preview` backend, copy `.env.example` to `.env.local` and fill in `AMPLIFY_BACKEND_URL` and `AMPLIFY_BACKEND_PUBLISHABLE_KEY` from:
```bash
aws amplifygen3 deployment get -e preview --id <DEPLOYMENT_ID> --profile your-profile --output json
```

### Negative RLS Verification (Preview Only)
```bash
AMPLIFY_BACKEND_URL=<preview_url> \
AMPLIFY_BACKEND_PUBLISHABLE_KEY=<preview_key> \
TEST_PASSWORD="$(openssl rand -base64 18)" \
node scripts/test-rls.mjs
```

## Estimated Running Costs (Amplify Gen 3)
- **Basic tier:** **$0/month** with no time limit (serverless PostgreSQL 17 sleeps after 5 min idle and wakes on the next request; UI shows a friendly waking banner).
- **Production flat-rate tier:** starts at **$20/month** with configurable spend caps when scaling beyond Basic quotas.

## Built With Agent Toolkit for AWS
Installed via `aws configure agent-toolkit --yes --region us-east-1 --profile your-profile` (28 default AWS skills including `aws-amplify`).
