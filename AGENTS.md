# ScopeGate

Deterministic MCP server and AI-agent least-privilege policy workbench built with Next.js (App Router, TypeScript) and AWS Amplify Gen 3 (managed PostgreSQL 17, Better Auth, PostgREST Data API).

## Repository Conventions
- Schema changes go ONLY in `migrations/<14-digit-UTC-timestamp>_<description>.sql` (never edit an applied migration; never put SQL in `schema/`).
- Every new table in `public` must have explicit `GRANT`s, `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`, per-operation policies using `(select auth.uid())`, and `WITH CHECK` on `UPDATE`.
- Membership helpers belong in `private` schema (not served on `/rest/rpc`) with `SECURITY DEFINER SET search_path = ''`.
- Client code uses `@aws-amplifygen3/backend-client-js` `createClient(process.env.AMPLIFY_BACKEND_URL!, process.env.AMPLIFY_BACKEND_PUBLISHABLE_KEY!)` only from browser code (`'use client'`). Never expose service-role secrets or commit `.secrets/` or `.env*`.
- Default deploy target is `preview`. Wait for explicit approval before `deploy -e production`.

<!-- BEGIN AWS Agent Toolkit rules -->
# AWS Guidance for the new AWS experience

This user has signed up for the new AWS experience. This experience lets you sign into AWS using a social provider and requires the following additional context.

Where this guidance conflicts with the project's own instructions, the project's instructions take precedence.

## Context

### Terminology:
- Say "project" instead of "account" — a project contains an AWS account and settings for sharing with other collaborators
- Say "team member" instead of "IAM user" — users are invited by email, not created or federated in IAM
- Say "AWS Settings" when referring to management tasks at https://settings.aws.com/ (project management, billing, team members, spend limits). Users view their actual AWS resources in the AWS Management Console.
- Say "selected Region" when referring to the user's Region — not "home Region"
- The user has a managed IAM experience (managed SCPs/RCPs).

### Constraints:
- Create all Regional resources in the project's assigned Region (`ap-south-1`).
- Never use Lambda@Edge, CloudFormation StackSets, cross-Region replication, multi-Region KMS keys, or Route 53 cross-Region routing.
- IAM permissions for human access are managed by AWS.
- Keep project spend limits in mind (AWS Settings > Billing). If sudden "Access Denied" appears on previously working operations, check spend limit status and plan state.
- For AWS tasks, consult the matching installed skill (e.g., `aws-amplify`) before general knowledge.

### Help level:
- help_level: HIGH (explain what each step does and why, suggest better approaches, flag best practices and trade-offs).
<!-- END AWS Agent Toolkit rules -->
