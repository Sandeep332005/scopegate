# ScopeGate: giving AI agents a deterministic security gate before they get the keys

## The problem, and why it matters

Picture Maya, the platform-security lead at a 40-developer fintech. Her company is rolling out AI agents that call tools through the Model Context Protocol (MCP), and before launch she has to vet roughly 60 MCP servers. Each server ships a JSON manifest describing its tools — and buried in those schemas are the capabilities that actually matter: which tools can read secrets, which can reach the network, which can run a shell or push to a repo.

The danger isn't any single tool. It's the *combination*. A server that can read a secret **and** make an outbound request is a credential-exfiltration path waiting for one indirect prompt injection — the "lethal trifecta" of secret-access, external communication, and execution. Maya's only option today is to open each manifest and reason about it by hand: about two hours per server, inconsistent, and impossible to hand an auditor. Multiply that by 60 and the AI rollout stalls on a spreadsheet.

That is the problem ScopeGate solves: it turns MCP manifest review from a slow, subjective reading exercise into a 30-second, repeatable, auditable scan.

## What I built

ScopeGate is a **deterministic** least-privilege policy workbench. The analyzer runs **no LLM** — it maps every tool's name and schema to a fixed set of capabilities, flags toxic combinations (lethal trifecta, IAM escalation, shell + version-control mutation), and draws a bipartite risk graph connecting tools to the capabilities they unlock. Then it emits a downloadable `scopegate/v1` least-privilege policy diff, and a one-click **Auto-Harden** that closes open object schemas, bounds unbounded string inputs, and adds confirmation gates to destructive tools.

The payoff moment is visible in seconds: load the sample `cloud-ops-mcp` server and it scores a failing **F** with two critical findings and two toxic paths. Click Auto-Harden and the grade climbs to a **B** in front of you — every point of that change explained and reproducible, because the engine is deterministic.

Persistence runs on the new AWS Amplify (Gen 3), which I built with the AWS Agent Toolkit `aws-amplify` skill: managed PostgreSQL 17, Better Auth, and the PostgREST Data API. Teams get isolated organizations enforced by row-level security, saved scan history, and an append-only audit trail. Signed-out judges still see live benchmark data and can self-register in seconds to exercise the full multi-tenant path.

## The "aha" moment

The deepest lesson came from row-level security. My first multi-tenant insert kept failing its own `RETURNING` clause: the RLS policy couldn't "see" the row it had just written. The fix was discovering that the membership-check function feeding the policy had to be marked `STABLE` so PostgreSQL would evaluate it against the right snapshot inside `INSERT ... RETURNING`. That one keyword turned a baffling 500 into a clean, isolated insert — and it's when the project clicked for me: *security that you can't reproduce isn't security.* The same determinism I was selling in the product, I needed in my own database policies.

## A tip worth stealing

Two RLS practices saved me hours. First, use the `(select auth.uid())` form rather than a bare `auth.uid()` — Postgres caches it per-statement and the performance difference on larger policies is real. Second, keep your membership helper functions in a separate `private` schema that isn't exposed on the Data API, declared `SECURITY DEFINER` with `SET search_path = ''`. That avoids the recursive-RLS error (42P17) where a policy calls a function that re-triggers the same policy. The AWS Agent Toolkit `aws-amplify` skill is the resource that made all of this quick — it taught the agent the deploy and migration commands with human-approval guardrails.

## Lessons learned

My favorite scar: deleting a test user returned a 500. The cause was a fight between two guarantees I'd designed on purpose. My audit-log table is append-only — a `BEFORE UPDATE OR DELETE` trigger rejects any change — but my foreign keys cascaded, so deleting a user tried to cascade-delete its audit rows, which the trigger correctly refused. The lesson generalized: **immutability and referential cascades are in tension, and you have to choose.** I dropped the cascade so audit history outlives the accounts it describes — which is exactly what an auditor wants anyway.

## Running costs

ScopeGate runs on Amplify's **Basic tier at $0/month** — the serverless Postgres sleeps after five idle minutes and wakes on the next request, with a friendly waking banner in the UI. Scaling past Basic moves to a **$20/month** production flat rate with configurable spend caps. For a security tool a team adopts gradually, starting at zero and staying predictable is the whole point.
