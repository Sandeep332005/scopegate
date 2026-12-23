# ScopeGate — Deploy to a LIVE (non-Offline) URL

The hackathon's #1 hard gate is a working public URL. The single failure mode that will silently kill your demo is shipping a hosted site that still runs in **Offline Preview** mode. This guide gets you past exactly that.

## Why Offline mode happens (the footgun — read first)

`next.config.ts` inlines `AMPLIFY_BACKEND_URL` and `AMPLIFY_BACKEND_PUBLISHABLE_KEY` into the client bundle **at build time** (the `env:` block). `isBackendConfigured()` in `src/lib/backend.ts` returns `true` only if both are present. So if the Amplify Hosting **build** runs without those two vars, the live site bakes in empty strings — sign-in, orgs, saved scans, the audit log, and the live DB pill all go dead, and the top bar reads **"Offline Preview · Deploy for Postgres/RLS."** Setting the vars at *runtime* is too late; they must exist when `next build` runs.

## Steps

1. **Deploy the backend (preview).** Preview is the default target; production needs explicit approval per `AGENTS.md`:
   ```bash
   aws amplifygen3 deploy --profile <your-profile> --region <your-region>
   ```
2. **Get the backend credentials** the frontend needs to embed:
   ```bash
   aws amplifygen3 deployment get -e preview --id <DEPLOYMENT_ID> \
     --profile <your-profile> --region <your-region> --output json
   ```
   Copy `AMPLIFY_BACKEND_URL` and `AMPLIFY_BACKEND_PUBLISHABLE_KEY`.
   (`scripts/run-rls-preview.sh <DEPLOYMENT_ID>` extracts these automatically.)
3. **Inject those two vars as BUILD-TIME env for the hosting build** — the make-or-break step. Set them as the hosting app's *build* environment variables (not runtime), then rebuild/redeploy the frontend. The exact mechanism lives in the installed **AWS Agent Toolkit `aws-amplify` skill** — ask it:
   > "Set `AMPLIFY_BACKEND_URL` and `AMPLIFY_BACKEND_PUBLISHABLE_KEY` as build-time environment variables for the ScopeGate hosting app, then redeploy."

   Using that skill is itself a submission gate, so **screenshot this step** — it doubles as your Amplify-skill proof.

## VERIFY — do not skip, this is the whole game

Open the live URL and look at the **top-right pill**:

- ✅ **"Amplify Gen 3 Live · Signed out"** plus a **`DB NNms`** latency pill → correct. Done.
- ❌ **"Offline Preview · Deploy for Postgres/RLS"** → the env never reached the build. Redo step 3, rebuild, recheck. **Do not submit until this flips.**

Then smoke-test the exact path a judge takes:

- [ ] Signed-out: the preloaded `cloud-ops-mcp` scan shows (grade F), and the Benchmark tab shows live Postgres rows.
- [ ] Sign up (password ≥ 10 chars) → Create org → Save Scan → the row appears in the append-only **audit log**.
- [ ] If the DB was asleep, the first request shows a brief "waking up" banner, then goes live.

## Keep it live through judging

The serverless Postgres sleeps after ~5 idle minutes, and judging runs in waves (week of Jan 18 → Feb 8). Either accept the one-time wake banner on first hit, or run a lightweight uptime ping every few minutes during the judging windows so a judge never lands on a cold start.

## Last mile

- Paste the live URL into the README banner (top of `README.md`) and into `ARTICLE.md`.
- Capture the `aws-amplify` skill install/use proof (screenshot or terminal log) — it is a mandatory gate.
