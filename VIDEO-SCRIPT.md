# ScopeGate — demo video script (target 2:45, hard cap 3:00)

Format: **[TIME] ON SCREEN — "voiceover"**. ~150 words/min. Record at 1080p, cursor visible, no dead air. Open the live URL signed-out so the preloaded `cloud-ops-mcp` scan is already on screen.

---

**[0:00–0:18] ON SCREEN: title card → the Policy Workbench already showing cloud-ops-mcp at grade F.**
> "Your AI agents are about to get real power — reading secrets, calling APIs, running shells — through MCP servers. Picture Maya, a platform-security lead who has to vet sixty of these before launch. The danger isn't one tool. It's the combination."

**[0:18–0:38] ON SCREEN: hover the risk graph; the red dashed 'toxic path' arcs light up (EXFIL, IAM ESC).**
> "A server that can read a secret and reach the network is a credential-exfiltration path — the lethal trifecta. ScopeGate finds these deterministically. No LLM, no guessing: the same manifest always scores the same way."

**[0:38–1:15] ON SCREEN: slowly pan the 3-pane IDE — manifest JSON, risk graph, findings list. Click one critical finding to expand it.**
> "Here's a real MCP manifest scanned in under a second. ScopeGate maps every tool to its capabilities, draws the tool-to-capability graph, and flags the toxic pairs. This one is a grade F — two critical findings, two toxic paths — secrets plus outbound, and shell plus repo-write."

**[1:15–1:45] ON SCREEN: click **Auto-Harden**. The grade counter animates F → B; the delta banner shows the patch count.**
> "Now watch. One click — Auto-Harden. It closes the open schemas, bounds the string inputs, and adds confirmation gates on the destructive tools. Grade F to B, live. Every point of that change is explained and reproducible."

**[1:45–2:10] ON SCREEN: open the `scopegate/v1` policy-diff tab; click Download JSON.**
> "And you don't just get a score — you get an apply-able least-privilege policy. This is the diff Maya hands her platform team, and the audit trail she hands her SOC 2 auditor."

**[2:10–2:38] ON SCREEN: sign in → create an org → Save Scan → the append-only audit log row appears. (If a second tenant is handy, show a cross-tenant query returning zero rows.)**
> "The whole thing runs on the new AWS Amplify — managed Postgres, Better Auth, and per-tenant row-level security. Each team's scans are isolated at the database layer, and the audit log is append-only: it can't be edited or deleted, even by me."

**[2:38–2:55] ON SCREEN: back to the F→B result; end card with the live URL.**
> "Deterministic security review, from a two-hour manual read to a thirty-second scan — running on Amplify's free tier at zero dollars a month. That's ScopeGate."

---

### Recording tips
- Rehearse the Auto-Harden click so the **F→B** animation lands clean — it's the memorable shot; don't rush it.
- If the serverless DB is cold, click once to wake it **before** you hit record so there's no waking banner mid-demo.
- Keep the cursor deliberate and slow; generalist judges follow the cursor.
- Export under 3:00. If long, trim the [0:38–1:15] pan first — the hook, the F→B, and the policy diff are the non-negotiable beats.
