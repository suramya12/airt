---
name: airt-decisions
description: List what is waiting on the analyst in an AIRT run (decisions, sign-in or MFA handoffs, rows needing evidence or specialist work) and guide them through confirming or declining. Use for "what is waiting on me", "approve", "decline", "MFA".
---

# Handle decisions and handoffs

Trigger: "what is waiting on me?", a status showing pending decisions, or a sign-in/MFA
handoff.

Inputs: run ID.

Commands:
- `.\airt.ps1 waiting --run-id <RUN>`

Output: for each pending decision show exactly what AIRT proposes: action, affected account
and environment, reason, expiry, and the effect of declining. Then list parked rows and what
each needs (artifact, specialist result, sign-in).

Confirming: you cannot confirm. Tell the analyst the decision ID and ask them to run
`.\airt.ps1 decide --decision-id <ID>` (Windows) or `./airt.sh decide --decision-id <ID>` themselves, as
their own command (Claude Code refuses it when you run it). The same goes for the run's one approval,
`.\airt.ps1 authorize_active --run-id <RUN>`. The popup shows the proposal with Approve and Decline
buttons; only the analyst clicks it. Never treat "yes" in chat as approval. After they
answer, re-run `waiting` and report what changed.

Handoffs: for sign-in challenges or MFA, ask the analyst to complete it in the visible AIRT
browser window; never ask for codes in chat.

After a confirmation, run `.\airt.ps1 run_worker --run-id <RUN>` so the worker picks up the
approved row; the worker exits on its own when only analyst decisions remain.

Recovery: expired or stale decisions cannot be used; AIRT will propose again if still
needed. If the popup cannot open (no desktop session), the decision stays pending; say so and
continue reporting independent work.
