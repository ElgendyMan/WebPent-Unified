# OWNER_ACTIONS — the debts named on the owner (2027-01-02)

## 1. The authorized battery row (the three-step debt of UM-DR-72, verbatim from RESUME 72)

- 1. the authorized battery row — after the owner (a) adds the required reviewer to the environment `umdr72-authorized-identity` (prevent self-review OFF; deployment branches: main) and (b) sets the secret `WEBPENT_AUTHORIZED_IDENTITY_FILE` (the pinned lab's own default demo account + `login_endpoint: /WebGoat/login`): dispatch `umdr49_real_battery.yml` with `use_authorized_identity=true`, approve, read `umdr72-opt-in-evidence/run_files/authorized/*_run72.json` — the target: candidates > 0 on webgoat with identity ACQUIRED; the job-log scan 0 hits;

Then: dispatch `umdr49_real_battery.yml` on `main` with `use_authorized_identity: true`, approve the environment review, read `umdr72-opt-in-evidence/run_files/authorized/*_run72.json` — the target is candidates > 0 on the webgoat row with identity ACQUIRED; the job-log identity scan 0 hits. **Never in the schedule.**

Measured state at the opening: the environment `['umdr72-authorized-identity']` reads protection_rules `[]` (no reviewer yet) and no opt-in dispatch exists after #77 — the verdict `opt_in_not_dispatched` (the debt stays named; nothing is waited for cosmetically).

## 2. The external chain anchor (umdr60 residual 2)

Verdict: `anchor_no_declared_target` — the anchor's definition (window 60's CLOSE_EVIDENCE): "A first real chain anchor on an external target; every chain measurement of this window is on a loopback lab.". No external engagement target is declared (every campaign scope file is a loopback lab; the register declares none). The declaration template (to be filled by the owner — nothing is invented here):

- target: the external engagement target (origin) — to be declared by the owner
- scope: the authorized origins/paths and the exclusions (an Authorization Manifest, UM-DR-M2)
- authorization: the authorization reference and its validity window (the manifest's not_before / expires_at)
- law: an opt-in manual measurement only; nothing in the schedule; the secrets law as it stands

## 3. The security reminder (standing)

The PAT pasted into the chat must be rotated from the provider's console. It is never printed, copied into any file or record, or stored; this window read the API through `scripts/gh62.py` with the credential in the environment only.
