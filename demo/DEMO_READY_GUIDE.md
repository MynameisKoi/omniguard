# OmniGuard — Demo-Ready Guide (verified end-to-end)

> Built and verified during a live dress rehearsal — true 3-machine split.
>
> **Three machines on ONE network:**
> - **Mac = SOC** (dashboard) — backend, frontend, visual-verify
> - **Khoi's laptop = ATTACKER** — fake portal, C2, mail inbox
> - **Other laptop = VICTIM** — VerifyEye + containment agent
>
> **Who talks to whom** (the attacker and SOC never touch each other):
> - Victim → **SOC** (Mac IP): VerifyEye alerts, agent poll, protected-run beacon report
> - Victim → **Attacker** (Khoi IP): mail inbox, fake site, beacon → C2
> - Attacker and SOC: **no connection** between them
>
> On demo day only the IPs change — re-run the per-machine commands with the new IPs.

One name for the victim everywhere: **`WORKSTATION-CORP-01`**
**SOC (Mac) IP: `192.168.137.37`**  ·  Find it anytime: `ipconfig getifaddr en0`
**Attacker (Khoi) IP: `192.168.137.1`** (Khoi's laptop = hotspot gateway + attacker)
Network: Koii hotspot, subnet `192.168.137.0/24`, gateway/attacker `.1`.

---

## PART 0 — Setup

> **No internet on Koii.** Each machine pulls the latest code on a normal
> internet wifi (e.g. SFBU) FIRST, then rejoins Koii. `git` will say "could not
> resolve hostname github.com" on Koii — that's expected.

### A) SOC — this Mac — services to have running (all bind `0.0.0.0`)
Full start commands in `RUNSHEET.md`.

| Service | Port | What it is | Status |
|---|---|---|---|
| Backend | 8000 | dashboard brain / API | ✅ up |
| Frontend | 5173 | SOC dashboard UI | ✅ up |
| Visual-verify | 8100 | screenshots the fake page | ✅ up |
| Ollama | 11434 | local AI triage (llama3.2:3b) | ✅ up |
| Neo4j | 7687 | attack-graph tab (optional) | ⚠️ start in Neo4j Desktop for the graph |

### B) Attacker — Khoi's laptop (Windows, = hotspot gateway `192.168.137.1`)
Stdlib-only; just needs Python 3. Run the first command in an **Admin PowerShell**
(firewall). `--soc-ip` is what makes the protected-run beacon report to the Mac.

1. **Portal + C2** (Admin PowerShell):
   ```
   python demo\run_soc_demo.py --role attacker --soc-ip 192.168.137.37
   ```
2. **Mail inbox** (normal terminal):
   ```
   cd adversary-simulation\email
   python mail_inbox.py --host 0.0.0.0
   ```
3. **Seed the phish** (new terminal, from the email folder):
   ```
   python phish_mailer.py --brand microsoft --portal "http://192.168.137.1:8080/" --to victim@corp.local --send --smtp-host 127.0.0.1 --smtp-port 1025
   ```

### C) Victim — other laptop — 3 commands, SAME `--soc-ip` + `--host` in all three ✅ VERIFIED
Points at the **SOC (Mac)**. Agent polled as `WORKSTATION-CORP-01` from `192.168.137.2`, 200 OK; VerifyEye `/brands` reached the SOC.

1. **Configure VerifyEye**, then load in Chrome (`chrome://extensions` → Load unpacked → `verifyeye-ingress/extension`, or reload):
   ```
   python demo\configure_verifyeye.py --soc-ip 192.168.137.37 --host WORKSTATION-CORP-01
   ```
2. **Containment agent — Admin PowerShell** (firewall needs admin):
   ```
   python demo\run_soc_demo.py --role victim --soc-ip 192.168.137.37 --host WORKSTATION-CORP-01
   ```
3. **Preflight — all 4 green = ready:**
   ```
   python demo\victim_preflight.py --soc-ip 192.168.137.37 --host WORKSTATION-CORP-01
   ```

---

## PART 1 — UNPROTECTED run (VerifyEye OFF)
<!-- filled in during rehearsal -->

## PART 2 — PROTECTED run (VerifyEye ON)
<!-- filled in during rehearsal -->
