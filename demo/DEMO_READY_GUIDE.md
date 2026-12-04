# OmniGuard — Demo-Ready Guide (verified end-to-end)

> Built and verified during a live dress rehearsal.
> **This Mac plays two roles today: the ATTACKER and the SOC dashboard.**
> **The second laptop plays the VICTIM.**
> On demo day (Khoi's hotspot) the attacker moves to Khoi's laptop and the IP
> changes — the flow below is identical, you just swap `<MAC-IP>` for the new SOC IP.

One name for the victim everywhere: **`WORKSTATION-CORP-01`**
Today's SOC IP (home WiFi): **`192.168.1.234`**  ·  Find it anytime: `ipconfig getifaddr en0`

---

## PART 0 — Setup

### A) SOC + Attacker (this Mac) — services to have running
Start order (full commands in `RUNSHEET.md`). All bind `0.0.0.0` so the victim can reach them.

| Service | Port | What it is | Status |
|---|---|---|---|
| Backend | 8000 | dashboard brain / API | ✅ |
| Frontend | 5173 | SOC dashboard UI | ✅ |
| Visual-verify | 8100 | screenshots the fake page | ✅ |
| Attacker portal | 8080 | fake Microsoft login + beacon payload | ✅ |
| C2 | 9000 | beacon call-home server | ✅ |
| Mail inbox | 8025 | victim opens this to get the phish | ✅ |
| SMTP | 1025 | delivers the phish mail | ✅ |
| Ollama | 11434 | local AI triage (llama3.2:3b) | ✅ |
| Neo4j | 7687 | attack-graph tab (optional) | ⚠️ down (start in Neo4j Desktop if you want the graph) |

Seed the phishing email (attacker):
```bash
cd adversary-simulation/email
python3 phish_mailer.py --brand microsoft --portal "http://<MAC-IP>:8080/" --to victim@corp.local --send --smtp-host 127.0.0.1 --smtp-port 1025
```

### B) Victim (second laptop) — 3 commands, SAME `--soc-ip` and `--host` in all three
First make sure the repo is up to date on the victim (optional hard reset: `git fetch --all && git reset --hard origin/<branch>`).

1. **Configure VerifyEye**, then load it in Chrome (`chrome://extensions` → Load unpacked → `verifyeye-ingress/extension`, or reload):
   ```
   python demo\configure_verifyeye.py --soc-ip <MAC-IP> --host WORKSTATION-CORP-01
   ```
2. **Containment agent — Admin PowerShell** (firewall change needs admin):
   ```
   python demo\run_soc_demo.py --role victim --soc-ip <MAC-IP> --host WORKSTATION-CORP-01
   ```
3. **Preflight — all 4 green = ready:**
   ```
   python demo\victim_preflight.py --soc-ip <MAC-IP> --host WORKSTATION-CORP-01
   ```

---

## PART 1 — UNPROTECTED run (VerifyEye OFF)
<!-- filled in during rehearsal -->

## PART 2 — PROTECTED run (VerifyEye ON)
<!-- filled in during rehearsal -->
