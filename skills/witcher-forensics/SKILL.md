---
name: witcher-forensics
description: Run zero-drop remote forensic collection (BloodHound.py pattern) against Linux servers, Docker images, and web logs, query BloodHound-style attack paths, and verify NIST/PCI-DSS/OJK/BI compliance gaps.
---

# Witcher Forensics Agent Skill

Use this skill when investigating suspicious activity on Linux servers, Docker images, or web servers using Witcher Forensics.

## 1. Zero-Drop Collection (No Files Written to Target)

Collect read-only forensic telemetry over SSH stdin without uploading collector binaries:

```bash
python -m collector.witcher_collect \
  --hosts 10.24.8.15,10.24.8.16 \
  -u analyst -k ~/.ssh/id_ed25519 \
  --since 24h -o witcher_bundle.json
```

Optional flags:
- `--bastion <jump_host>`: Tunnel through an SSH jump host.
- `--sudo`: Use `sudo -n` for protected `/var/log/auth.log` or `/var/log/secure`.
- `-p <port>`: Custom SSH port (e.g. `2222` for demo target).

## 2. Ingest & Query the Forensic Graph API

Assuming Witcher is running (`docker compose up -d` on `http://localhost:8000`):

- Upload bundle: `curl -F "file=@witcher_bundle.json" http://localhost:8000/api/collect/bundle`
- Inspect Docker image `.tar`: `curl -F "file=@image.tar" http://localhost:8000/api/collect/docker`
- Find shortest path to `uid=0` (root):
  `curl -X POST http://localhost:8000/api/cases/<CASE_ID>/query -H "Content-Type: application/json" -d '{"query":"shortest_path_to_root"}'`
- Evaluate compliance (`NIST`, `PCI-DSS`, `OJK`, `BI`):
  `curl http://localhost:8000/api/cases/<CASE_ID>/compliance`
- Re-verify a control live after remediation:
  `curl -X POST http://localhost:8000/api/cases/<CASE_ID>/compliance/reverify -H "Content-Type: application/json" -d '{"control_id":"BI PBI-23/6","host":"10.24.8.15"}'`

## 3. Grounding Discipline

- Always cite exact `evidence[0].source` and `line_start` from the returned graph JSON.
- Never claim remediation is complete until `Re-verify` returns `"status": "Comply"`.
