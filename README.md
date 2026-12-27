<p align="center">
  <img src="frontend/public/logo.png" width="160" alt="Witcher" />
</p>

<p align="center">
  <strong>Witcher Artifact Flow</strong><br />
  Static malware analysis and unpacking workbench for Windows PE, .NET, ELF, Go, scripts, and archives.<br />
  No sample execution. Local-first. Evidence-backed.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/License-Apache_2.0-dc2626?style=for-the-badge&labelColor=0b0f17" alt="License Apache 2.0" />
  <img src="https://img.shields.io/badge/Python-3.11-38bdf8?style=for-the-badge&logo=python&logoColor=white&labelColor=0b0f17" alt="Python 3.11" />
  <img src="https://img.shields.io/badge/React-18-38bdf8?style=for-the-badge&logo=react&logoColor=white&labelColor=0b0f17" alt="React 18" />
  <img src="https://img.shields.io/badge/Docker-Ready-10b981?style=for-the-badge&logo=docker&logoColor=white&labelColor=0b0f17" alt="Docker Ready" />
  <img src="https://img.shields.io/badge/Tests-126_Passed-10b981?style=for-the-badge&labelColor=0b0f17" alt="Tests 126 Passed" />
  <img src="https://img.shields.io/badge/Execution-Zero_Run-ef4444?style=for-the-badge&labelColor=0b0f17" alt="Zero Execution" />
</p>

Witcher analyzes untrusted files in a deterministic static pipeline and turns the results into a visual flow, decoded layers, indicators of compromise, YARA drafts, and an evidence report with chain of custody. Every finding links back to a byte offset, hash, or parsed structure so analysts can verify it.

**How It Works**

<p align="center">
  <img src="docs/architecture-flow.png" alt="Witcher Artifact Flow Pipeline Diagram" />
</p>

**Highlights**

- Static artifact flow: magic-byte detection for PE, .NET, ELF, Go, Mach-O, scripts, archives, and unknown binaries.
- Unpack engine: recursive extraction of embedded PE files, ZIP, zlib streams, RC4, XOR, base64, and non-manifest resources.
- Packer and virtualizer detector: VMProtect, Themida, Enigma, Obsidium, ASPack, MPRESS, UPX, ConfuserEx, PyInstaller, and generic code-wiped packers, with honest blind-spot reporting.
- VMProtect lab: optional air-gapped Wine amd64 and Unicorn sidecars for VM entry triage, memory polling, and companion capture kits.
- Behavioral indicators: Authenticode verification, imports, P/Invoke, kill-switch and guard detection, URL and IP classification, defanged indicators.
- Reports: HTML, Markdown, and WeasyPrint PDF with logo, risk pill, decoded layers, chain of custody, and IOC appendix.
- AI copilot: optional provider with PII redaction, response cache, and deterministic heuristic fallback when no key is configured.
- Audit trail: hash-chained audit log, persistent SQLite storage, and API token protection.

**Quick Start with Docker**

Requires Docker with Compose v2.

```bash
cp .env.example .env
docker compose up -d --build
```

Open `http://localhost:3000`. The API listens on `http://localhost:8000` and binds to `127.0.0.1` by default.

Stop everything:

```bash
make down
```

**Demo Target**

Starts a pre-seeded vulnerable Linux SSH target for collector testing at `127.0.0.1:2222`, user `root`, password `witcher-demo`.

```bash
make demo
```

**Run Locally**

Backend, Python 3.11:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
PYTHONPATH=. uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

Frontend, Node 18 or newer:

```bash
npm --prefix frontend install
npm --prefix frontend run dev -- --host 127.0.0.1 --port 3000
```

Open `http://127.0.0.1:3000`.

Note: WeasyPrint needs Pango and Cairo system libraries. On macOS use `brew install pango cairo gdk-pixbuf`. The Docker image already includes them. If WeasyPrint is unavailable, PDF export falls back to ReportLab.

**CLI Collector**

Collect read-only evidence over SSH without dropping binaries or scripts on the target.

```bash
python -m collector.witcher_collect --hosts 10.24.8.15,10.24.8.16 -u analyst -k ~/.ssh/id_ed25519 --since 24h -o witcher_bundle.json
```

**Tests**

```bash
PYTHONPATH=. pytest backend/tests/
PYTHONPATH=. python3 harness/run_eval.py
```

**Configuration**

Copy `.env.example` to `.env` and edit as needed.

| Variable | Default | Purpose |
| --- | --- | --- |
| `WITCHER_PORT_API` | `8000` | API port |
| `WITCHER_PORT_UI` | `3000` | UI port |
| `WITCHER_AI_PROVIDER` | `heuristic` | `heuristic`, `gemini`, `openai`, or `ollama` |
| `WITCHER_REDACT_PII` | `true` | Mask secrets and private data before external AI calls |
| `WITCHER_API_TOKEN` | empty | Optional Bearer token for API access |
| `WITCHER_CORS_ORIGINS` | localhost origins | Allowed UI origins |

AI keys and runtime data stay in `data/` and `.env`, both excluded from git.

**Project Layout**

| Path | Contents |
| --- | --- |
| `backend/app.py` | FastAPI application and endpoints |
| `backend/engine/` | Artifact analyzer, AI scorer, copilot, models |
| `backend/analyzers/` | PE, .NET, ELF, packer, unpack, IOC, YARA, VMProtect triage |
| `backend/artifact_report.py` | HTML and PDF report generation |
| `frontend/` | React, TypeScript, Tailwind UI |
| `collector/` | Zero-drop SSH collector |
| `sidecars/` | Optional VMProtect Wine and Unicorn isolation workers |
| `docs/` | Pipeline documentation |
| `harness/` | Replay evaluation harness |

**Safety**

- Witcher never executes uploaded samples on the host.
- The VMProtect lab runs sidecars with `--network none`, read-only root, dropped capabilities, and memory limits.
- Uploaded samples, databases, logs, and AI keys are ignored by git.
- Indicators are defanged in reports so they cannot be clicked by accident.

**Documentation**

See `docs/ARTIFACT_PIPELINE.md` for the full pipeline order and audit trail.
