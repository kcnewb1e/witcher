<p align="center">
  <img src="frontend/public/logo.png" width="160" alt="Witcher" />
</p>

<p align="center">
  <strong>Witcher Artifact Flow</strong><br />
  Static malware analysis and unpacking workbench for PE, .NET, ELF, Go, Android APK, JVM bytecode, scripts, and archives.<br />
  Zero execution. Local-first. Evidence-backed. SOC-ready.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/License-Apache_2.0-dc2626?style=for-the-badge&labelColor=0b0f17" alt="License Apache 2.0" />
  <img src="https://img.shields.io/badge/Python-3.11-38bdf8?style=for-the-badge&logo=python&logoColor=white&labelColor=0b0f17" alt="Python 3.11" />
  <img src="https://img.shields.io/badge/React-18-38bdf8?style=for-the-badge&logo=react&logoColor=white&labelColor=0b0f17" alt="React 18" />
  <img src="https://img.shields.io/badge/Docker-Ready-10b981?style=for-the-badge&logo=docker&logoColor=white&labelColor=0b0f17" alt="Docker Ready" />
  <img src="https://img.shields.io/badge/Tests-149_Passed-10b981?style=for-the-badge&labelColor=0b0f17" alt="Tests 149 Passed" />
  <img src="https://img.shields.io/badge/Exports-YARA_|_Sigma_|_Suricata_|_STIX-f59e0b?style=for-the-badge&labelColor=0b0f17" alt="Exports YARA Sigma Suricata STIX" />
  <img src="https://img.shields.io/badge/Execution-Zero_Run-ef4444?style=for-the-badge&labelColor=0b0f17" alt="Zero Execution" />
</p>

Witcher analyzes untrusted files in an autonomous static pipeline and turns them into an interactive DAG flow, decoded layers, categorized IOCs, detection rules, cross-case correlations, and executive PDF reports. Every finding links back to a byte offset, hash, or parsed structure so analysts can verify it directly.

**How It Works**

<p align="center">
  <img src="docs/architecture-flow.png" alt="Witcher Artifact Flow Pipeline Diagram" />
</p>

**Key Capabilities**

- Autonomous one-shot pipeline: magic-byte classification for Windows PE, .NET, ELF, Go, Android APK/DEX, JVM `.class`, Mach-O, scripts, and archives.
- Multi-stage static unpacking: automatic UPX decompression (PE and ELF up to 64 MB), embedded PE/ZIP/Base64-JAR carving, zlib/gzip/bzip2/lzma streams, XOR/RC4/Base64 decryption, and Dalvik byte-transform unpacking.
- Android APK and JVM bytecode analysis: AES/CRLX/SVLT asset decryption, PNG trailer carving, StringFog decoding, optional `jadx`/`dexdump` fallback, and pure-Python JVM constant-pool extraction (zero `javap` required).
- Packer, virtualizer, and template detection: VMProtect, Themida, Enigma, UPX, ConfuserEx, PyInstaller, Go `garble`, XMRig configs, ClickFix lures, TeamCity XStream RCE (`CVE-2026-63077`), and AWS EC2 recon.
- VMProtect lab: optional air-gapped Wine amd64 and Unicorn sidecars (`--network none`) for VM entry triage and memory polling.
- SOC detection and hunting exports: validated **YARA** drafts, **Suricata 6/7** rules, **Sigma 2.x** multi-document YAML (verified with `pySigma`), **STIX 2.1** JSON bundles (verified with OASIS `stix2-validator`), and deterministic **KQL / SPL / EQL** threat hunting queries.
- Grounded AI Copilot and URL role classification: evidence-grounded Artifact AI Copilot with verified citations, IOC hallucination scrubbing, and deterministic-first URL role triage (`primary_c2`, `dead_drop_resolver`, `stage2_payload`, `cloud_storage_abuse`, `benign_oss`).
- Campaign correlation and runtime trace compare: cross-case clustering by SHA-256, imphash, domain, IP, and capability; two-artifact diff API; Zeek TSV/JSONL, HAR, and Sysmon trace comparison.
- Grounded AI and reporting: optional cloud or local AI with PII redaction, anti-hallucination guardrails, DFIR next-step suggestions, WeasyPrint A4 PDF/HTML/Markdown reports, and defanged indicators (`hxxps://`, `wxxss://`).
- Storage and audit safety: SHA-256 content-addressed blob deduplication, hash-chained SQLite audit log, and fail-closed Bearer token auth on non-loopback binds.

**Quick Start with Docker**

Requires Docker with Compose v2.

```bash
cp .env.example .env
docker compose up -d --build
```

Open `http://localhost:3000`. The API listens on `http://localhost:8000` and binds to `127.0.0.1` by default. Docker Compose automatically starts `re-sandbox` (air-gapped internal network, read-only rootfs) with `radare2`, `upx`, `dexdump`, `jadx`, `file`, and `binutils` pre-installed, while the API image includes `pango`/`cairo`/`gdk-pixbuf` and `openssl`.

Stop everything:

```bash
make down
```

**Run Locally**

Backend (Python 3.11):

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
PYTHONPATH=. uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

Frontend (Node 18 or newer):

```bash
npm --prefix frontend install
npm --prefix frontend run dev -- --host 127.0.0.1 --port 3000
```

Open `http://127.0.0.1:3000`.

Note: On macOS install `brew install pango cairo gdk-pixbuf` for WeasyPrint PDF styling (falls back to ReportLab if absent). Install `brew install upx` for automatic static UPX decompression. The Docker image already includes system libraries.

**Tests and Build**

```bash
PYTHONPATH=. pytest backend/tests/
npm --prefix frontend run build
```

**CLI Collector and Demo Target**

Collect read-only evidence over SSH without dropping binaries or scripts on the target:

```bash
python -m collector.witcher_collect --hosts 10.24.8.15,10.24.8.16 -u analyst -k ~/.ssh/id_ed25519 --since 24h -o witcher_bundle.json
```

Start the local demo SSH target (`127.0.0.1:2222`, user `root`, password `witcher-demo`):

```bash
make demo
```

**Configuration**

Copy `.env.example` to `.env` and adjust as needed.

| Variable | Default | Purpose |
| --- | --- | --- |
| `WITCHER_PORT_API` | `8000` | API port |
| `WITCHER_PORT_UI` | `3000` | UI port |
| `WITCHER_BIND_ADDR` | `127.0.0.1` | Bind interface (non-loopback requires `WITCHER_API_TOKEN`) |
| `WITCHER_API_TOKEN` | empty | Bearer token for API protection |
| `WITCHER_AI_PROVIDER` | `heuristic` | `heuristic`, `gemini`, `openai`, or `ollama` |
| `GEMINI_API_KEY` | empty | API key for Gemini provider |
| `OPENAI_API_KEY` | empty | API key for OpenAI-compatible provider |
| `OLLAMA_URL` | `http://ollama:11434` | Local Ollama endpoint |
| `OLLAMA_MODEL` | `llama3.2` | Local Ollama model name |
| `WITCHER_REDACT_PII` | `true` | Mask secrets and private data before external AI calls |
| `WITCHER_CORS_ORIGINS` | localhost origins | Allowed UI origins |
| `WITCHER_MAX_ARTIFACT_BYTES` | `52428800` | Max upload size (50 MB) |
| `WITCHER_RE_SANDBOX_URL` | `http://re-sandbox:9090` | Optional isolated RE sidecar |

AI keys, databases, and uploaded artifacts stay in `data/` and `.env`, both excluded from git.

**Project Layout**

| Path | Contents |
| --- | --- |
| `backend/app.py` | FastAPI endpoints, auth, rate limits, exports |
| `backend/storage.py` | SQLite WAL persistence, SHA-256 CAS blob storage, audit log |
| `backend/engine/` | Artifact analyzer, autonomous router, correlator, AI scorer |
| `backend/analyzers/` | PE, .NET, ELF, APK, JVM `.class`, UPX/unpack, detection exporters, Zeek/HAR |
| `backend/artifact_report.py` | Luxury Obsidian and Crimson HTML/PDF report renderer |
| `frontend/` | React, TypeScript, Tailwind CSS UI |
| `collector/` | Zero-drop SSH collector |
| `sidecars/` | Optional VMProtect Wine and Unicorn isolation workers |
| `docs/` | Architecture diagrams and playbooks |

**Security Notes**

- Witcher never executes uploaded samples on the host.
- Optional VMProtect sidecars run with `--network none`, read-only root, dropped capabilities, and memory limits.
- Optional host tools (`upx`, `jadx`, `dexdump`, `radare2`) run strictly as static analyzers with timeouts and bounded reads.
- PDF rendering blocks external `http://`, `https://`, and `file://` fetches via a strict `url_fetcher`.
- Non-loopback bindings fail closed (HTTP 503) unless `WITCHER_API_TOKEN` is configured.
- Indicators are defanged by default (`hxxps://`, `wxxss://`) to prevent accidental clicks.

**Documentation**

- `docs/ARTIFACT_PIPELINE.md` for full pipeline order and audit trail
- `docs/ANDROID_DROPPER_PLAYBOOK.md` for multi-stage Android dropper analysis
