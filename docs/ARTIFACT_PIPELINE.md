# Witcher Artifact Flow: Universal Static Analysis Pipeline

Every uploaded artifact (PE, .NET, ELF, Go, Mach-O, script, archive, or unknown binary) executes the **same deterministic pipeline** inside `backend/engine/artifact_analyzer.py:analyze_artifact_flow()` with zero sample execution.

## Mandatory Execution Order

1. **Magic & Structural Headers** (`pe_analyzer.py`, `elf_analyzer.py`, `dotnet_analyzer.py`):
   - Prioritizes magic bytes over file extension.
   - Extracts sections, entropy profiles, imports, exports, PE resources, overlay, Authenticode certificate CN/issuer (read-only `openssl pkcs7`), and MinGW/CRT detection.
   - For `.NET / CLR`: parses ECMA-335 `#~` metadata tables (`AssemblyRef`, `ModuleRef`, `TypeRef`, `MemberRef`, `ImplMap` P/Invoke DLL -> Win32 API).
1b. **Commercial Packer, Virtualizer & Masquerade Detector** (`packer_detector.py`):
   - Identifies VMProtect, Themida/WinLicense, Enigma, Obsidium, ASPack, MPRESS, UPX, Petite, ConfuserEx, PyInstaller, AutoIt, NSIS, InnoSetup, and generic code-wiped packers (`.text`/`.rdata`/`.data` `SizeOfRawData == 0` with dominant high-entropy section).
   - Flags `is_static_blind_spot` and `network_blind_spot.blind_spot_type="encrypted_packer"` honestly when static IOC/C2/kill-switch recovery is mathematically impossible without runtime unpacking or memory dump.
   - Detects unsigned masquerading (`T1036.005`) when filename mimics known signed software without Authenticode.
   - Filters false-positive `Gzip Stream` magic hits inside high-entropy encrypted sections using actual `zlib` header/stream verification.
1c. **VMProtect & Virtualizer Lab (`vmp_lab`: `vmp_triage.py`, `sidecars/vmp_emu/`, `sidecars/vmp_wine/`, `vmp_emu_client.py`, `vmp_wine_client.py`)**:
   - **Tier 1 (always on, zero new deps)**: confirms `VMENTER` disassembly (`push imm; call rel32 -> pushfd/pushfq`), estimates `VMENTER` stub density, maps anti-analysis stub API profile (`WinSta0`, `WTS`, `Affinity/RDTSC`, `VirtualQuery`, dynamic resolver), detects shifted data directories, and builds a tailored **Companion Capture Kit (.md)** for isolated Windows VM dumping.
   - **Tier 2a (`witcher-vmp-wine:latest`, `linux/amd64` air-gapped Docker sidecar, preferred when available)**: runs Wine + Xvfb with a RAM-tmpfs pre-warmed prefix (`--platform linux/amd64 --network none --read-only --cap-drop ALL --cap-add SYS_PTRACE --security-opt no-new-privileges --pids-limit 192 --memory 3g --cpus 2 --tmpfs /tmp:size=1280m,exec,mode=1777`, zero secret mounts), polls `/proc/<pid>/mem` proportionally across wiped PE sections (`.text`, `.itext`, `.rdata`, `.data`, `.pdata`), and reconstructs a raw-aligned PE dump back into the universal Witcher pipeline.
   - **Tier 2b (`witcher-vmp-emu:latest`, pure Unicorn Engine fallback)**: runs with synthetic GDT/TEB/PEB/LDR and API hooks (`--network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 1g --cpus 1`), tracking Coogan-style inside-out API/string trace and section writes.
   - Build sidecars once Docker Desktop is running: `docker build --platform linux/amd64 -t witcher-vmp-wine:latest sidecars/vmp_wine` and `docker build -t witcher-vmp-emu:latest sidecars/vmp_emu`.
2. **Script Deobfuscation & AST** (`script_flow_analyzer.py`):
   - PowerShell, JS/TS/VBS, PHP, Python AST (non-executing), Batch, Shell.
3. **Obfuscated String-Table Recovery** (`string_obf_hunter.py`):
   - Scans up to 4 MB (head + tail for files > 4 MB so EOF tables are never missed).
   - Discovers embedded 60..66-char alphabets and 16..48-char hex/ASCII keys.
   - Attempts standard Base64 (including space variants) and keyed Vigenere/shift + Base64 decode automatically.
   - Bubbles recovered strings into `decoded_layers`, `embedded_urls`, `embedded_ips`, `suspicious_paths`, `yara_draft`, and DAG.
3b. **Multi-Stage LCG64 + aPLib Blob Hunter** (`aplib_lcg_hunter.py`):
   - Pure-Python, bomb-guarded `aplib_depack()` plus 64-bit Knuth/PCG LCG stream cipher (`a=0x5851f42d4c957f2d`, `c=0x14057b7ef767814f`).
   - Detects XOR+aPLib cipher stubs and extracts dynamic 64-bit seeds directly from decryptor instructions (zero hardcoded case seeds or addresses).
   - Walks length-prefixed `.data` blobs, prioritizes aPLib decompression when control bytes exist, extracts strings/XML/URLs (including `.onion`), embedded compressed PEs, and MITRE capabilities (`T1486`, `T1490`, `T1484.001`, `T1547.001`, `T1027.002`).
4. **PIC Shellcode & Reverse-Stager Hunter** (`shellcode_hunter.py`):
   - Detects `mov reg, imm64` containing `AF_INET` `struct sockaddr_in` (`<ip>:<port>`).
   - Detects PEB walk (`gs:[0x60]` / `fs:[0x30]`), ROR13 API hashing (`ror reg, 0x0d`), and minimal-import RWX custom-section stubs.
5. **Binary Static RE & Automatic Import-XREF Sinks** (`deep_re_engine.py`):
   - Runs `rabin2`/`r2` read-only metadata & function analysis.
   - Automatically runs `find_import_xrefs_r2()` on every native PE/ELF `<= 6 MB` at upload time to attach real network/injection/persistence sink callers (`XREF_SINK`) directly to the DAG and record `decoder_candidates`.
   - Optional `Deep RE` button runs full **Ghidra 12.1 headless** decompilation (`4000` chars/func, API-prioritized, exporting `api_calls` & `refs_strings`).
6. **Anti-False-Positive IOC Classification & Scoring** (`ioc_classifier.py`):
   - Filters XML namespaces, truncated fragments, and version-string pseudo-IPs (`1.47.0.0`, `1.0.0.0`).
   - Categorizes URLs into `c2_suspicious`, `download_cdn`, `repo_release`, `external_api`, `docs_oss`, `social_community`, `localhost_ipc`, and groups them by domain.
   - Detects known-good OSS libraries (`liblzma`, `zlib`, `openssl`, `sqlite3`, `zstd`, `libcurl`).
   - Flags `network_blind_spot` whenever network APIs exist with `0` plaintext/recovered URLs or IPs.
   - Produces explainable `risk_breakdown` deltas and records `header_meta.pipeline_stages`.
7. **Recursive Zero-Execution Unpacking** (`unpack_engine.py`):
   - Safely extracts embedded PEs, compressed streams, non-manifest PE resources, ZIP, and repeating XOR payloads; known-good dependency DLLs are tagged `CONTAINS_LIB` and collapsed by default.
8. **Human-Readable Pseudocode** (`pseudo_readable.py`):
   - Deterministic cleanup (`extraout_*`, SEH frame, `vtable`, `std::mutex`, `shared_ptr` refcount, `sockaddr_in`, `ROR13`) plus optional persistent AI variable/function renaming (`POST /api/artifacts/{case_id}/beautify-func/{node_id}`).

## Audit Trail
Every `ArtifactFlowRecord` persists `header_meta.pipeline_stages` showing which stages `ran`, `skipped` (with reason, e.g. managed `.NET IL` or `>6MB limit`), or raised `alert` (`network_blind_spot`).
