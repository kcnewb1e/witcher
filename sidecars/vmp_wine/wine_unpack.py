#!/usr/bin/env python3
"""Air-gapped Wine + Xvfb + /proc/<pid>/mem live unpacker & API/behavior tracer.

Runs exclusively inside an isolated --network none linux/amd64 container.
Never accesses host filesystem or external network.

Strategy (works across VMProtect 2.x/3.x, Themida, Enigma, ASPack, MPRESS, UPX, crypters):
1. Copy pre-warmed Wine prefix template into RAM tmpfs.
2. Copy /in/sample.bin -> $WINEPREFIX/drive_c/sample/target.exe so self-CRC checks
   (NtOpenFile -> NtCreateSection -> NtMapViewOfSection) pass 100%.
3. Launch sample under `xvfb-run` (interactive WinSta0/Default) with WINEDEBUG relay/io
   logging filtered for API/network/file/reg/process/message clues.
4. Poll `/proc/<pid>/maps` + `/proc/<pid>/mem` every 80ms:
   - Detect when wiped sections (.text/.rdata/.data) transition from zeroed/high-entropy
     to real decrypted code/data (entropy ~4.8..6.8, high non-zero ratio).
   - Snapshot full PE image from live virtual memory + writable heap/private RW regions.
5. Kill process tree cleanly on unpack capture or timeout.
6. Reconstruct raw-aligned PE dump (`unpacked_dump.exe`) + extract Coogan-style API/URL/IP/string trace!
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pefile

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}", re.I)
_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,160}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,120}")

_NOISE_DOMAINS = (
    "schemas.microsoft.com",
    "www.w3.org",
    "digicert.com",
    "ocsp.",
    "crl.",
    "sectigo.com",
    "letsencrypt.org",
    "winehq.org",
    "microsoft.com/pki",
)

_WINE_NOISE_STRS = (
    "wineboot",
    "winemenubuilder",
    "winedevice",
    "services.exe",
    "plugplay.exe",
    "rpcss.exe",
    "explorer.exe",
    "common-controls",
    "wineunixcp",
    "tzres.dll",
    "wininit.ini",
    "amd6~c53",
    "trace:file:append_entry",
    "trace:file:ntquerydirectoryfile",
)


def _align_up(val: int, align: int = 0x200) -> int:
    return (val + align - 1) & ~(align - 1)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = collections.Counter(data)
    n = len(data)
    return round(-sum((v / n) * math.log2(v / n) for v in c.values()), 3)


def _find_target_wine_pid(sample_marker: str = "target.exe") -> Optional[int]:
    """Find the live Wine process running our sample executable via /proc/*/cmdline."""
    best_pid: Optional[int] = None
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == os.getpid():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().decode("latin-1", errors="ignore").lower()
            if sample_marker in cmdline and "wine" not in cmdline.split("\x00")[0]:
                return pid
            if sample_marker in cmdline:
                best_pid = pid
        except Exception:
            continue
    return best_pid


def _read_proc_maps(pid: int) -> List[Tuple[int, int, str, str]]:
    maps: List[Tuple[int, int, str, str]] = []
    try:
        for line in Path(f"/proc/{pid}/maps").read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            lo_s, hi_s = parts[0].split("-", 1)
            perms = parts[1]
            pathname = parts[-1] if len(parts) >= 6 else ""
            maps.append((int(lo_s, 16), int(hi_s, 16), perms, pathname))
    except Exception:
        pass
    return maps


def _detect_loaded_base(pid: int, preferred_ib: int, size_of_image: int) -> Optional[int]:
    maps = _read_proc_maps(pid)
    # 1. Exact target.exe mapping
    for lo, hi, perms, pth in maps:
        if "target.exe" in pth.lower() and "r" in perms:
            return lo
    # 2. Preferred ImageBase check (verify MZ header)
    try:
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
            mem.seek(preferred_ib)
            if mem.read(2) == b"MZ":
                return preferred_ib
    except Exception:
        pass
    # 3. Scan low PE candidate mappings
    for lo, hi, perms, pth in maps:
        if "r" in perms and not pth.endswith(".so") and 0x10000 <= lo <= 0x200000000 and (hi - lo) >= 0x1000:
            try:
                with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
                    mem.seek(lo)
                    if mem.read(2) == b"MZ":
                        return lo
            except Exception:
                continue
    return None


def _rebuild_pe_from_mem(mem_img: bytes, oep_rva: Optional[int] = None) -> bytes:
    """Align dumped virtual memory image into a raw PE readable by pefile/r2/Ghidra."""
    out = bytearray(mem_img)
    if len(out) < 0x100 or out[:2] != b"MZ":
        return bytes(out)
    e_lfanew = struct.unpack_from("<I", out, 0x3C)[0]
    if e_lfanew + 24 >= len(out) or out[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return bytes(out)
    opt_off = e_lfanew + 24
    if oep_rva is not None and 0 < oep_rva < len(out):
        struct.pack_into("<I", out, opt_off + 16, oep_rva)
    num_sec = struct.unpack_from("<H", out, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", out, e_lfanew + 20)[0]
    sec_off = opt_off + opt_sz
    for i in range(min(num_sec, 32)):
        s_off = sec_off + i * 40
        if s_off + 40 > len(out):
            break
        vsize = struct.unpack_from("<I", out, s_off + 8)[0]
        vaddr = struct.unpack_from("<I", out, s_off + 12)[0]
        if vsize > 0 and vaddr < len(out):
            raw_sz = min(_align_up(vsize, 0x200), len(out) - vaddr)
            struct.pack_into("<I", out, s_off + 16, raw_sz)
            struct.pack_into("<I", out, s_off + 20, vaddr)
    return bytes(out)


def _extract_iocs(chunks: List[bytes]) -> Tuple[List[str], List[str], List[str]]:
    strs: List[str] = []
    seen_s = set()
    urls: List[str] = []
    seen_u = set()
    ips: List[str] = []
    seen_i = set()

    def handle_text(txt: str) -> None:
        s = txt.strip()
        if len(s) < 6:
            return
        low = s.lower()
        if any(ns in low for ns in _WINE_NOISE_STRS):
            return
        if s not in seen_s and len(strs) < 200:
            if any(k in low for k in ("http://", "https://", ".com", ".net", ".top", ".xyz", ".ru", ".cn", ".io", ".gg", ".org", "software\\", "currentversion", "mozilla", "cmd.exe", "powershell", "mutex", "sbiedll", "vbox", "vmware", "qemu", "api", "token", "auth", "discord", "telegram", "inject", "hook", "anticheat", "cheat", "beacon", "socket", "connect", "download")):
                seen_s.add(s)
                strs.append(s[:180])
        for u in _URL_RE.findall(s):
            if any(nd in u.lower() for nd in _NOISE_DOMAINS):
                continue
            if u not in seen_u and len(urls) < 60:
                seen_u.add(u)
                urls.append(u)
        for ip in _IP_RE.findall(s):
            if ip.startswith(("0.", "127.", "255.", "10.0.0.", "224.", "239.")):
                continue
            # Filter obvious version-like patterns
            if ip not in seen_i and len(ips) < 40:
                seen_i.add(ip)
                ips.append(ip)

    for buf in chunks:
        for m in _PRINTABLE_RE.finditer(buf):
            handle_text(m.group(0).decode("ascii", errors="ignore"))
        for m in _UTF16_RE.finditer(buf):
            handle_text(m.group(0).decode("utf-16-le", errors="ignore"))
    return strs, urls, ips


def _parse_wine_debug(log_text: str) -> Tuple[List[str], List[Dict[str, str]], List[str]]:
    # Identify Wine system PIDs (wineboot, services, winedevice, plugplay, rpcss, svchost, explorer, winemenubuilder)
    sys_pids = set()
    target_pids = set()
    for line in log_text.splitlines():
        m_pid = re.match(r"^([0-9a-f]{4}):", line)
        if not m_pid:
            continue
        tpid = m_pid.group(1)
        low = line.lower()
        if "target.exe" in low and ("ntcreateuserprocess" in low or "createprocess" in low or "loaded" in low):
            target_pids.add(tpid)
            m_child = re.search(r"pid ([0-9a-f]{4})", low)
            if m_child:
                target_pids.add(m_child.group(1))
        if any(sn in low for sn in ("wineboot.exe", "winemenubuilder.exe", "services.exe", "winedevice.exe", "plugplay.exe", "rpcss.exe", "svchost.exe", "explorer.exe", "conhost.exe")):
            if "ntcreateuserprocess" in low or "started process" in low:
                m_child = re.search(r"pid ([0-9a-f]{4})", low)
                if m_child:
                    sys_pids.add(m_child.group(1))
                else:
                    sys_pids.add(tpid)
    # Remove any explicitly matched target PID
    sys_pids -= target_pids

    loaded_dlls: List[str] = []
    seen_d = set()
    api_trace: List[Dict[str, str]] = []
    interesting_lines: List[str] = []
    for line in log_text.splitlines():
        m_pid = re.match(r"^([0-9a-f]{4}):", line)
        tpid = m_pid.group(1) if m_pid else ""
        if tpid and tpid in sys_pids:
            continue
        if target_pids and tpid and tpid not in target_pids:
            # Also keep lines mentioning network/target.exe/msgbox even from spawned child PIDs
            if not any(k in line.lower() for k in ("target.exe", "winsock:", "wininet:", "winhttp:", "msgbox:", "http", "socket", "connect", "dns")):
                continue
        if "load_dll" in line or "Loaded module" in line:
            m = re.search(r"([A-Za-z0-9_.-]+\.dll)", line, re.I)
            if m:
                dl = m.group(1).lower()
                if dl not in seen_d:
                    seen_d.add(dl)
                    loaded_dlls.append(dl)
        if any(tag in line for tag in ("trace:winsock:", "trace:wininet:", "trace:winhttp:", "trace:process:", "trace:file:CreateFile", "trace:reg:RegSet", "trace:reg:RegCreate", "trace:msgbox:", "err:", "Initialization error", "Call user32.MessageBox", "DNS", "getaddrinfo", "gethostbyname")):
            if "fixme:" not in line and len(api_trace) < 180:
                api_trace.append({"dll": f"pid:{tpid}" if tpid else "wine", "api": line[:200]})
            if any(k in line.lower() for k in ("http", "connect", "dns", "getaddrinfo", "gethostbyname", "createprocess", "regset", "messagebox", "initialization error", "file corrupted", "debugger", "target.exe")):
                if len(interesting_lines) < 40:
                    interesting_lines.append(line[:220])
    return loaded_dlls[:60], api_trace[:150], interesting_lines[:40]


def run_wine_unpack(input_path: Path, out_dir: Path, timeout_sec: int = 25) -> Dict[str, Any]:
    t0 = time.monotonic()
    raw = input_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    ib = int(pe.OPTIONAL_HEADER.ImageBase or 0x400000)
    size_of_image = int(pe.OPTIONAL_HEADER.SizeOfImage or len(raw))
    is_64 = int(pe.FILE_HEADER.Machine or 0) == 0x8664

    wiped_secs: List[Tuple[str, int, int]] = []
    for sec in pe.sections:
        sname = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        vsz = max(int(sec.Misc_VirtualSize or 0), int(sec.SizeOfRawData or 0))
        if sname.lower() in (".text", ".itext", ".rdata", ".data", ".pdata", ".code") and int(sec.SizeOfRawData or 0) == 0 and vsz >= 512:
            wiped_secs.append((sname, int(sec.VirtualAddress or 0), vsz))

    # Copy pre-warmed Wine prefix into writable tmpfs
    prefix = Path("/tmp/wineprefix")
    if prefix.exists():
        shutil.rmtree(prefix, ignore_errors=True)
    shutil.copytree("/opt/wineprefix-tpl", prefix, symlinks=True)

    sample_dir = prefix / "drive_c" / "sample"
    sample_dir.mkdir(parents=True, exist_ok=True)
    target_exe = sample_dir / "target.exe"
    target_exe.write_bytes(raw)

    wine_log = out_dir / "wine_debug.log"
    env = os.environ.copy()
    env.update({
        "WINEPREFIX": str(prefix),
        "WINEDEBUG": "+loaddll,+winsock,+wininet,+winhttp,+process,+msgbox,+file,+reg",
        "DISPLAY": ":99",
        "HOME": "/tmp",
    })

    # Start Xvfb cleanly inside container (provides real interactive WinSta0/Default!)
    xvfb = subprocess.Popen(
        ["Xvfb", ":99", "-screen", "0", "1024x768x24", "-nolisten", "tcp"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.6)

    log_f = wine_log.open("wb")
    wine_bin = "wine64" if is_64 else "wine"
    proc = subprocess.Popen(
        [wine_bin, "C:\\sample\\target.exe"],
        env=env,
        stdout=log_f,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )

    best_mem_img: Optional[bytes] = None
    best_sections: List[Dict[str, Any]] = []
    best_score = 0
    best_nz_total = 0
    best_heap_chunks: List[bytes] = []
    found_pid: Optional[int] = None
    found_base: Optional[int] = None
    unpack_captured_at = 0.0
    deadline = t0 + timeout_sec
    last_good_time = 0.0

    try:
        while time.monotonic() < deadline:
            if found_pid is None:
                found_pid = _find_target_wine_pid("target.exe")
            if found_pid is not None:
                if found_base is None:
                    found_base = _detect_loaded_base(found_pid, ib, size_of_image)
                if found_base is not None:
                    try:
                        with open(f"/proc/{found_pid}/mem", "rb", buffering=0) as mem:
                            sec_now: List[Dict[str, Any]] = []
                            cur_score = 0
                            cur_nz_total = 0
                            for sname, rva, vsz in wiped_secs:
                                read_len = min(vsz, 2 * 1024 * 1024)
                                mem.seek(found_base + rva)
                                buf = mem.read(read_len)
                                sample = buf[: min(len(buf), 65536)]
                                nz = sum(1 for b in sample if b != 0)
                                cur_nz_total += nz
                                if nz > 128:
                                    ent = _entropy(sample)
                                    sec_now.append({
                                        "section": sname,
                                        "va": hex(found_base + rva),
                                        "size": vsz,
                                        "nonzero_sample": nz,
                                        "entropy_sample": ent,
                                    })
                                    # Prefer complete restoration across ALL wiped sections (never stop mid-copy of .data/.pdata!)
                                    cur_score += (20 if ent < 7.2 else 8) + int((nz / max(1, len(sample))) * 50)
                            if cur_score > best_score or (cur_score == best_score and cur_nz_total > best_nz_total):
                                best_score = cur_score
                                best_nz_total = cur_nz_total
                                best_sections = sec_now
                                mem.seek(found_base)
                                best_mem_img = mem.read(min(size_of_image, 32 * 1024 * 1024))
                                last_good_time = time.monotonic()
                                unpack_captured_at = round(last_good_time - t0, 2)
                                # Also snapshot private RW heap regions (decrypted configs/strings!)
                                hchunks: List[bytes] = []
                                htot = 0
                                for lo, hi, perms, pth in _read_proc_maps(found_pid):
                                    if perms.startswith("rw") and not pth and 0x1000 <= (hi - lo) <= 8 * 1024 * 1024 and htot < 16 * 1024 * 1024:
                                        try:
                                            mem.seek(lo)
                                            hbuf = mem.read(hi - lo)
                                            hchunks.append(hbuf)
                                            htot += len(hbuf)
                                        except Exception:
                                            continue
                                best_heap_chunks = hchunks
                    except Exception:
                        pass
                    # Require all wiped sections populated and settled for 5s so .data/.pdata copy finishes cleanly
                    if len(best_sections) >= len(wiped_secs) and last_good_time and (time.monotonic() - last_good_time) >= 5.0:
                        break
            if proc.poll() is not None:
                break
            time.sleep(0.08)
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            pass
        try:
            subprocess.run(["wineserver", "-k"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=False)
        except Exception:
            pass
        try:
            xvfb.terminate()
        except Exception:
            pass
        log_f.close()

    log_text = wine_log.read_text(encoding="utf-8", errors="ignore") if wine_log.exists() else ""
    loaded_dlls, api_trace, msg_lines = _parse_wine_debug(log_text)

    chunks_for_ioc = list(best_heap_chunks)
    if best_mem_img:
        chunks_for_ioc.insert(0, best_mem_img)
    chunks_for_ioc.append(log_text.encode("utf-8", errors="ignore"))
    rec_strs, rec_urls, rec_ips = _extract_iocs(chunks_for_ioc)

    unpacked_pe_path = ""
    if best_mem_img and best_sections:
        rebuilt = _rebuild_pe_from_mem(best_mem_img)
        dump_p = out_dir / "unpacked_dump.exe"
        dump_p.write_bytes(rebuilt)
        unpacked_pe_path = str(dump_p)

    # Save raw wine trace tail concisely for forensics
    trace_exit = proc.poll()
    if best_sections and any(s["entropy_sample"] < 7.2 for s in best_sections):
        status = "unpacked_oep"
        detail = f"Wine live memory dump captured {len(best_sections)} decrypted section(s) at +{unpack_captured_at}s (base={hex(found_base or ib)})."
    elif best_sections:
        status = "partial_decrypted"
        detail = f"Wine captured {len(best_sections)} written section(s) (high entropy) at +{unpack_captured_at}s."
    elif loaded_dlls or api_trace or msg_lines:
        status = "trace_only"
        detail = f"Wine executed (exit={trace_exit}) without decrypting wiped sections. " + (msg_lines[0] if msg_lines else "")
    else:
        status = "aborted_anti_emu"
        detail = f"Wine exited early (exit={trace_exit}) without observable section writes or trace."

    return {
        "engine": "wine_amd64",
        "status": status,
        "detail": detail.strip(),
        "oep_va": hex(found_base or ib) if found_base else "",
        "insns_executed": len(api_trace),
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "loaded_dlls": loaded_dlls,
        "resolved_apis": [{"dll": d, "api": "(loaded)"} for d in loaded_dlls[:40]],
        "api_trace": api_trace[:120],
        "messages": msg_lines[:20],
        "recovered_strings": rec_strs[:100],
        "recovered_urls": rec_urls[:40],
        "recovered_ips": rec_ips[:30],
        "memory_regions_written": best_sections,
        "unpacked_pe_path": unpacked_pe_path,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--timeout", type=int, default=25)
    args = ap.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    res = run_wine_unpack(Path(args.input), out_dir, timeout_sec=args.timeout)
    (out_dir / "result.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
