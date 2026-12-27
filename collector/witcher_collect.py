"""Zero-drop remote forensic collector inspired by BloodHound.py.

Streams read-only POSIX probes over AsyncSSH stdin without writing any files
or binaries to the target filesystem (0 bytes dropped on target). Also supports
Docker image .tar/daemon inspection, web server log slicing, and offline bundles.
"""

from __future__ import annotations

import argparse
import asyncio
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import sys
import tarfile
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, BinaryIO, Dict, Iterator, List, Optional, Tuple

from collector.log_adapters import AdapterStreamState, normalize_log_line

try:
    import asyncssh  # type: ignore
except ImportError:  # pragma: no cover
    asyncssh = None


_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")


def validate_ssh_target(host: str) -> str:
    """Validate SSH host string and block cloud metadata/unspecified/link-local addresses."""
    clean = (host or "").strip()
    if not clean or clean.startswith("-") or not _SSH_HOST_RE.match(clean):
        raise ValueError(f"Invalid SSH target hostname: {host!r}")
    bare = clean.strip("[]")
    if bare.lower() in ("metadata.google.internal", "metadata", "169.254.169.254", "0.0.0.0"):
        raise ValueError(f"Blocked metadata or unspecified SSH target: {clean}")

    ips: List[str] = []
    try:
        ipaddress.ip_address(bare)
        ips.append(bare)
    except ValueError:
        try:
            infos = socket.getaddrinfo(bare, None, type=socket.SOCK_STREAM)
            ips = [info[4][0] for info in infos]
        except socket.gaierror:
            ips = []

    for ip_str in ips:
        ip_obj = ipaddress.ip_address(ip_str.split("%")[0])
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ValueError(f"Blocked link-local or unspecified SSH target address: {ip_obj}")
    return clean


def resolve_ssh_known_hosts() -> Any:
    """Resolve known_hosts cleanly; fail closed to ~/.ssh/known_hosts unless explicitly opted out."""
    kh = os.getenv("WITCHER_SSH_KNOWN_HOSTS", "").strip()
    if kh:
        return os.path.expanduser(kh)
    if os.getenv("WITCHER_SSH_INSECURE_ALLOW_UNTRUSTED", "").strip().lower() in ("1", "true", "yes"):
        return None
    default_kh = os.path.expanduser("~/.ssh/known_hosts")
    if os.path.exists(default_kh):
        return default_kh
    return ()


def _since_to_mmin(since: str) -> str:
    """Convert since strings like 24h, 7d, 30d, or all into find -mmin flags."""
    val = (since or "24h").strip().lower()
    if val in ("all", "0", "*"):
        return ""
    m = re.match(r"^(\d+)\s*([dhm])$", val)
    if not m:
        return "-mmin -1440"
    num = int(m.group(1))
    unit = m.group(2)
    mins = num * 1440 if unit == "d" else (num * 60 if unit == "h" else num)
    return f"-mmin -{max(60, mins)}"


def build_linux_zero_drop_script(since: str = "24h") -> str:
    """Build a read-only POSIX telemetry probe script honoring the requested lookback window."""
    mmin_flag = _since_to_mmin(since)
    cmin_flag = mmin_flag.replace("-mmin", "-cmin") if mmin_flag else ""
    webroot_time_expr = f"\\( {mmin_flag} -o {cmin_flag} \\)" if mmin_flag else ""
    return rf"""
echo "===WITCHER_META==="
hostname 2>/dev/null || uname -n
uname -srm
date -u +"%Y-%m-%dT%H:%M:%SZ"
id

echo "===WITCHER_AUTH==="
if [ -r /var/log/auth.log ]; then
  (zcat -f /var/log/auth.log.1* /var/log/auth.log 2>/dev/null || cat /var/log/auth.log) | nl -ba | tail -n 15000
elif [ -r /var/log/secure ]; then
  (zcat -f /var/log/secure.1* /var/log/secure 2>/dev/null || cat /var/log/secure) | nl -ba | tail -n 15000
elif command -v journalctl >/dev/null 2>&1; then
  journalctl -u ssh -u sshd -u sudo --no-pager -n 4000 2>/dev/null | nl -ba
fi

echo "===WITCHER_SYSMON==="
if command -v journalctl >/dev/null 2>&1; then
  journalctl -t sysmon --no-pager -o cat -n 4000 2>/dev/null | grep '^{{' || true
fi
if [ -r /var/log/audit/audit.log ]; then
  tail -n 2000 /var/log/audit/audit.log 2>/dev/null | nl -ba || true
fi

echo "===WITCHER_WEB==="
for wf in /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log; do
  if [ -r "$wf" ]; then
    echo "FILE:$wf"
    (zcat -f "${{wf}}.1"* "$wf" 2>/dev/null || cat "$wf") | nl -ba | awk '
      !/\" (200|304) / || !/\.(css|js|png|jpg|jpeg|gif|svg|woff2?|ico)(\?| )/ {{ print }}
    ' | tail -n 15000
  fi
done

echo "===WITCHER_PROC==="
ps -eo pid,ppid,uid,user,lstart,stat,args 2>/dev/null || ps aux

echo "===WITCHER_NET==="
ss -tulnap 2>/dev/null || netstat -tulnap 2>/dev/null || cat /proc/net/tcp /proc/net/tcp6 2>/dev/null || true

echo "===WITCHER_WEBROOT==="
for wd in /var/www /srv/www /tmp /dev/shm; do
  if [ -d "$wd" ]; then
    find "$wd" -maxdepth 4 -type f {webroot_time_expr} -printf "%TY-%Tm-%TdT%TH:%TM:%TSZ|%CY-%Cm-%CdT%CH:%CM:%CSZ|%s|%p\n" 2>/dev/null | head -n 200
  fi
done

echo "===WITCHER_HISTORY==="
for hf in /root/.bash_history /home/*/.bash_history /var/www/.bash_history /home/*/.zsh_history; do
  if [ -r "$hf" ]; then
    echo "HIST:$hf"
    tail -n 200 "$hf" | nl -ba
  fi
done

echo "===WITCHER_DELETED_EXE==="
ls -la /proc/[0-9]*/exe 2>/dev/null | grep -E '\(deleted\)|memfd:' | head -n 50 || true

echo "===WITCHER_MASQUERADE==="
for p in /proc/[0-9]*; do
  pid=${{p#/proc/}}
  exe=$(readlink "$p/exe" 2>/dev/null || true)
  comm=$(cat "$p/comm" 2>/dev/null || true)
  if [ -n "$exe" ] && echo "$exe" | grep -qE '^(/tmp/|/dev/shm/|/var/tmp/)|memfd:|\(deleted\)'; then
    cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null || true)
    echo "$pid|$comm|$exe|$cmd"
  fi
done 2>/dev/null | head -n 40

echo "===WITCHER_MEM_RWX==="
grep -E 'rwxp.*(\[anon\]|memfd:)' /proc/[0-9]*/maps 2>/dev/null | head -n 30 || true

echo "===WITCHER_MEM_EXE_DUMP==="
dumped=0
for p in /proc/[0-9]*; do
  [ "$dumped" -ge 2 ] && break
  pid=${{p#/proc/}}
  exe=$(readlink "$p/exe" 2>/dev/null || true)
  if echo "$exe" | grep -qE 'memfd:|\(deleted\)'; then
    b64=$(head -c 5242880 "$p/exe" 2>/dev/null | base64 -w0 2>/dev/null || head -c 5242880 "$p/exe" 2>/dev/null | base64 | tr -d '\n')
    if [ -n "$b64" ]; then
      echo "MEMDUMP:$pid|$exe|$b64"
      dumped=$((dumped + 1))
    fi
  fi
done 2>/dev/null || true

echo "===WITCHER_WEB_ERROR==="
for ef in /var/log/nginx/error.log /var/log/apache2/error.log /var/log/httpd/error_log; do
  if [ -r "$ef" ]; then
    echo "ERRFILE:$ef"
    tail -n 1000 "$ef" | nl -ba
  fi
done

echo "===WITCHER_SSH_KEYS==="
find /root/.ssh /home -maxdepth 3 -name 'authorized_keys' {mmin_flag} -exec sh -c 'echo "KEYFILE:$1"; head -n 20 "$1"' _ {{}} \; 2>/dev/null || true
find /etc/sudoers.d -maxdepth 1 -type f {mmin_flag} -exec sh -c 'echo "SUDOERS:$1"; head -n 20 "$1"' _ {{}} \; 2>/dev/null || true

echo "===WITCHER_LASTB==="
lastb -n 50 2>/dev/null || true

echo "===WITCHER_PERSISTENCE==="
for uf in $(find /etc/systemd/system /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/pam.d /etc/udev/rules.d /home/*/.config/systemd/user -maxdepth 2 \( -type f -o -type l \) 2>/dev/null) /etc/crontab /etc/anacrontab /var/spool/cron/crontabs/* /var/spool/cron/* /etc/rc.local /etc/ld.so.preload; do
  if [ -f "$uf" ] && [ -r "$uf" ]; then
    echo "UNIT:$uf"
    head -n 60 "$uf"
    for ref in $(grep -oE '(/usr/local/|/opt/|/tmp/|/dev/shm/|/var/tmp/)[A-Za-z0-9._/-]+' "$uf" 2>/dev/null | head -n 5); do
      if [ -f "$ref" ] && [ -r "$ref" ]; then
        echo "UNIT:$ref"
        head -n 40 "$ref"
      fi
    done
  fi
done

echo "===WITCHER_ANTIFORENSIC==="
for lf in /var/log/btmp /var/log/wtmp /var/log/lastlog /root/.bash_history; do
  if [ -e "$lf" ]; then
    stat -c "%n|%s|%Y|%Z" "$lf" 2>/dev/null || ls -la "$lf"
  fi
done
"""


LINUX_ZERO_DROP_SCRIPT = build_linux_zero_drop_script("24h")

STATIC_ASSET_RE = re.compile(
    r'"(?:GET|HEAD)\s+[^\s?"]+\.(?:css|js|png|jpg|jpeg|gif|svg|woff2?|ico)(?:\?[^\s"]*)?\s+HTTP/[\d.]+"\s+(?:200|304)\b',
    re.IGNORECASE,
)


def strip_static_web_lines(raw_web_log: str) -> tuple[str, Dict[str, int]]:
    """Strip benign 200/304 static asset hits while keeping original line numbers."""
    kept: List[str] = []
    total = 0
    stripped = 0
    for idx, line in enumerate(raw_web_log.splitlines(), start=1):
        if not line.strip():
            continue
        total += 1
        safe_line = line[:2048]
        if STATIC_ASSET_RE.search(safe_line):
            stripped += 1
            continue
        kept.append(f"{idx}\t{safe_line}")
    return "\n".join(kept), {"total_lines": total, "static_stripped": stripped, "kept_lines": len(kept)}


class _HashingStream:
    """Single-pass SHA-256 wrapper around a binary file-like object."""

    closed = False

    def __init__(self, raw: BinaryIO) -> None:
        self._raw = raw
        self._hasher = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        chunk = self._raw.read(size)
        if chunk:
            self._hasher.update(chunk)
        return chunk

    def read1(self, size: int = -1) -> bytes:
        return self.read(size)

    def readinto(self, b: bytearray | memoryview) -> int:
        chunk = self.read(len(b))
        n = len(chunk)
        b[:n] = chunk
        return n

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return False

    def flush(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    @property
    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


MAX_DECOMPRESSED_BYTES = int(os.getenv("WITCHER_MAX_DECOMPRESSED_BYTES", str(128 * 1024 * 1024)))


def _sniff_stream_encoding(raw_stream: BinaryIO) -> tuple[BinaryIO, str]:
    """Wrap stream in BufferedReader and detect UTF-8 BOM or UTF-16 LE/BE without consuming bytes."""
    buf = io.BufferedReader(raw_stream)
    head = buf.peek(4)[:4]
    if head.startswith(b"\xff\xfe"):
        return buf, "utf-16-le"
    if head.startswith(b"\xfe\xff"):
        return buf, "utf-16-be"
    if head.startswith(b"\xef\xbb\xbf"):
        return buf, "utf-8-sig"
    return buf, "utf-8"


def iter_log_lines_streaming(stream: BinaryIO, filename: str) -> tuple[Iterator[str], _HashingStream]:
    """Yield decoded text lines from .log, .gz, or .tar.gz in constant memory with decompression guard."""
    hstream = _HashingStream(stream)
    lower = filename.lower()

    def _gen() -> Iterator[str]:
        total_bytes = 0
        if lower.endswith((".tar.gz", ".tgz")):
            with tarfile.open(fileobj=hstream, mode="r|gz") as tf:  # type: ignore[arg-type]
                for member in tf:
                    if not member.isfile():
                        continue
                    fobj = tf.extractfile(member)
                    if fobj is None:
                        continue
                    buf, enc = _sniff_stream_encoding(fobj)
                    wrapper = io.TextIOWrapper(buf, encoding=enc, errors="replace")
                    for line in wrapper:
                        total_bytes += len(line.encode("utf-8", errors="replace"))
                        if total_bytes > MAX_DECOMPRESSED_BYTES:
                            setattr(hstream, "truncated_bomb_guard", True)
                            return
                        yield line.lstrip("\ufeff").rstrip("\r\n")
        elif lower.endswith(".gz"):
            with gzip.GzipFile(fileobj=hstream, mode="rb") as gf:  # type: ignore[arg-type]
                buf, enc = _sniff_stream_encoding(gf)
                wrapper = io.TextIOWrapper(buf, encoding=enc, errors="replace")
                for line in wrapper:
                    total_bytes += len(line.encode("utf-8", errors="replace"))
                    if total_bytes > MAX_DECOMPRESSED_BYTES:
                        setattr(hstream, "truncated_bomb_guard", True)
                        return
                    yield line.lstrip("\ufeff").rstrip("\r\n")
        else:
            buf, enc = _sniff_stream_encoding(hstream)
            wrapper = io.TextIOWrapper(buf, encoding=enc, errors="replace")
            for line in wrapper:
                total_bytes += len(line.encode("utf-8", errors="replace"))
                if total_bytes > MAX_DECOMPRESSED_BYTES:
                    setattr(hstream, "truncated_bomb_guard", True)
                    return
                yield line.lstrip("\ufeff").rstrip("\r\n")

    return _gen(), hstream


HIGH_INTEREST_LOG_RE = re.compile(
    r'(\"\s+(201|401|403|500)\b|\b(POST|PUT|DELETE)\b|\.\./|\.\.%2f|/upload|/session|/login|/api/internal|upload\.php|cache\.php|shell\.php|/cgi-bin/|cmd=|exec=|eval\(|union|select|python-requests)',
    re.IGNORECASE,
)

HIGH_INTEREST_AUTH_RE = re.compile(
    r'(pkexec|sudo|accepted|failed|euid=0|root|/bin/bash|/bin/sh|www-data|nginx|apache|getent|\bssh\b|curl|wget|nc\b|ncat|socat|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)',
    re.IGNORECASE,
)


def _looks_like_sysmon_jsonl(line: str) -> bool:
    s = line.lstrip()
    return s.startswith("{") and ('"EventID"' in s or '"SysmonForLinux"' in s or '"EventType"' in s)


def _looks_like_auth_line(line: str) -> bool:
    s = line.lstrip()
    if s.startswith("{"):
        return False
    return bool(
        re.search(
            r"(?:\bsudo\[\d+\]|\bsu\[\d+\]|\bsshd\[\d+\]|\bpkexec\[\d+\]|pam_unix|\buseradd\b|\bgroupadd\b|\bcron\[\d+\]|systemd\[\d+\])",
            line,
            re.IGNORECASE,
        )
    )


_HOST_KV_RE = re.compile(r'(?:host=|hostname=|devname=|"Computer"\s*:\s*"|"DeviceName"\s*:\s*"|"ClientRequestHost"\s*:\s*"|"host"\s*:\s*"|server:\s*)([A-Za-z0-9][A-Za-z0-9._-]{1,62})')
_AGENT_NAME_RE = re.compile(r'"agent"\s*:\s*\{[^}]*"name"\s*:\s*"([A-Za-z0-9][A-Za-z0-9._-]{1,62})"')
_REFERER_HOST_RE = re.compile(r'"https?://([A-Za-z0-9][A-Za-z0-9.-]{1,62})(?::\d+)?/')
_SYSLOG_ISO_HOST_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*\s+([A-Za-z0-9][A-Za-z0-9._-]{1,62})\s+(?!\d+(?:\.\d+)*$)[A-Za-z0-9_./:-]+")
_SYSLOG_BSD_HOST_RE = re.compile(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+([A-Za-z0-9][A-Za-z0-9._-]{1,62})\s+[A-Za-z0-9_./-]+(?:\[\d+\])?:")
_NON_HOST_TOKENS = {
    "localhost", "127.0.0.1", "0.0.0.0", "-", "unknown", "ubuntu", "linux",
    "get", "post", "put", "delete", "patch", "head", "allow", "deny", "drop",
    "accept", "block", "reject", "process", "network", "file", "auth", "fw", "waf",
}


def infer_host_from_line(line: str) -> Optional[str]:
    """Extract target hostname or domain from Nginx/WAF/FW kv/JSON, columnar logs, Sysmon/Wazuh, or syslog headers."""
    s = (line or "").strip()
    if not s or s.startswith("#"):
        return None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                h_obj = obj.get("host")
                cand_json = (
                    (h_obj.get("hostname") or h_obj.get("name"))
                    if isinstance(h_obj, dict)
                    else h_obj
                ) or obj.get("hostname") or obj.get("Computer") or obj.get("DeviceName")
                if cand_json and str(cand_json).strip().lower() not in _NON_HOST_TOKENS:
                    cand_s = str(cand_json).strip()
                    try:
                        ipaddress.ip_address(cand_s)
                    except ValueError:
                        return cand_s[:64]
        except Exception:
            pass
    for pat in (_HOST_KV_RE, _AGENT_NAME_RE, _SYSLOG_ISO_HOST_RE, _SYSLOG_BSD_HOST_RE, _REFERER_HOST_RE):
        m = pat.search(s)
        if m:
            cand = m.group(1).strip().strip('"').strip("'")
            if cand.lower() not in _NON_HOST_TOKENS:
                try:
                    ipaddress.ip_address(cand)
                except ValueError:
                    return cand[:64]
    return None


class BaseRemoteCollector(ABC):
    """Abstract zero-drop collector interface for Linux, Docker, Unix, and Windows."""

    platform: str = "generic"

    @abstractmethod
    async def collect(self) -> Dict[str, Any]:
        """Collect read-only forensic artifacts into a normalized bundle dict."""


class StreamingLogCollector(BaseRemoteCollector):
    """Constant-memory streaming collector for 10MB-1GB+ .log, .gz, and .tar.gz files."""

    platform = "web-logs-stream"

    def __init__(
        self,
        host: str = "auto",
        web_stream: Optional[BinaryIO] = None,
        web_filename: str = "access.log",
        auth_stream: Optional[BinaryIO] = None,
        auth_filename: str = "auth.log",
        extra_streams: Optional[List[Tuple[BinaryIO, str]]] = None,
        case_hint: Optional[str] = None,
        max_kept_lines: int = 25000,
    ) -> None:
        self.host = host
        self.web_stream = web_stream
        self.web_filename = web_filename
        self.auth_stream = auth_stream
        self.auth_filename = auth_filename
        self.extra_streams = list(extra_streams or [])
        self.case_hint = case_hint
        self.max_kept_lines = max_kept_lines

    def collect_sync(self) -> Dict[str, Any]:
        sections: Dict[str, str] = {}
        manifest: Dict[str, str] = {}
        stats: Dict[str, int] = {
            "total_lines": 0,
            "comment_header_lines": 0,
            "static_stripped": 0,
            "kept_lines": 0,
            "overflow_dropped": 0,
            "overflow_noise_404": 0,
        }
        auto_host_mode = (not self.host) or self.host.strip().lower() in ("auto", "auto-detect", "detect")
        inferred_host: Optional[str] = None
        kept_web: List[str] = []
        kept_auth: List[str] = []
        kept_sysmon: List[str] = []
        kept_waf: List[str] = []
        kept_fw: List[str] = []
        low_priority_cap = max(1, self.max_kept_lines // 2)
        low_priority_web = 0
        low_priority_fw = 0
        pending_streams: List[Tuple[str, BinaryIO, str]] = []
        raw_artifacts: List[Dict[str, Any]] = []
        ingestion_observability: List[Dict[str, Any]] = []
        canonical_events_out: List[Dict[str, Any]] = []
        warnings: List[str] = []
        if self.web_stream is not None:
            pending_streams.append(("web", self.web_stream, self.web_filename))
        if self.auth_stream is not None:
            pending_streams.append(("auth", self.auth_stream, self.auth_filename))
        for raw_stream, raw_name in self.extra_streams:
            pending_streams.append(("auto", raw_stream, raw_name))

        web_source_name = self.web_filename
        last_web_file = ""
        sysmon_source_name = ""
        waf_source_name = ""
        fw_source_name = ""

        def _ingest_routed(sec: str, payload: str, idx_num: int, fname_src: str) -> None:
            nonlocal low_priority_web, low_priority_fw, web_source_name, last_web_file, sysmon_source_name, waf_source_name, fw_source_name
            if sec == "SYSMON":
                if not sysmon_source_name:
                    sysmon_source_name = fname_src
                safe_sys = payload[:4096]
                if len(kept_sysmon) < self.max_kept_lines:
                    kept_sysmon.append(f"{idx_num}\t{safe_sys}")
                else:
                    stats["overflow_dropped"] += 1
            elif sec == "AUTH":
                safe_line = payload[:2048]
                if len(kept_auth) < self.max_kept_lines:
                    kept_auth.append(f"{idx_num}\t{safe_line}")
                else:
                    stats["overflow_dropped"] += 1
            elif sec == "WAF":
                if not waf_source_name:
                    waf_source_name = fname_src
                if len(kept_waf) < self.max_kept_lines:
                    kept_waf.append(f"{idx_num}\t{payload[:2048]}")
                else:
                    stats["overflow_dropped"] += 1
            elif sec == "FIREWALL":
                if not fw_source_name:
                    fw_source_name = fname_src
                is_allow_or_threat = any(k in payload.lower() for k in ("|accept|", "|allow|", "|permit|", "|pass|", "threat", "utm"))
                if len(kept_fw) < self.max_kept_lines and (is_allow_or_threat or low_priority_fw < low_priority_cap):
                    if not is_allow_or_threat:
                        low_priority_fw += 1
                    kept_fw.append(f"{idx_num}\t{payload[:2048]}")
                else:
                    stats["overflow_dropped"] += 1
                    stats["overflow_noise_404"] += 1
            else:
                src_label = fname_src or web_source_name or "access.log"
                if "/" not in src_label:
                    src_label = f"/var/log/nginx/{src_label}"
                if web_source_name == "access.log" and fname_src:
                    web_source_name = fname_src
                safe_line = payload[:2048]
                if STATIC_ASSET_RE.search(safe_line):
                    stats["static_stripped"] += 1
                    return
                if len(kept_web) < self.max_kept_lines and (HIGH_INTEREST_LOG_RE.search(safe_line) or low_priority_web < low_priority_cap):
                    if not HIGH_INTEREST_LOG_RE.search(safe_line):
                        low_priority_web += 1
                    if src_label != last_web_file:
                        kept_web.append(f"FILE:{src_label}")
                        last_web_file = src_label
                    kept_web.append(f"{idx_num}\t{safe_line}")
                else:
                    stats["overflow_dropped"] += 1
                    stats["overflow_noise_404"] += 1

        for slot, stream_obj, fname in pending_streams:
            lines_iter, hstream = iter_log_lines_streaming(stream_obj, fname)
            adapter_state = AdapterStreamState()
            last_idx = 0
            stream_kinds: set[str] = set()
            raw_chunks: List[str] = []
            raw_bytes = 0
            raw_truncated = False
            native_matched_lines = 0
            for idx, line in enumerate(lines_iter, start=1):
                last_idx = idx
                if not line.strip():
                    continue
                if raw_bytes < 2 * 1024 * 1024:
                    enc_len = len(line.encode("utf-8", errors="replace")) + 1
                    if raw_bytes + enc_len <= 2 * 1024 * 1024:
                        raw_chunks.append(line)
                        raw_bytes += enc_len
                    else:
                        raw_truncated = True
                else:
                    raw_truncated = True
                if line.lstrip().startswith("#"):
                    stats["comment_header_lines"] += 1
                else:
                    stats["total_lines"] += 1
                if auto_host_mode and inferred_host is None and idx <= 200:
                    inferred_host = infer_host_from_line(line)

                routed = normalize_log_line(line, fname, adapter_state)
                if routed is not None:
                    native_matched_lines += 1
                    for sec, norm_line in routed:
                        stream_kinds.add(sec.lower())
                        _ingest_routed(sec, norm_line, idx, fname)
                    continue

                if slot == "auth" or _looks_like_auth_line(line):
                    stream_kinds.add("auth")
                    _ingest_routed("AUTH", line, idx, fname)
                else:
                    stream_kinds.add("web")
                    _ingest_routed("WEB", line, idx, fname)

            for sec, norm_line in adapter_state.flush_audit():
                stream_kinds.add(sec.lower())
                _ingest_routed(sec, norm_line, last_idx, fname)

            if raw_chunks:
                try:
                    from backend.parser.engine import UniversalLogEngine
                    u_engine = UniversalLogEngine()
                    u_evs, u_routes, u_obs = u_engine.process_text("\n".join(raw_chunks), filename=fname or "stream.log")
                    ingestion_observability.append(u_obs.model_dump())
                    for cev in u_evs[:2000]:
                        if len(canonical_events_out) < 5000:
                            canonical_events_out.append(cev.model_dump())
                    already_natively_routed = native_matched_lines > 0 or u_obs.detected_format in ("web_access_clf", "nginx_error")
                    if u_routes and not already_natively_routed and ("web" in stream_kinds and len(stream_kinds) == 1):
                        for sec, norm_line in u_routes:
                            stream_kinds.add(sec.lower())
                            _ingest_routed(sec, norm_line, 1, fname)
                except Exception:
                    pass

            if getattr(hstream, "truncated_bomb_guard", False):
                warnings.append(f"Decompression cap reached for {fname}; stream truncated safely.")

            primary_kind = (
                "firewall" if "firewall" in stream_kinds else (
                    "waf" if "waf" in stream_kinds else (
                        "sysmon" if "sysmon" in stream_kinds else (
                            "auth" if "auth" in stream_kinds else "web"
                        )
                    )
                )
            )
            label_tag = slot if slot in ("web", "auth") else primary_kind
            if fname and sum(1 for _, _, n in pending_streams if n == fname) == 1 and slot == "auto":
                label_tag = f"{label_tag}:{fname}"
            digest = hstream.hexdigest
            manifest[f"stream:{label_tag}"] = digest
            if fname and f"stream:{primary_kind}:{fname}" not in manifest:
                manifest[f"stream:{primary_kind}:{fname}"] = digest
            if len(raw_artifacts) < 8:
                raw_artifacts.append({
                    "filename": fname or label_tag,
                    "kind": primary_kind,
                    "sha256": digest,
                    "byte_size": raw_bytes,
                    "content": "\n".join(raw_chunks),
                    "truncated": raw_truncated or bool(getattr(hstream, "truncated_bomb_guard", False)),
                })

        if stats["overflow_dropped"] > 0:
            warnings.append(f"{stats['overflow_dropped']} lower-priority log lines dropped due to max_kept_lines={self.max_kept_lines} cap.")

        resolved_host = self.host.strip() if not auto_host_mode else (inferred_host or "collected-host")
        re_keyed_manifest = {
            (f"{resolved_host}:{k.split(':', 1)[1]}" if k.startswith("stream:") else k): v
            for k, v in manifest.items()
        }
        stats["kept_lines"] = len(kept_web) + len(kept_auth) + len(kept_sysmon) + len(kept_waf) + len(kept_fw)
        if kept_web:
            sections["WEB"] = "\n".join(kept_web) if kept_web[0].startswith("FILE:") else f"FILE:/var/log/nginx/{web_source_name}\n" + "\n".join(kept_web)
        if kept_auth:
            sections["AUTH"] = "\n".join(kept_auth)
        if kept_sysmon:
            sections["SYSMON"] = f"FILE:{sysmon_source_name or 'sysmon_linux.log'}\n" + "\n".join(kept_sysmon)
        if kept_waf:
            sections["WAF"] = f"FILE:{waf_source_name or 'waf.log'}\n" + "\n".join(kept_waf)
        if kept_fw:
            sections["FIREWALL"] = f"FILE:{fw_source_name or 'firewall.log'}\n" + "\n".join(kept_fw)

        return {
            "schema_version": "1.0",
            "collection_mode": "streaming-file-ingest",
            "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target_hosts": [resolved_host],
            "case_hint": self.case_hint,
            "stream_stats": stats,
            "bytes_dropped_on_target": None,
            "raw_artifacts": raw_artifacts,
            "ingestion_observability": ingestion_observability,
            "canonical_events": canonical_events_out,
            "warnings": warnings,
            "hosts": [{"host": resolved_host, "sections": sections, "manifest": re_keyed_manifest}],
            "manifest": re_keyed_manifest,
        }

    async def collect(self) -> Dict[str, Any]:
        return self.collect_sync()


def sha256_text(content: str) -> str:
    """Compute SHA-256 hex digest of a streamed text artifact."""
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()


def parse_sections(raw_output: str) -> Dict[str, str]:
    """Split streamed stdout into named forensic sections."""
    sections: Dict[str, str] = {}
    current = "RAW"
    buf: List[str] = []
    for line in raw_output.splitlines():
        if line.startswith("===WITCHER_") and line.endswith("==="):
            if buf:
                sections[current] = "\n".join(buf)
                buf = []
            current = line.strip("=").replace("WITCHER_", "")
        else:
            buf.append(line)
    if buf:
        sections[current] = "\n".join(buf)
    return sections


class LinuxSSHCollector(BaseRemoteCollector):
    """Streams read-only POSIX telemetry over SSH stdin with zero disk writes."""

    platform = "linux-ssh"

    def __init__(
        self,
        hosts: List[str],
        username: str = "root",
        port: int = 22,
        key_path: Optional[str] = None,
        password: Optional[str] = None,
        bastion_host: Optional[str] = None,
        use_sudo: bool = False,
        since: str = "24h",
    ) -> None:
        self.hosts = [h.strip() for h in hosts if h.strip()]
        self.username = username
        self.port = port
        self.key_path = key_path
        self.password = password
        self.bastion_host = bastion_host
        self.use_sudo = use_sudo
        self.since = since

    async def _collect_single(self, host: str) -> Dict[str, Any]:
        if asyncssh is None:
            raise RuntimeError("asyncssh is required for SSH collection")

        clean_host = validate_ssh_target(host)
        client_keys = [os.path.expanduser(self.key_path)] if self.key_path else None
        known_hosts = resolve_ssh_known_hosts()
        tunnel_ctx = None
        tunnel = None
        if self.bastion_host:
            clean_bastion = validate_ssh_target(self.bastion_host)
            tunnel_ctx = asyncssh.connect(
                clean_bastion,
                username=self.username,
                client_keys=client_keys,
                password=self.password,
                known_hosts=known_hosts,
            )
            tunnel = await tunnel_ctx.__aenter__()

        try:
            async with asyncssh.connect(
                clean_host,
                port=self.port,
                username=self.username,
                client_keys=client_keys,
                password=self.password,
                tunnel=tunnel,
                known_hosts=known_hosts,
                connect_timeout=15,
            ) as conn:
                cmd = "sudo -n /bin/sh -s" if self.use_sudo else "/bin/sh -s"
                result = await conn.run(cmd, input=build_linux_zero_drop_script(self.since), check=False)
                stdout = result.stdout or ""
                sections = parse_sections(stdout)
                manifest = {
                    f"{host}:{name.lower()}": sha256_text(body)
                    for name, body in sections.items()
                }
                return {
                    "host": host,
                    "exit_status": result.exit_status,
                    "stderr": (result.stderr or "")[:400],
                    "sections": sections,
                    "manifest": manifest,
                    "bytes_dropped_on_target": 0,
                }
        finally:
            if tunnel_ctx is not None:
                await tunnel_ctx.__aexit__(None, None, None)

    async def collect(self) -> Dict[str, Any]:
        results = await asyncio.gather(
            *(self._collect_single(h) for h in self.hosts), return_exceptions=True
        )
        host_bundles: List[Dict[str, Any]] = []
        errors: List[Dict[str, str]] = []
        manifest: Dict[str, str] = {}
        for host, res in zip(self.hosts, results):
            if isinstance(res, Exception):
                errors.append({"host": host, "error": str(res)})
            else:
                host_bundles.append(res)
                manifest.update(res.get("manifest", {}))

        return {
            "schema_version": "1.0",
            "collection_mode": "linux-ssh-zero-drop",
            "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "since": self.since,
            "target_hosts": self.hosts,
            "bytes_dropped_on_target": 0,
            "hosts": host_bundles,
            "errors": errors,
            "manifest": manifest,
        }


class DockerInspector(BaseRemoteCollector):
    """Inspects Docker image .tar exports without executing or modifying containers."""

    platform = "docker-image"

    def __init__(self, tar_path: Optional[str] = None, tar_bytes: Optional[bytes] = None, image_name: str = "image.tar") -> None:
        self.tar_path = tar_path
        self.tar_bytes = tar_bytes
        self.image_name = image_name

    def inspect_sync(self) -> Dict[str, Any]:
        if self.tar_bytes is not None:
            fileobj: Any = io.BytesIO(self.tar_bytes)
            digest = hashlib.sha256(self.tar_bytes).hexdigest()
        elif self.tar_path:
            with open(self.tar_path, "rb") as f:
                data = f.read()
            fileobj = io.BytesIO(data)
            digest = hashlib.sha256(data).hexdigest()
        else:
            raise ValueError("Either tar_path or tar_bytes must be provided")

        findings: List[Dict[str, Any]] = []
        config_info: Dict[str, Any] = {}
        layers_inspected = 0
        max_total_bytes = max(16, int(os.getenv("WITCHER_MAX_DOCKER_MB", "256"))) * 1024 * 1024
        bytes_remaining = max_total_bytes

        def _extract_bounded(tar_obj: tarfile.TarFile, member_name: str) -> bytes:
            nonlocal bytes_remaining
            fobj = tar_obj.extractfile(member_name)
            if fobj is None:
                return b""
            data = fobj.read(bytes_remaining + 1)
            if len(data) > bytes_remaining:
                raise ValueError("Docker image decompressed layers exceed safety budget (possible tar bomb)")
            bytes_remaining -= len(data)
            return data

        with tarfile.open(fileobj=fileobj, mode="r:*") as outer:
            names = set(outer.getnames())
            if "manifest.json" in names:
                mf = json.loads(_extract_bounded(outer, "manifest.json").decode("utf-8"))
                if mf and isinstance(mf, list):
                    cfg_name = mf[0].get("Config")
                    if cfg_name and cfg_name in names:
                        cfg = json.loads(_extract_bounded(outer, cfg_name).decode("utf-8"))
                        config_info = {
                            "user": cfg.get("config", {}).get("User", "") or "root",
                            "entrypoint": cfg.get("config", {}).get("Entrypoint"),
                            "cmd": cfg.get("config", {}).get("Cmd"),
                            "env": cfg.get("config", {}).get("Env", []),
                        }
                        if config_info["user"] in ("", "0", "root"):
                            findings.append({
                                "kind": "root_user_config",
                                "layer": cfg_name,
                                "detail": "Container configured to run as UID 0 (root)",
                                "severity": "medium",
                            })
                    for layer_path in mf[0].get("Layers", []):
                        if layer_path not in names:
                            continue
                        layers_inspected += 1
                        layer_bytes = _extract_bounded(outer, layer_path)
                        layer_sha = hashlib.sha256(layer_bytes).hexdigest()[:12]
                        with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r:*") as ltar:
                            for member in ltar.getmembers():
                                if member.mode & 0o4000:
                                    findings.append({
                                        "kind": "suid_binary_added",
                                        "layer": f"{layer_path}@{layer_sha}",
                                        "path": member.name,
                                        "mode": oct(member.mode),
                                        "severity": "high",
                                    })
                                lower_name = member.name.lower()
                                if any(k in lower_name for k in (".ssh/authorized_keys", "ld.so.preload", "systemd/system/", "/tmp/.", "shell.php", "revshell")):
                                    findings.append({
                                        "kind": "suspicious_layer_file",
                                        "layer": f"{layer_path}@{layer_sha}",
                                        "path": member.name,
                                        "severity": "critical",
                                    })

        return {
            "schema_version": "1.0",
            "collection_mode": "docker-image-tar",
            "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target_hosts": [self.image_name],
            "bytes_dropped_on_target": 0,
            "docker": {
                "image_name": self.image_name,
                "sha256": digest,
                "layers_inspected": layers_inspected,
                "config": config_info,
                "findings": findings,
            },
            "manifest": {f"docker:{self.image_name}": digest},
        }

    async def collect(self) -> Dict[str, Any]:
        return self.inspect_sync()


class WebLogCollector(BaseRemoteCollector):
    """Ingests raw Nginx/Apache/auth log snippets into a normalized zero-drop bundle."""

    platform = "web-logs"

    def __init__(self, host: str = "auto", web_log: str = "", auth_log: str = "", case_hint: Optional[str] = None) -> None:
        self.host = host
        self.web_log = web_log
        self.auth_log = auth_log
        self.case_hint = case_hint

    async def collect(self) -> Dict[str, Any]:
        sections: Dict[str, str] = {}
        manifest: Dict[str, str] = {}
        stream_stats: Dict[str, int] = {"total_lines": 0, "static_stripped": 0, "kept_lines": 0}

        auto_mode = (not self.host) or self.host.strip().lower() in ("auto", "auto-detect", "detect")
        inferred_host: Optional[str] = None
        if auto_mode:
            for sample in (self.auth_log.splitlines()[:100] + self.web_log.splitlines()[:100]):
                inferred_host = infer_host_from_line(sample)
                if inferred_host:
                    break
        resolved_host = self.host.strip() if not auto_mode else (inferred_host or "collected-host")

        raw_web_lines: List[str] = []
        raw_sysmon_lines: List[str] = []
        raw_waf_lines: List[str] = []
        raw_fw_lines: List[str] = []
        auth_kept: List[str] = []
        snippet_state = AdapterStreamState()

        for slot_name, text_blob in (("web", self.web_log), ("auth", self.auth_log)):
            for idx, line in enumerate(text_blob.splitlines(), start=1):
                if not line.strip():
                    continue
                routed = normalize_log_line(line, f"{slot_name}_pasted.log", snippet_state)
                if routed is not None:
                    for sec, norm_line in routed:
                        if sec == "SYSMON":
                            raw_sysmon_lines.append(f"{idx}\t{norm_line[:4096]}")
                        elif sec == "WAF":
                            raw_waf_lines.append(f"{idx}\t{norm_line[:2048]}")
                        elif sec == "FIREWALL":
                            raw_fw_lines.append(f"{idx}\t{norm_line[:2048]}")
                        elif sec == "AUTH":
                            auth_kept.append(f"{idx}\t{norm_line[:2048]}")
                        else:
                            raw_web_lines.append(norm_line)
                    continue
                if slot_name == "auth":
                    stream_stats["total_lines"] += 1
                    stream_stats["kept_lines"] += 1
                    auth_kept.append(f"{idx}\t{line[:2048]}")
                else:
                    raw_web_lines.append(line)

        for sec, norm_line in snippet_state.flush_audit():
            if sec == "SYSMON":
                raw_sysmon_lines.append(f"0\t{norm_line[:4096]}")

        if raw_web_lines:
            numbered, wstats = strip_static_web_lines("\n".join(raw_web_lines))
            stream_stats = wstats
            sections["WEB"] = f"FILE:/var/log/nginx/access.log\n{numbered}"
            manifest[f"{resolved_host}:web"] = sha256_text("\n".join(raw_web_lines))
        if auth_kept:
            sections["AUTH"] = "\n".join(auth_kept)
            manifest[f"{resolved_host}:auth"] = sha256_text(self.auth_log or "\n".join(auth_kept))
        if raw_sysmon_lines:
            sections["SYSMON"] = "FILE:sysmon_pasted.log\n" + "\n".join(raw_sysmon_lines)
            manifest[f"{resolved_host}:sysmon"] = sha256_text("\n".join(raw_sysmon_lines))
        if raw_waf_lines:
            sections["WAF"] = "FILE:waf_pasted.log\n" + "\n".join(raw_waf_lines)
            manifest[f"{resolved_host}:waf"] = sha256_text("\n".join(raw_waf_lines))
        if raw_fw_lines:
            sections["FIREWALL"] = "FILE:firewall_pasted.log\n" + "\n".join(raw_fw_lines)
            manifest[f"{resolved_host}:firewall"] = sha256_text("\n".join(raw_fw_lines))

        return {
            "schema_version": "1.0",
            "collection_mode": "web-log-ingest",
            "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target_hosts": [resolved_host],
            "case_hint": self.case_hint,
            "stream_stats": stream_stats,
            "bytes_dropped_on_target": 0,
            "hosts": [{"host": resolved_host, "sections": sections, "manifest": manifest}],
            "manifest": manifest,
        }


class UnixSSHCollector(LinuxSSHCollector):
    """Phase 2 adapter stub for BSD/Solaris/AIX over POSIX SSH stdin."""

    platform = "unix-ssh"


class WindowsWinRMCollector(BaseRemoteCollector):
    """Phase 2 adapter placeholder for agentless WinRM/Impacket EVTX collection."""

    platform = "windows-winrm"

    def __init__(self, hosts: List[str]) -> None:
        self.hosts = hosts

    async def collect(self) -> Dict[str, Any]:
        raise NotImplementedError("Windows WinRM/Impacket collector is scheduled for Phase 2")


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="witcher-collect",
        description="Zero-drop remote & streaming forensic collector (BloodHound.py pattern)",
    )
    parser.add_argument("--hosts", default=None, help="Comma-separated Linux host IPs or hostnames")
    parser.add_argument("-u", "--user", default="root", help="SSH username")
    parser.add_argument("-p", "--port", type=int, default=22, help="SSH port")
    parser.add_argument("-k", "--key", default=None, help="Path to SSH private key")
    parser.add_argument("--bastion", default=None, help="Optional SSH jump/bastion host")
    parser.add_argument("--sudo", action="store_true", help="Run read-only probes with sudo -n")
    parser.add_argument("--since", default="24h", help="Collection time window")
    parser.add_argument("--web-file", default=None, help="Local large web log (.log, .gz, .tar.gz) to stream")
    parser.add_argument("--auth-file", default=None, help="Local auth/syslog (.log, .gz) to stream")
    parser.add_argument("--host-label", default="web-server-01", help="Host label for local streaming ingest")
    parser.add_argument("--hint", default=None, help="Optional incident hint (domain, IOC, filename)")
    parser.add_argument("-o", "--out", default="witcher_bundle.json", help="Output bundle JSON path")
    args = parser.parse_args()

    if args.web_file or args.auth_file:
        web_fh = open(args.web_file, "rb") if args.web_file else None
        auth_fh = open(args.auth_file, "rb") if args.auth_file else None
        try:
            collector = StreamingLogCollector(
                host=args.host_label,
                web_stream=web_fh,
                web_filename=os.path.basename(args.web_file) if args.web_file else "access.log",
                auth_stream=auth_fh,
                auth_filename=os.path.basename(args.auth_file) if args.auth_file else "auth.log",
                case_hint=args.hint,
            )
            bundle = collector.collect_sync()
        finally:
            if web_fh:
                web_fh.close()
            if auth_fh:
                auth_fh.close()
    elif args.hosts:
        ssh_collector = LinuxSSHCollector(
            hosts=args.hosts.split(","),
            username=args.user,
            port=args.port,
            key_path=args.key,
            bastion_host=args.bastion,
            use_sudo=args.sudo,
            since=args.since,
        )
        bundle = asyncio.run(ssh_collector.collect())
    else:
        parser.error("Provide either --hosts (SSH) or --web-file / --auth-file (local streaming ingest)")

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)
    print(f"[witcher-collect] Wrote {args.out} (0 bytes dropped on target)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
