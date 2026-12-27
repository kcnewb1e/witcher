"""Deterministic forensic correlator with 2-Pass Anchor-and-Pivot Funnel."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx

from .ai_scorer import get_active_engine_label, get_active_noise_threshold, score_nodes_with_ai
from .models import (
    EvidenceRef,
    ForensicGraph,
    GraphEdge,
    GraphNode,
    KillChainStage,
    NodeType,
    TimelineEvent,
    TrustZone,
)
from .ttp_mapper import explain_ttp, map_ttp


WEB_EXPLOIT_RE = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>GET|POST|PUT|DELETE|PATCH)\s+(?P<uri>[^\s"]+).*?"\s+(?P<status>\d{3})(?:\s+(?P<bytes>\d+|-))?'
)
SUSPICIOUS_URI_RE = re.compile(
    r"(\.\./|\.\.%2f|/cgi-bin/|cmd=|exec=|eval\(|wget|curl|shell\.php|cache\.php|upload\.php|union(?:/\*.*?\*/|\+|%20)+select|into(?:\+|%20|\s)+(?:out|dump)file|load_file\s*\(|0x3c3f|/bin/sh|'or\s*1=1|%27or)",
    re.IGNORECASE,
)
PROBE_URI_RE = re.compile(
    r"(^/\.env|^/\.git|^/\.ds_store|/wp-login\.php|^/phpmyadmin|^/admin(?:$|/)|^/server-status|^/old/|^/backup|^/config\.[^/\s]+?\.bak|^/api/swagger|^/swagger|^/actuator/|eval-stdin\.php|/etc/passwd)",
    re.IGNORECASE,
)
_BULK_EXPORT_URI_RE = re.compile(
    r"(export|dump|backup|\.(?:csv|sql|zip|tar\.gz|xlsx)(?:\?|$)|limit=[1-9]\d{2,})",
    re.IGNORECASE,
)
SQLI_URI_RE = re.compile(
    r"(union(?:/\*.*?\*/|\+|%20)+select|into(?:\+|%20|\s)+(?:out|dump)file|load_file\s*\(|'or\s*1=1|%27or)",
    re.IGNORECASE,
)
STATIC_WEB_URI_RE = re.compile(
    r"(^/(?:assets|static)/|\.(?:css|js|png|jpg|jpeg|gif|svg|ico|woff2?)(?:\?|$)|^/robots\.txt$|^/favicon\.ico$)",
    re.IGNORECASE,
)
SSRF_URI_RE = re.compile(
    r"(169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1:|localhost:|0\.0\.0\.0:|gopher://|file://|dict://)",
    re.IGNORECASE,
)
SCANNER_TOOL_RE = re.compile(r"\b(sqlmap|nuclei|nikto|ffuf|gobuster)\b", re.IGNORECASE)
WEB_ERROR_EXEC_RE = re.compile(
    r"(sh:\s*1:|command not found|permission denied.*(/etc/shadow|/root)|eval\(\)|system\(|shell_exec|passthru|sql syntax|mysql_|pdoexception|pg_query|sqlite3::|into outfile)",
    re.IGNORECASE,
)
WEBSHELL_EXEC_RE = re.compile(
    r"(upload\.php|cache\.php|shell\.php|/cgi-bin/|cmd=|exec=|eval\()",
    re.IGNORECASE,
)
_TS_AUTH = r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})"
PKEXEC_SUDO_RE = re.compile(
    rf"{_TS_AUTH}.*?(?P<bin>pkexec|sudo)\[(?P<pid>\d+)\].*?(uid=(?P<uid>\d+)\s+euid=0|USER=root)",
    re.IGNORECASE,
)
SUDO_USER_SWITCH_RE = re.compile(
    rf"{_TS_AUTH}.*?sudo\[(?P<pid>\d+)\]:\s*(?P<src_user>[\w.-]+)\s*:.*?USER=(?P<target_user>[\w.-]+)\s*;\s*COMMAND=(?P<cmd>.+)",
    re.IGNORECASE,
)
SU_ROOT_RE = re.compile(
    rf"{_TS_AUTH}.*?(?:su\[(?P<pid>\d+)\]:\s*\(to\s+(?P<target_user>[\w.-]+)\)\s+(?P<src_user>[\w.-]+)|pam_unix\(su(?:-l)?:session\):\s*session opened for user\s+(?P<pam_target>[\w.-]+)\(uid=(?P<pam_uid>\d+)\)\s+by\s+(?P<pam_src>[\w.-]*))",
    re.IGNORECASE,
)
SUDO_FAIL_RE = re.compile(
    rf"{_TS_AUTH}.*?sudo\[\d+\]:.*?(?P<user>\S+)\s*:\s*(user NOT in sudoers|3 incorrect password attempts|authentication failure|command not allowed)",
    re.IGNORECASE,
)
SSH_PIVOT_RE = re.compile(
    _TS_AUTH + r".*?Accepted\s+(?:publickey|password)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
ENUM_CMD_RE = re.compile(
    r"\b(whoami|id\b|uname\s+-a|sudo\s+-l|cat\s+/etc/passwd|cat\s+/etc/shadow|cat\s+/etc/crontab|find\s+/\s+-perm|getcap\b|getfacl\b|docker\s+ps|linpeas|pspy)\b",
    re.IGNORECASE,
)
PROC_SUSPICIOUS_RE = re.compile(
    r"(curl\s+|wget\s+|/tmp/\.|/dev/shm/\.|nc\s+-e|ncat\s+|socat\b|bash\s+-i|sh\s+-i|python3?\s+-c|php\s+-r|perl\s+-e|ruby\s+-e|/dev/tcp/|/dev/udp/|base64\s+-|mkfifo\b|mysqldump\b|pg_dump\b|split\s+-[a-z]*\s*\d+)",
    re.IGNORECASE,
)
EXFIL_CMD_RE = re.compile(
    r"(mysqldump\b|pg_dump\b|sqlite3\s+.*dump|\bsplit\s+-[a-z]*\s*\d+|base64\s+(?:-w\s*0|-w0|-e)|(?:curl|wget)\s+.*(?:-X\s*POST|-d\s|-F\s|-T\s|--data|--post))",
    re.IGNORECASE,
)
HIST_PRIVESC_RE = re.compile(
    r"(os\.setuid\(0\)|\bsetcap\b|tar\s+.*--checkpoint|docker\s+run\s+.*-v\s+/:/|/bin/bash\s+-p|\bsudo\s+-u\s+\S+|\bsu\s+(?:-\s*)?root\b)",
    re.IGNORECASE,
)
BACKDOOR_USER_RE = re.compile(
    rf"{_TS_AUTH}.*?(?P<bin>useradd|adduser|usermod|chpasswd)\[(?P<pid>\d+)\].*?(?:name=(?P<name>[\w.-]+).*?UID=(?P<uid>\d+)|added user\s+`?(?P<added>[\w.-]+)`?|add\s+'(?P<grp_user>[\w.-]+)'\s+to\s+group\s+'(?P<grp>sudo|wheel|adm|root)')",
    re.IGNORECASE,
)
HISTORY_ANTIFORENSIC_RE = re.compile(
    r"(unset\s+HISTFILE|HISTSIZE\s*=\s*0|history\s+-c|history\s+-w\s+/dev/null|rm\s+(?:-[rf]+\s+)?\S*history)",
    re.IGNORECASE,
)
HISTORY_SUID_RE = re.compile(
    r"(chmod\s+(?:\+s|u\+s|47\d\d)\s+(?P<path>\S+))",
    re.IGNORECASE,
)

STAGE_ORDER: Dict[KillChainStage, int] = {
    KillChainStage.INITIAL_ACCESS: 1,
    KillChainStage.POST_EXPLOIT: 2,
    KillChainStage.PRIVILEGE_ESCALATION: 3,
    KillChainStage.LATERAL_MOVEMENT: 4,
    KillChainStage.EXFILTRATION: 5,
    KillChainStage.PERSISTENCE: 6,
    KillChainStage.COVERING_TRACKS: 7,
    KillChainStage.BENIGN_NOISE: 99,
}


def normalize_timestamp(raw: Optional[str], ref_iso: str) -> str:
    """Normalize heterogeneous log timestamps (ISO, Nginx CLF, syslog, HH:MM:SS, epoch) to UTC ISO-8601."""
    ref_date = ref_iso[:10] if len(ref_iso) >= 10 else datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if not raw:
        return ref_iso
    val = raw.strip()
    if re.match(r"^\d{10}$", val):
        return datetime.fromtimestamp(int(val), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if re.match(r"^\d{2}:\d{2}:\d{2}$", val):
        return f"{ref_date}T{val}Z"
    try:
        iso_dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if iso_dt.tzinfo is not None:
            iso_dt = iso_dt.astimezone(timezone.utc)
        else:
            iso_dt = iso_dt.replace(tzinfo=timezone.utc)
        return iso_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S.%f UTC",
        "%Y-%m-%d %H:%M:%S UTC",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(val, fmt)
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    try:
        dt = datetime.strptime(f"{ref_date[:4]} {val}", "%Y %b %d %H:%M:%S")
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ref_iso


def _parse_dt(iso_str: str) -> Optional[datetime]:
    try:
        return datetime.strptime(iso_str[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _extract_line_num(line: str, fallback: int) -> Tuple[int, str]:
    m = re.match(r"^\s*(\d+)\s+(.*)$", line)
    if m:
        return int(m.group(1)), m.group(2)
    return fallback, line


_WEB_PARENT_BINS = ("nginx", "apache", "apache2", "httpd", "php-fpm", "caddy", "tomcat", "uvicorn", "gunicorn")
_WEB_SERVICE_USERS = ("www-data", "nginx", "apache", "httpd", "caddy")
_SHELL_BINS = ("/bash", "/sh", "/dash", "/zsh", "/ash")
_OFFENSIVE_OR_RECON_BINS = (
    "/bash", "/sh", "/dash", "/zsh", "/python", "/python3", "/perl", "/ruby",
    "/nc", "/ncat", "/socat", "/curl", "/wget", "/ssh", "/getent", "/dig",
    "/nslookup", "/whoami", "/id", "/pkexec", "/sudo", "/getcap",
    "/mysqldump", "/pg_dump", "/split", "/base64", "/scp",
)


def _bin_name(image_path: str) -> str:
    return (image_path or "").rsplit("/", 1)[-1].lower()


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_internal_ip(ip_str: str) -> bool:
    """Return True only for RFC 1918 / ULA private internal addresses (not RFC 5737 test/doc IPs)."""
    try:
        ip_obj = ipaddress.ip_address((ip_str or "").strip())
        return any(ip_obj in net for net in _RFC1918_NETS)
    except ValueError:
        return False


def _parse_sysmon_events(sections: Dict[str, str], collected_at: str) -> Dict[str, Any]:
    """Parse Sysmon for Linux JSON Lines from SYSMON, AUTH, or WEB sections."""
    raw_records: List[Tuple[str, int, Dict[str, Any], str]] = []
    seen_sources = [
        ("SYSMON", sections.get("SYSMON", ""), "sysmon_linux.log"),
        ("AUTH", sections.get("AUTH", ""), "/var/log/auth.log"),
        ("WEB", sections.get("WEB", ""), "/var/log/nginx/access.log"),
    ]
    for sec_name, content, default_src in seen_sources:
        if not content:
            continue
        cur_file = default_src
        for idx, raw in enumerate(content.splitlines(), start=1):
            if raw.startswith("FILE:"):
                cur_file = raw.split("FILE:", 1)[1].strip() or cur_file
                continue
            line_no, body = _extract_line_num(raw, idx)
            s = body.lstrip()
            if not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict) or ("EventID" not in obj and "EventType" not in obj):
                continue
            raw_records.append((cur_file, line_no, obj, s))

    flagged_pids: set[int] = set()
    flagged_guids: set[str] = set()
    proc_events: List[Tuple[str, int, Dict[str, Any], str, str]] = []
    net_events: List[Tuple[str, int, Dict[str, Any], str, str]] = []
    file_events: List[Tuple[str, int, Dict[str, Any], str, str]] = []
    noise_samples: List[Tuple[str, int, str]] = []
    noise_count = 0
    computer_host = ""

    # Pass A: Seed high-signal suspicious ProcessCreate events
    all_procs: List[Tuple[str, int, Dict[str, Any], str, str]] = []
    all_nets: List[Tuple[str, int, Dict[str, Any], str, str]] = []
    all_files: List[Tuple[str, int, Dict[str, Any], str, str]] = []

    for src_file, line_no, obj, raw_json in raw_records:
        if not computer_host and obj.get("Computer"):
            computer_host = str(obj["Computer"])
        eid = int(obj.get("EventID", 0) or 0)
        ts = normalize_timestamp(str(obj.get("UtcTime", "")), collected_at)
        if eid == 1 or str(obj.get("EventType", "")).lower() == "processcreate":
            all_procs.append((src_file, line_no, obj, ts, raw_json))
        elif eid == 3 or str(obj.get("EventType", "")).lower() == "networkconnect":
            all_nets.append((src_file, line_no, obj, ts, raw_json))
        elif eid == 11 or str(obj.get("EventType", "")).lower() == "filecreate":
            all_files.append((src_file, line_no, obj, ts, raw_json))
        else:
            noise_count += 1

    pid_to_image: Dict[int, str] = {}
    for _, _, obj, _, _ in all_procs:
        if obj.get("ProcessId") is not None and obj.get("Image"):
            pid_to_image[int(obj["ProcessId"])] = str(obj["Image"])

    offensive_bin_names = {b.lstrip("/") for b in _OFFENSIVE_OR_RECON_BINS}
    shell_bin_names = {s.lstrip("/") for s in _SHELL_BINS}

    def _is_seed_suspicious_proc(obj: Dict[str, Any]) -> bool:
        img = str(obj.get("Image", "")).lower()
        ppid_val = obj.get("ParentProcessId")
        pimg = str(obj.get("ParentImage", "") or (pid_to_image.get(int(ppid_val), "") if ppid_val else "")).lower()
        cmd = str(obj.get("CommandLine", "")).lower()
        user = str(obj.get("User", "")).lower()
        b_img = _bin_name(img)
        is_web_parent = any(w in _bin_name(pimg) for w in _WEB_PARENT_BINS)
        is_shell_or_tool = b_img in offensive_bin_names or any(img.endswith(b) for b in _OFFENSIVE_OR_RECON_BINS)
        if is_web_parent and is_shell_or_tool:
            return True
        if user in _WEB_SERVICE_USERS:
            if (b_img in shell_bin_names or any(img.endswith(sh) for sh in _SHELL_BINS)) and ("-c" in cmd or "-i" in cmd or "getent" in cmd or "id" in cmd or "whoami" in cmd):
                return True
            if b_img in ("ssh", "nc", "ncat", "socat", "getent", "pkexec", "sudo", "whoami", "chmod"):
                return True
            if b_img in ("curl", "wget") and "127.0.0.1/health" not in cmd:
                return True
        if (b_img in ("curl", "wget") and ("http://" in cmd or "https://" in cmd) and (" -o " in cmd or "--output" in cmd or " -x post" in cmd or "--data" in cmd) and "127.0.0.1/health" not in cmd):
            return True
        if img.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")) or "/tmp/." in cmd or "/dev/shm/." in cmd or "/var/tmp/." in cmd:
            return True
        if b_img == "chmod" and ("/tmp/" in cmd or "/dev/shm/" in cmd or "/var/tmp/" in cmd or "+x" in cmd or "+s" in cmd):
            return True
        ann = str(obj.get("annotation", "")).lower()
        if any(k in cmd or k in ann for k in ("pkexec", "linpeas", "pspy", "/tmp/.", "nc -e", "bash -i", "getent hosts", "getcap", "os.setuid", "--checkpoint", "mysqldump", "pg_dump", "split -b", "base64", "-x post", "--data", "invoke-expression", "frombase64", "encodedcommand", "iex ", "auditd privilege", "euid=0", "cve-", "nf_tables", "memfd:", "socat", "curl http", "wget http", "| sh", "| bash")):
            return True
        if b_img in ("mysqldump", "pg_dump", "getcap", "split", "powershell", "powershell.exe", "pwsh"):
            return True
        return False

    def _is_benign_runtime_proc(obj: Dict[str, Any]) -> bool:
        bname = _bin_name(str(obj.get("Image", "")))
        cmd = str(obj.get("CommandLine", "")).lower()
        ppid = obj.get("ParentProcessId")
        if bname in ("nginx", "node", "apt-get", "cron") and ppid is None:
            return True
        if bname == "curl" and "127.0.0.1/health" in cmd:
            return True
        return False

    for _, _, obj, _, _ in all_procs:
        if _is_seed_suspicious_proc(obj):
            if obj.get("ProcessId"):
                flagged_pids.add(int(obj["ProcessId"]))
            if obj.get("ProcessGuid"):
                flagged_guids.add(str(obj["ProcessGuid"]))

    # Propagate process lineage across children (ignoring PID collisions on benign daemon workers)
    changed = True
    while changed:
        changed = False
        for _, _, obj, _, _ in all_procs:
            if _is_benign_runtime_proc(obj):
                continue
            ppid = obj.get("ParentProcessId")
            pguid = str(obj.get("ParentProcessGuid", ""))
            pid = obj.get("ProcessId")
            guid = str(obj.get("ProcessGuid", ""))
            if (ppid is not None and int(ppid) in flagged_pids) or (pguid and pguid in flagged_guids):
                if pid is not None and int(pid) not in flagged_pids:
                    flagged_pids.add(int(pid))
                    changed = True
                if guid and guid not in flagged_guids:
                    flagged_guids.add(guid)
                    changed = True

    by_pid: Dict[int, Dict[str, Any]] = {}
    for _, _, o_, _, _ in all_procs:
        if o_.get("ProcessId") is not None:
            by_pid[int(o_["ProcessId"])] = o_
    ctx_pids: set[int] = set()
    for fp in list(flagged_pids):
        cur_o = by_pid.get(fp)
        hops = 0
        while cur_o is not None and hops < 8:
            pp = cur_o.get("ParentProcessId")
            if pp is None:
                break
            pp = int(pp)
            if pp <= 1:
                break
            if pp not in flagged_pids:
                ctx_pids.add(pp)
            cur_o = by_pid.get(pp)
            hops += 1

    for item in all_procs:
        src_file, line_no, obj, ts, raw_json = item
        pid = obj.get("ProcessId")
        guid = str(obj.get("ProcessGuid", ""))
        matched_by_guid = bool(guid and guid in flagged_guids)
        matched_by_pid = bool(not guid and pid is not None and int(pid) in flagged_pids)
        if _is_seed_suspicious_proc(obj) or ((matched_by_guid or matched_by_pid) and not _is_benign_runtime_proc(obj)):
            proc_events.append(item)
        elif pid is not None and int(pid) in ctx_pids:
            obj["_context_ancestor"] = True
            proc_events.append(item)
        else:
            noise_count += 1
            if len(noise_samples) < 5:
                noise_samples.append((src_file, line_no, raw_json[:160]))

    for item in all_nets:
        src_file, line_no, obj, ts, raw_json = item
        pid = obj.get("ProcessId")
        guid = str(obj.get("ProcessGuid", ""))
        bname = _bin_name(str(obj.get("Image", "")))
        cmd = str(obj.get("CommandLine", "")).lower()
        user = str(obj.get("User", "")).lower()
        dst_ip = str(obj.get("DestinationIp", ""))
        dst_port = int(obj.get("DestinationPort", 0) or 0)
        matched_guid = bool(guid and guid in flagged_guids)
        matched_pid_only = bool(not guid and pid is not None and int(pid) in flagged_pids)
        is_suspicious_tool_net = (
            (user in _WEB_SERVICE_USERS and bname in ("bash", "sh", "dash", "zsh", "ssh", "nc", "ncat", "socat", "python", "python3"))
            or (bname in ("curl", "wget", "scp", "sftp", "nc", "ncat", "socat") and dst_ip and not _is_internal_ip(dst_ip) and "127.0.0.1" not in dst_ip)
        )
        is_high_risk_port = user in _WEB_SERVICE_USERS and dst_port in (22, 4444, 1337, 31337)
        if matched_guid or matched_pid_only or is_suspicious_tool_net or (is_high_risk_port and "127.0.0.1" not in cmd):
            net_events.append(item)
        else:
            noise_count += 1
            if len(noise_samples) < 5:
                noise_samples.append((src_file, line_no, raw_json[:160]))

    for item in all_files:
        src_file, line_no, obj, ts, raw_json = item
        pid = obj.get("ProcessId")
        tfile = str(obj.get("TargetFilename", "")).lower()
        if (
            (pid is not None and int(pid) in flagged_pids)
            or any(tfile.endswith(e) for e in (".php", ".jsp", ".sh", ".py", ".elf", ".service"))
            or any(
                d in tfile
                for d in (
                    "/cron",
                    "/etc/systemd/",
                    "/etc/pam.d/",
                    "/etc/udev/rules.d",
                    "authorized_keys",
                    "ld.so.preload",
                    "systemd/user",
                    "/tmp/",
                    "/dev/shm/",
                    "/var/tmp/",
                )
            )
        ):
            file_events.append(item)
        else:
            noise_count += 1

    return {
        "computer": computer_host,
        "procs": proc_events,
        "nets": net_events,
        "files": file_events,
        "noise_count": noise_count,
        "noise_samples": noise_samples,
    }


def _lookup_manifest_sha(manifest: Dict[str, str], host: str, kind: str, fname: str = "") -> str:
    """Resolve artifact SHA-256 across host:kind, host:kind:filename, and basename manifest keys."""
    bname = fname.rsplit("/", 1)[-1] if fname else ""
    for cand in (
        f"{host}:{kind}:{fname}" if fname else "",
        f"{host}:{kind}:{bname}" if bname else "",
        f"{host}:{kind}",
    ):
        if cand and manifest.get(cand):
            return str(manifest[cand])
    prefix = f"{host}:{kind}:"
    for k, v in manifest.items():
        if k.startswith(prefix) and v:
            return str(v)
    if bname:
        suffix = f":{bname}"
        for k, v in manifest.items():
            if k.endswith(suffix) and v:
                return str(v)
    return ""


def _crs_attack_family(rule_id: str, msg: str, uri: str) -> str:
    """Map WAF CRS/rule identifiers accurately to web attack families."""
    low = f"{rule_id} {msg}".lower()
    if rule_id.startswith("932") or "command" in low or "rce" in low or "os_exec" in low:
        return "OS Command Injection"
    if rule_id.startswith("942") or "sqli" in low or re.search(r"(union\s+select|into\s+outfile)", low) or SQLI_URI_RE.search(uri or ""):
        return "SQL Injection"
    if rule_id.startswith("930") or "traversal" in low or "lfi" in low or "../" in (uri or "").lower():
        return "Path Traversal / LFI"
    if rule_id.startswith("941") or "xss" in low:
        return "Cross-Site Scripting (XSS)"
    return "Web Application Attack Signature"


async def build_forensic_graph(
    bundle: Dict[str, Any],
    case_id: Optional[str] = None,
    title: Optional[str] = None,
    noise_threshold: Optional[float] = None,
    case_hint: Optional[str] = None,
    pivot_before_min: int = 0,
    pivot_after_min: int = 0,
    is_demo: bool = False,
) -> ForensicGraph:
    """Correlate a collected zero-drop bundle via 2-Pass Anchor-and-Pivot Funnel."""
    resolved_threshold = get_active_noise_threshold() if noise_threshold is None else float(noise_threshold)
    cid = case_id or f"INC-{uuid.uuid4().hex[:4].upper()}"
    hint = case_hint or bundle.get("case_hint") or ""
    collected_at = normalize_timestamp(
        bundle.get("collected_at"),
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    nodes: Dict[str, GraphNode] = {}
    edges: List[GraphEdge] = []
    manifest: Dict[str, str] = dict(bundle.get("manifest", {}))
    target_hosts: List[str] = list(bundle.get("target_hosts", []))
    stream_stats: Dict[str, int] = dict(bundle.get("stream_stats", {}))
    raw_noise_hits = 0

    def add_node(node: GraphNode) -> GraphNode:
        if node.id not in nodes:
            nodes[node.id] = node
        else:
            existing = nodes[node.id]
            existing.evidence.extend(node.evidence)
        return nodes[node.id]

    def add_edge(
        src: str,
        dst: str,
        label: str,
        ev_ref: str,
        is_attack: bool = True,
        ts: Optional[str] = None,
        confidence: str = "direct",
        correlation_basis: str = "",
    ) -> None:
        eid = f"{src}->{dst}:{label}"
        if any(e.id == eid for e in edges):
            return
        edges.append(
            GraphEdge(
                id=eid,
                source=src,
                target=dst,
                label=label,
                weight=1.0 if is_attack else 0.2,
                is_attack_path=is_attack,
                timestamp=ts,
                evidence_ref=ev_ref,
                confidence=confidence,
                correlation_basis=correlation_basis,
            )
        )

    for host_entry in bundle.get("hosts", []):
        host = host_entry.get("host", "localhost")
        if host not in target_hosts:
            target_hosts.append(host)
        sections = host_entry.get("sections", {})

        web_sha = _lookup_manifest_sha(manifest, host, "web")
        waf_sha = _lookup_manifest_sha(manifest, host, "waf")
        fw_sha = _lookup_manifest_sha(manifest, host, "firewall")
        auth_sha = _lookup_manifest_sha(manifest, host, "auth")
        proc_sha = _lookup_manifest_sha(manifest, host, "proc")
        pers_sha = _lookup_manifest_sha(manifest, host, "persistence")
        anti_sha = _lookup_manifest_sha(manifest, host, "antiforensic")
        hist_sha = _lookup_manifest_sha(manifest, host, "history")
        webroot_sha = _lookup_manifest_sha(manifest, host, "webroot")
        err_sha = _lookup_manifest_sha(manifest, host, "web_error")
        del_sha = _lookup_manifest_sha(manifest, host, "deleted_exe")
        key_sha = _lookup_manifest_sha(manifest, host, "ssh_keys")

        # Parse raw web events first so Pass 1 anchors can pivot backward/forward over them.
        web_events: List[Dict[str, Any]] = []
        current_web_file = "/var/log/nginx/access.log"
        for idx, raw in enumerate(sections.get("WEB", "").splitlines(), start=1):
            if raw.startswith("FILE:"):
                current_web_file = raw.split("FILE:", 1)[1].strip()
                continue
            line_no, body = _extract_line_num(raw[:2048], idx)
            m = WEB_EXPLOIT_RE.search(body)
            if not m:
                continue
            raw_b = m.groupdict().get("bytes")
            up_m = re.search(r'\bupstream=(\S+)', body)
            err_m = re.search(r'\berr="([^"]*)"', body)
            file_sha = _lookup_manifest_sha(manifest, host, "web", current_web_file) or web_sha
            web_events.append({
                "file": current_web_file,
                "sha256": file_sha,
                "line": line_no,
                "body": body,
                "ip": m.group("ip"),
                "ts": normalize_timestamp(m.group("ts"), collected_at),
                "method": m.group("method"),
                "uri": m.group("uri"),
                "status": m.group("status"),
                "bytes": int(raw_b) if (raw_b and raw_b.isdigit()) else 0,
                "upstream": up_m.group(1) if up_m else "",
                "err": err_m.group(1) if err_m else "",
            })

        sysmon_data = _parse_sysmon_events(sections, collected_at)

        # PASS 1: Discover smoking-gun anchors (PrivEsc, SSH accept, successful RCE/webshell, Sysmon web-spawned shells)
        anchor_ips: set[str] = set()
        anchor_dts: List[datetime] = []
        web_anchor_dts: List[datetime] = []
        sudo_failures: List[Tuple[int, str, str, str]] = []
        auth_accept_events: List[Tuple[int, str, str, str, str]] = []
        user_pivot_events: List[Tuple[int, str, str, str, str, str]] = []
        privesc_events: List[Tuple[int, str, str, str, str]] = []
        backdoor_user_events: List[Tuple[int, str, str, str, str, str]] = []

        for _, _, obj, ts, _ in sysmon_data["procs"]:
            if dt := _parse_dt(ts):
                anchor_dts.append(dt)
                pimg = str(obj.get("ParentImage", "")).lower()
                if any(w in _bin_name(pimg) for w in _WEB_PARENT_BINS):
                    web_anchor_dts.append(dt)

        # Also extract live suspicious PROC timestamps and PERSISTENCE IPs into Pass 1 anchors
        for line in sections.get("PROC", "").splitlines():
            lower_p = line.lower()
            if PROC_SUSPICIOUS_RE.search(line) and "grep" not in lower_p:
                tm = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", line)
                if tm:
                    pts = normalize_timestamp(tm.group(1), collected_at)
                    if dt := _parse_dt(pts):
                        anchor_dts.append(dt)
                        if any(w in lower_p for w in _WEB_SERVICE_USERS + _WEB_PARENT_BINS):
                            web_anchor_dts.append(dt)

        for line in sections.get("PERSISTENCE", "").splitlines():
            for ip_m in re.findall(r"https?://(\d{1,3}(?:\.\d{1,3}){3})\b", line):
                anchor_ips.add(ip_m)

        seen_su_root_ts: set[str] = set()
        for idx, raw in enumerate(sections.get("AUTH", "").splitlines(), start=1):
            line_no, body = _extract_line_num(raw, idx)
            if body.lstrip().startswith("{"):
                continue
            # Check failed sudo BEFORE success patterns so denied attempts never trigger root (uid=0)
            sf = SUDO_FAIL_RE.search(body)
            if sf:
                ts = normalize_timestamp(sf.group("ts"), collected_at)
                sudo_failures.append((line_no, body, ts, sf.group("user")))
                continue
            pm = PKEXEC_SUDO_RE.search(body)
            if pm:
                ts = normalize_timestamp(pm.group("ts"), collected_at)
                if dt := _parse_dt(ts):
                    anchor_dts.append(dt)
                privesc_events.append((line_no, body, ts, pm.group("bin"), pm.group("pid")))
                continue
            sw = SUDO_USER_SWITCH_RE.search(body)
            if sw:
                ts = normalize_timestamp(sw.group("ts"), collected_at)
                if dt := _parse_dt(ts):
                    anchor_dts.append(dt)
                user_pivot_events.append((line_no, body, ts, sw.group("src_user"), sw.group("target_user"), sw.group("pid")))
                continue
            sur = SU_ROOT_RE.search(body)
            if sur and "failed" not in body.lower():
                ts = normalize_timestamp(sur.group("ts"), collected_at)
                t_user = (sur.group("target_user") or sur.group("pam_target") or "").lower()
                s_user = sur.group("src_user") or sur.group("pam_src") or "local"
                pid_val = sur.group("pid") or str(line_no)
                if t_user == "root" or sur.group("pam_uid") == "0":
                    if ts not in seen_su_root_ts:
                        seen_su_root_ts.add(ts)
                        if dt := _parse_dt(ts):
                            anchor_dts.append(dt)
                        privesc_events.append((line_no, body, ts, "su", pid_val))
                elif t_user:
                    user_pivot_events.append((line_no, body, ts, s_user, t_user, pid_val))
                continue
            bm = BACKDOOR_USER_RE.search(body)
            if bm:
                ts = normalize_timestamp(bm.group("ts"), collected_at)
                if dt := _parse_dt(ts):
                    anchor_dts.append(dt)
                acct = bm.group("name") or bm.group("added") or bm.group("grp_user") or "backdoor"
                uid_val = bm.group("uid") or ("0" if bm.group("grp") else "")
                backdoor_user_events.append((line_no, body, ts, bm.group("bin"), bm.group("pid"), f"{acct}:{uid_val}"))
                continue
            sm = SSH_PIVOT_RE.search(body)
            if sm:
                ts = normalize_timestamp(sm.group("ts"), collected_at)
                if sm.group("user") in ("root", "www-data"):
                    if dt := _parse_dt(ts):
                        anchor_dts.append(dt)
                    anchor_ips.add(sm.group("ip"))
                auth_accept_events.append((line_no, body, ts, sm.group("ip"), sm.group("user")))

        successful_web_hits: List[Dict[str, Any]] = []
        for ev in web_events:
            is_ssrf = bool(SSRF_URI_RE.search(ev["uri"]))
            is_hit = (
                ev["status"] in ("200", "201", "500")
                and (
                    SUSPICIOUS_URI_RE.search(ev["uri"])
                    or is_ssrf
                    or (ev["method"] in ("POST", "PUT") and WEBSHELL_EXEC_RE.search(ev["uri"]))
                )
            )
            if is_hit:
                ev["is_ssrf"] = is_ssrf
                successful_web_hits.append(ev)
                anchor_ips.add(ev["ip"])
                if dt := _parse_dt(ev["ts"]):
                    anchor_dts.append(dt)

        # Temporal Web-to-Sysmon Anchor: if Sysmon saw nginx/web worker spawn a shell, pivot back to the state-changing web hit right before it
        if not successful_web_hits and web_anchor_dts and web_events:
            target_dt = min(web_anchor_dts)
            candidates: List[Tuple[float, Dict[str, Any]]] = []
            for ev in web_events:
                if STATIC_WEB_URI_RE.search(ev["uri"]):
                    continue
                ev_dt = _parse_dt(ev["ts"])
                if ev_dt is None:
                    continue
                delta = (target_dt - ev_dt).total_seconds()
                if -5.0 <= delta <= 120.0 and ev["status"] in ("200", "201", "500") and (
                    ev["method"] in ("POST", "PUT", "DELETE") or "/upload" in ev["uri"].lower() or "/api/" in ev["uri"].lower()
                ):
                    candidates.append((abs(delta), ev))
            if candidates:
                candidates.sort(key=lambda pair: (0 if pair[1]["method"] in ("POST", "PUT") else 1, pair[0]))
                best_ev = candidates[0][1]
                best_ev["is_ssrf"] = False
                successful_web_hits.append(best_ev)
                anchor_ips.add(best_ev["ip"])
                if dt := _parse_dt(best_ev["ts"]):
                    anchor_dts.append(dt)

        # Cross-source IP pivot: state-changing web requests from known attacker IPs inside pivot window
        if not successful_web_hits and anchor_ips and web_events:
            for ev in web_events:
                if STATIC_WEB_URI_RE.search(ev["uri"]):
                    continue
                if ev["ip"] in anchor_ips and ev["status"] in ("200", "201", "500") and ev["method"] in ("POST", "PUT", "DELETE"):
                    ev["is_ssrf"] = False
                    successful_web_hits.append(ev)
                    if dt := _parse_dt(ev["ts"]):
                        anchor_dts.append(dt)

        win_start: Optional[datetime] = None
        win_end: Optional[datetime] = None
        if anchor_dts and pivot_before_min > 0:
            win_start = min(anchor_dts) - timedelta(minutes=pivot_before_min)
            win_end = max(anchor_dts) + timedelta(minutes=max(pivot_after_min, 30))

        def in_pivot_window(iso_ts: str) -> bool:
            if win_start is None or win_end is None:
                return True
            dt = _parse_dt(iso_ts)
            if dt is None:
                return True
            return win_start <= dt <= win_end

        # PASS 2: Construct grouped Pre-Breach Probes, Initial Access, Webroot, Post-Exploit, PrivEsc, Persistence
        web_entry_node_id: Optional[str] = None
        dropped_file_node_id: Optional[str] = None
        enum_node_id: Optional[str] = None
        shell_node_id: Optional[str] = None
        privesc_node_id: Optional[str] = None
        root_node_id: Optional[str] = None
        sysmon_root_proc_id: Optional[str] = None
        deferred_fw_egress: List[Tuple[str, str, str, str]] = []

        # Universal Behavioral Web/API Motifs (M2 Auth Pivot, M3 IDOR/BOLA Enum, M4 Bulk Export Spike)
        from .ai_behavioral_hunter import normalize_uri_template
        behavioral_ips: Set[str] = set()
        if web_events:
            ext_web_by_ip: Dict[str, List[Dict[str, Any]]] = {}
            for ev in web_events:
                if not _is_internal_ip(ev["ip"]):
                    ext_web_by_ip.setdefault(ev["ip"], []).append(ev)

            for bip, bevs in ext_web_by_ip.items():
                if any(ev in successful_web_hits for ev in bevs):
                    continue
                tmpl_groups: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
                bulk_hits: List[Dict[str, Any]] = []
                recon_hits: List[Dict[str, Any]] = []
                err_hits: List[Dict[str, Any]] = []
                has_401 = False
                login_fail_ev: Optional[Dict[str, Any]] = None
                login_ev: Optional[Dict[str, Any]] = None
                post_login_200 = False

                for ev in bevs:
                    st = ev["status"]
                    uri = ev["uri"]
                    b = int(ev.get("bytes") or 0)
                    if st == "401":
                        has_401 = True
                        if ev["method"] == "POST" and "login" in uri.lower():
                            login_fail_ev = ev
                    if ev["method"] == "POST" and "login" in uri.lower() and st in ("200", "302"):
                        login_ev = ev
                    elif login_ev is not None and st in ("200", "201") and "/login" not in uri.lower():
                        post_login_200 = True
                    if (SUSPICIOUS_URI_RE.search(uri) or PROBE_URI_RE.search(uri)) and st in ("400", "401", "403", "404", "500"):
                        recon_hits.append(ev)
                    if st in ("500", "502", "503", "504") or (ev.get("upstream") and "error" in ev["body"].lower()):
                        err_hits.append(ev)
                    if st in ("200", "201"):
                        tmpl, nid = normalize_uri_template(uri)
                        if nid:
                            tmpl_groups.setdefault(tmpl, []).append((nid, ev))
                        if b >= 250000 or (_BULK_EXPORT_URI_RE.search(uri) and b >= 50000):
                            bulk_hits.append(ev)

                idor_best_tmpl = ""
                idor_pairs: List[Tuple[str, Dict[str, Any]]] = []
                for tmpl, pairs in tmpl_groups.items():
                    distinct_ids = {nid for nid, _ in pairs}
                    if len(distinct_ids) >= 5 and len(distinct_ids) > len({n for n, _ in idor_pairs}):
                        idor_best_tmpl = tmpl
                        idor_pairs = pairs

                auth_pivot = has_401 and (login_ev is not None) and (post_login_200 or login_fail_ev is not None)
                has_upstream_fault = any(
                    e["status"] in ("500", "502", "503", "504")
                    and (e.get("upstream") or "upstream" in e["body"].lower() or "nginx-error:error" in e["body"].lower())
                    for e in err_hits
                )
                if not (idor_pairs or bulk_hits or (auth_pivot and err_hits) or has_upstream_fault):
                    continue

                behavioral_ips.add(bip)
                anchor_ips.add(bip)
                first_ev = (recon_hits or ([login_fail_ev] if login_fail_ev else []) or err_hits or bevs)[0]
                ext_id = f"ip:{bip}"
                is_breach_chain = bool(idor_pairs or bulk_hits)
                add_node(
                    GraphNode(
                        id=ext_id,
                        label=bip,
                        subtitle="External API/Web Breach Origin" if is_breach_chain else "Client Origin (Auth Retry -> Upstream 5xx)",
                        node_type=NodeType.EXTERNAL_IP,
                        trust_zone=TrustZone.PERIMETER,
                        stage=KillChainStage.INITIAL_ACCESS,
                        host=host,
                        timestamp=first_ev["ts"],
                        relevance=0.95 if is_breach_chain else 0.84,
                        outcome="observed",
                        attempt_count=len(bevs),
                        badges=[f"x{len(bevs)}", "BEHAVIORAL_BREACH" if is_breach_chain else "UPSTREAM_ERROR_CORR"],
                        ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "t1078" if auth_pivot else ""),
                        evidence=[
                            EvidenceRef(source=e["file"], line_start=e["line"], line_end=e["line"], sha256=e.get("sha256") or web_sha, snippet=e["body"][:240], raw_line=e["body"])
                            for e in (recon_hits[:2] + ([login_fail_ev] if login_fail_ev else []) + ([login_ev] if login_ev else []) + err_hits[:2] + bevs[:2]) if e
                        ][:4],
                        ai_rationale=(
                            f"External actor {bip} transitioned from initial probing/401 auth boundary to authenticated API enumeration and bulk data export."
                            if is_breach_chain
                            else f"Client {bip} transitioned through HTTP 401 -> 200 on POST /login and encountered HTTP 500/502 upstream errors (service fault observed; no compromise established)."
                        ),
                        remediation=(
                            f"Block {bip}, revoke sessions/tokens issued around {first_ev['ts']}, and audit customer API object authorization."
                            if is_breach_chain
                            else f"Inspect upstream service health for {host} triggered by {bip}; verify authentication retry audit logs."
                        ),
                    )
                )
                prev_nid = ext_id

                if recon_hits or auth_pivot:
                    auth_id = f"authpivot:{host}:{bip}"
                    auth_evs = recon_hits[:2] + ([login_fail_ev] if login_fail_ev else []) + ([login_ev] if login_ev else [])
                    auth_lbl = "Auth Pivot (401->Login)" if (auth_pivot and is_breach_chain) else ("Auth Retry (401->200)" if auth_pivot else f"Pre-Access Recon ({len(recon_hits)}x)")
                    add_node(
                        GraphNode(
                            id=auth_id,
                            label=auth_lbl,
                            subtitle=f"POST /login -> HTTP {login_ev['status']}" if login_ev else "Pre-auth scanning",
                            node_type=NodeType.WEB_ENDPOINT,
                            trust_zone=TrustZone.WORKLOAD if not is_breach_chain else TrustZone.PRIVILEGE,
                            stage=KillChainStage.INITIAL_ACCESS,
                            host=host,
                            timestamp=(login_ev or recon_hits[0])["ts"],
                            relevance=0.91 if is_breach_chain else 0.81,
                            outcome="observed",
                            attempt_count=len(auth_evs),
                            badges=["AUTH_PIVOT" if is_breach_chain else "AUTH_RETRY", "T1078" if auth_pivot else "T1595.003"],
                            ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "4624" if auth_pivot else "fuzz"),
                            evidence=[
                                EvidenceRef(source=e["file"], line_start=e["line"], line_end=e["line"], sha256=e.get("sha256") or web_sha, snippet=e["body"][:240], raw_line=e["body"])
                                for e in auth_evs if e
                            ][:4],
                            ai_rationale=f"{bip} hit authentication boundary (401) and authenticated via POST /login ({login_ev['status']})." if auth_pivot else f"{bip} performed {len(recon_hits)} recon requests before API access.",
                            remediation="Review authentication logs for credential stuffing/retry anomalies and validate session issuance.",
                        )
                    )
                    add_edge(prev_nid, auth_id, "AUTH_PIVOT" if is_breach_chain else ("AUTH_401_TO_200" if auth_pivot else f"PROBED_{len(recon_hits)}x"), f"{first_ev['file']}:{first_ev['line']}", True, first_ev["ts"])
                    prev_nid = auth_id

                if err_hits and not is_breach_chain:
                    up_target = next((e["upstream"] for e in err_hits if e.get("upstream")), "")
                    up_host_lbl = up_target.replace("http://", "").replace("https://", "").split("/", 1)[0] if up_target else err_hits[0]["uri"].split("?")[0]
                    err_summary = next((e["err"] for e in err_hits if e.get("err")), "HTTP 500/502 Upstream Failure")
                    err_nid = f"upstream:{host}:{bip}"
                    add_node(
                        GraphNode(
                            id=err_nid,
                            label=f"Upstream {up_host_lbl[:20]} Err",
                            subtitle=f"{err_hits[0]['uri'].split('?')[0]} · {err_summary[:34]}",
                            node_type=NodeType.WEB_ENDPOINT,
                            trust_zone=TrustZone.WORKLOAD,
                            stage=KillChainStage.INITIAL_ACCESS,
                            host=host,
                            timestamp=err_hits[0]["ts"],
                            relevance=0.82,
                            outcome="observed",
                            attempt_count=len(err_hits),
                            is_grouped_attempts=len(err_hits) > 1,
                            badges=["UPSTREAM_FAULT", f"HTTP_{err_hits[0]['status']}", "NO_COMPROMISE"],
                            ttp=map_ttp(KillChainStage.BENIGN_NOISE),
                            evidence=[
                                EvidenceRef(source=e["file"], line_start=e["line"], line_end=e["line"], sha256=e.get("sha256") or web_sha, snippet=e["body"][:240], raw_line=e["body"])
                                for e in err_hits[:4]
                            ],
                            ai_rationale=f"Request {err_hits[0]['method']} {err_hits[0]['uri'].split('?')[0]} from {bip} returned HTTP {err_hits[0]['status']} and correlated by timestamp/client IP with Nginx upstream error ({err_summary}). Telemetry shows upstream outage/refusal, not host compromise.",
                            remediation=f"Check backend service availability on {up_host_lbl} and correlate Nginx error.log worker logs with application health.",
                        )
                    )
                    add_edge(prev_nid, err_nid, f"HTTP_{err_hits[0]['status']}_UPSTREAM", f"{err_hits[0]['file']}:{err_hits[0]['line']}", True, err_hits[0]["ts"], confidence="corroborated", correlation_basis="client_ip_and_timestamp")
                    prev_nid = err_nid

                if idor_pairs:
                    unique_ids = sorted({nid for nid, _ in idor_pairs})
                    idor_evs = [e for _, e in idor_pairs]
                    idor_id = f"idor:{host}:{bip}"
                    add_node(
                        GraphNode(
                            id=idor_id,
                            label=f"IDOR Enum ({len(unique_ids)} IDs)",
                            subtitle=f"{idor_best_tmpl} ({unique_ids[0]}..{unique_ids[-1]})",
                            node_type=NodeType.WEB_ENDPOINT,
                            trust_zone=TrustZone.WORKLOAD,
                            stage=KillChainStage.POST_EXPLOIT,
                            host=host,
                            timestamp=idor_evs[0]["ts"],
                            relevance=0.94,
                            outcome="observed",
                            attempt_count=len(idor_evs),
                            is_grouped_attempts=True,
                            badges=[f"x{len(unique_ids)}_IDS", "BOLA_IDOR", "T1087"],
                            ttp=map_ttp(KillChainStage.POST_EXPLOIT, "idor"),
                            evidence=[
                                EvidenceRef(source=e["file"], line_start=e["line"], line_end=e["line"], sha256=e.get("sha256") or web_sha, snippet=e["body"][:240], raw_line=e["body"])
                                for e in idor_evs[:5]
                            ],
                            ai_rationale=f"{bip} sequentially enumerated {len(unique_ids)} distinct object IDs ({unique_ids[0]}..{unique_ids[-1]}) on {idor_best_tmpl} with HTTP 200 responses, indicating broken object-level authorization (BOLA/IDOR).",
                            remediation="Enforce strict per-object ownership/RBAC checks on API resource IDs and rate-limit sequential scraping.",
                        )
                    )
                    add_edge(prev_nid, idor_id, f"ENUMERATED_{len(unique_ids)}_IDS", f"{idor_evs[0]['file']}:{idor_evs[0]['line']}", True, idor_evs[0]["ts"])
                    prev_nid = idor_id

                if bulk_hits:
                    total_b = sum(int(e.get("bytes") or 0) for e in bulk_hits)
                    mb_str = f"{total_b / (1024 * 1024):.2f} MB"
                    exfil_id = f"webexport:{host}:{bip}"
                    add_node(
                        GraphNode(
                            id=exfil_id,
                            label=f"Bulk API/CSV Export ({mb_str})",
                            subtitle=f"{len(bulk_hits)} HTTP 200 export(s) · {total_b:,} bytes",
                            node_type=NodeType.FILE_ARTIFACT,
                            trust_zone=TrustZone.IMPACT,
                            stage=KillChainStage.EXFILTRATION,
                            host=host,
                            timestamp=bulk_hits[0]["ts"],
                            relevance=0.97,
                            is_crown_jewel=True,
                            outcome="observed",
                            attempt_count=len(bulk_hits),
                            is_grouped_attempts=len(bulk_hits) > 1,
                            badges=["HTTP_200_EXPORT", "T1530", f"{total_b // 1024}KB"],
                            ttp=map_ttp(KillChainStage.EXFILTRATION, "bulk_export"),
                            evidence=[
                                EvidenceRef(source=e["file"], line_start=e["line"], line_end=e["line"], sha256=e.get("sha256") or web_sha, snippet=e["body"][:240], raw_line=e["body"])
                                for e in bulk_hits[:5]
                            ],
                            ai_rationale=f"Observed {len(bulk_hits)} HTTP 200 bulk API/file export response(s) transferring {total_b:,} bytes ({mb_str}) to {bip} across endpoints such as {bulk_hits[0]['uri'].split('?')[0]}.",
                            remediation="Disable unauthenticated/excessive bulk CSV export endpoints, apply pagination caps, and initiate breach notification triage.",
                        )
                    )
                    add_edge(prev_nid, exfil_id, f"EXPORTED_{mb_str.replace(' ', '_')}", f"{bulk_hits[0]['file']}:{bulk_hits[0]['line']}", True, bulk_hits[0]["ts"])

        # Group pre-breach failed or auth probes per anchor IP inside pivot window, plus standalone multi-probe recon IPs
        probes_by_ip: Dict[str, List[Dict[str, Any]]] = {}
        standalone_probes_by_ip: Dict[str, List[Dict[str, Any]]] = {}
        noise_samples: List[EvidenceRef] = []
        for ev in web_events:
            if ev in successful_web_hits or ev["ip"] in behavioral_ips:
                continue
            is_susp_uri = bool(SUSPICIOUS_URI_RE.search(ev["uri"]) or PROBE_URI_RE.search(ev["uri"]))
            if ev["ip"] in anchor_ips and in_pivot_window(ev["ts"]):
                if ev["status"] in ("401", "403", "404", "500") or is_susp_uri or "/cache/" in ev["uri"].lower():
                    probes_by_ip.setdefault(ev["ip"], []).append(ev)
            elif (not successful_web_hits) and is_susp_uri and ev["status"] in ("400", "401", "403", "404", "500"):
                standalone_probes_by_ip.setdefault(ev["ip"], []).append(ev)
            elif ev["status"] in ("200", "302", "401", "403", "404", "500", "502"):
                raw_noise_hits += 1
                if len(noise_samples) < 5:
                    noise_samples.append(
                        EvidenceRef(
                            source=ev["file"],
                            line_start=ev["line"],
                            line_end=ev["line"],
                            sha256=ev.get("sha256") or web_sha,
                            snippet=ev["body"][:140],
                        )
                    )

        # Promote standalone external IPs with >=2 suspicious probes when no 200-OK web breach occurred
        if not successful_web_hits:
            for pip, plist in standalone_probes_by_ip.items():
                if len(plist) >= 2:
                    first_p = plist[0]
                    ext_id = f"ip:{pip}"
                    probe_id = f"probes:{host}:{pip}"
                    add_node(
                        GraphNode(
                            id=ext_id,
                            label=pip,
                            subtitle="Suspicious Web Probe Origin (Blocked/4xx)",
                            node_type=NodeType.EXTERNAL_IP,
                            trust_zone=TrustZone.PERIMETER,
                            stage=KillChainStage.INITIAL_ACCESS,
                            host=host,
                            timestamp=first_p["ts"],
                            relevance=0.83,
                            outcome="blocked",
                            attempt_count=len(plist),
                            badges=[f"x{len(plist)}", "T1595.003", "NO_EXECUTION"],
                            ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "ffuf fuzz"),
                            evidence=[
                                EvidenceRef(source=p["file"], line_start=p["line"], line_end=p["line"], sha256=p.get("sha256") or web_sha, snippet=p["body"][:240], raw_line=p["body"])
                                for p in plist[:4]
                            ],
                            ai_rationale=f"External IP {pip} sent {len(plist)} suspicious web probe(s) (all returned 4xx/error; no backend execution or compromise established).",
                            remediation=f"Monitor or rate-limit {pip}; verify 4xx/403 controls remain enforced.",
                        )
                    )
                    add_node(
                        GraphNode(
                            id=probe_id,
                            label=f"{len(plist)} Web Probes",
                            subtitle=f"Blocked/Failed Recon ({plist[0]['uri'][:24]}...)",
                            node_type=NodeType.WEB_ENDPOINT,
                            trust_zone=TrustZone.WORKLOAD,
                            stage=KillChainStage.INITIAL_ACCESS,
                            host=host,
                            timestamp=first_p["ts"],
                            relevance=0.81,
                            outcome="blocked",
                            attempt_count=len(plist),
                            is_grouped_attempts=True,
                            badges=[f"x{len(plist)}", "T1595.003", "NO_EXECUTION"],
                            ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "ffuf fuzz"),
                            evidence=[
                                EvidenceRef(source=p["file"], line_start=p["line"], line_end=p["line"], sha256=p.get("sha256") or web_sha, snippet=p["body"][:240], raw_line=p["body"])
                                for p in plist[:5]
                            ],
                            ai_rationale=f"Grouped {len(plist)} suspicious web/error probes from {pip}; requests failed with 400/403/404 and do not establish host compromise.",
                            remediation=f"Review targeted paths and rate-limit {pip} if scanning persists.",
                        )
                    )
                    add_edge(ext_id, probe_id, f"PROBED_{len(plist)}x", f"{first_p['file']}:{first_p['line']}", True, first_p["ts"], confidence="direct", correlation_basis="client_ip")
                else:
                    for p in plist:
                        raw_noise_hits += 1
                        if len(noise_samples) < 5:
                            noise_samples.append(EvidenceRef(source=p["file"], line_start=p["line"], line_end=p["line"], sha256=web_sha, snippet=p["body"][:140]))

        # Emit Initial Access successful hits + preceding grouped attacker probes
        for ev in successful_web_hits:
            ip = ev["ip"]
            ext_id = f"ip:{ip}"
            xff_m = re.search(r'(?:xff=|X-Forwarded-For:\s*)"?(\d{1,3}(?:\.\d{1,3}){3})"?', ev["body"], re.IGNORECASE)
            xff_ip = xff_m.group(1) if xff_m and xff_m.group(1) != ip else ""
            ext_badges = ["T1190", "A01"] + ([f"XFF:{xff_ip}"] if xff_ip else [])
            add_node(
                GraphNode(
                    id=ext_id,
                    label=ip,
                    subtitle=f"External Attacker (XFF {xff_ip})" if xff_ip else "External Attacker",
                    node_type=NodeType.EXTERNAL_IP,
                    trust_zone=TrustZone.PERIMETER,
                    stage=KillChainStage.INITIAL_ACCESS,
                    host=host,
                    timestamp=ev["ts"],
                    relevance=0.97,
                    badges=ext_badges,
                    ttp=map_ttp(KillChainStage.INITIAL_ACCESS),
                    evidence=[EvidenceRef(source=ev["file"], line_start=ev["line"], line_end=ev["line"], sha256=_lookup_manifest_sha(manifest, host, "web", ev["file"]) or web_sha, snippet=ev["body"][:260], raw_line=ev["body"])],
                    ai_rationale=(
                        f"Inbound exploit origin {ip} (forwarded client header XFF={xff_ip}) hitting {ev['uri'].split('?')[0]}."
                        if xff_ip
                        else f"Inbound exploit origin {ip} targeting {ev['uri'].split('?')[0]}."
                    ),
                    remediation=f"Block {ip}" + (f" and {xff_ip}" if xff_ip else "") + f" at ingress firewall and patch endpoint {ev['uri'].split('?')[0]}.",
                )
            )
            web_entry_node_id = f"web:{host}:nginx"
            add_node(
                GraphNode(
                    id=web_entry_node_id,
                    label=f"web ({host.split('.')[0]})",
                    subtitle=f"{ev['method']} {ev['uri'].split('?')[0][:22]}",
                    node_type=NodeType.WEB_ENDPOINT,
                    trust_zone=TrustZone.WORKLOAD,
                    stage=KillChainStage.INITIAL_ACCESS,
                    host=host,
                    timestamp=ev["ts"],
                    relevance=0.96,
                    badges=["uid:33", "SI-4"],
                    ttp=map_ttp(KillChainStage.INITIAL_ACCESS),
                    evidence=[EvidenceRef(source=ev["file"], line_start=ev["line"], line_end=ev["line"], sha256=_lookup_manifest_sha(manifest, host, "web", ev["file"]) or web_sha, snippet=ev["body"][:260], raw_line=ev["body"])],
                    remediation="Isolate web worker, rotate upload directory permissions, and enforce WAF rules.",
                )
            )
            ip_probes = probes_by_ip.get(ip, [])
            if len(ip_probes) >= 2:
                probe_id = f"probes:{host}:{ip}"
                first_probe = ip_probes[0]
                probe_blob = " ".join(p["body"] for p in ip_probes[:20])
                is_fuzz_burst = bool(SCANNER_TOOL_RE.search(probe_blob)) or (
                    not SQLI_URI_RE.search(probe_blob) and ("/wp-" in probe_blob.lower() or "/.env" in probe_blob.lower() or "/.git" in probe_blob.lower())
                )
                add_node(
                    GraphNode(
                        id=probe_id,
                        label=f"{len(ip_probes)} Web Probes",
                        subtitle=f"Dir/Plugin Fuzzing from {ip}" if is_fuzz_burst else f"Failed SQLi/LFI from {ip}",
                        node_type=NodeType.EXTERNAL_IP,
                        trust_zone=TrustZone.PERIMETER,
                        stage=KillChainStage.INITIAL_ACCESS,
                        host=host,
                        timestamp=first_probe["ts"],
                        relevance=0.84,
                        attempt_count=len(ip_probes),
                        is_grouped_attempts=True,
                        badges=[f"x{len(ip_probes)}", "T1595.003" if is_fuzz_burst else "T1190"],
                        ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "ffuf fuzz" if is_fuzz_burst else ""),
                        evidence=[
                            EvidenceRef(
                                source=p["file"],
                                line_start=p["line"],
                                line_end=p["line"],
                                sha256=web_sha,
                                snippet=p["body"][:180],
                            )
                            for p in ip_probes[:4]
                        ],
                        ai_rationale=(
                            f"Grouped {len(ip_probes)} automated directory/plugin fuzzing probes from {ip} preceding plugin exploit hit."
                            if is_fuzz_burst
                            else f"Grouped {len(ip_probes)} failed recon/exploit probes from attacker IP {ip} preceding successful hit."
                        ),
                        remediation=f"Enable rate limiting / fail2ban on repeated 4xx/500 exploit signatures from {ip}.",
                    )
                )
                add_edge(ext_id, probe_id, f"PROBED_{len(ip_probes)}x", f"{first_probe['file']}:{first_probe['line']}", True, first_probe["ts"])
                hit_lbl = (
                    f"SQLI_OUTFILE:{ev['status']}"
                    if ("outfile" in ev["uri"].lower() or "dumpfile" in ev["uri"].lower())
                    else (f"HIT_SQLI:{ev['status']}" if SQLI_URI_RE.search(ev["uri"]) else f"HIT_RCE:{ev['status']}")
                )
                add_edge(probe_id, web_entry_node_id, hit_lbl, f"{ev['file']}:{ev['line']}", True, ev["ts"])
            else:
                hit_lbl = (
                    f"SQLI_OUTFILE:{ev['status']}"
                    if ("outfile" in ev["uri"].lower() or "dumpfile" in ev["uri"].lower())
                    else (f"HIT_SQLI:{ev['status']}" if SQLI_URI_RE.search(ev["uri"]) else f"HIT_RCE:{ev['status']}")
                )
                add_edge(ext_id, web_entry_node_id, hit_lbl, f"{ev['file']}:{ev['line']}", True, ev["ts"])

        if noise_samples:
            add_node(
                GraphNode(
                    id=f"noise:{host}:404",
                    label=f"{raw_noise_hits} bot probes",
                    subtitle="Unrelated 404 scanner noise",
                    node_type=NodeType.WEB_ENDPOINT,
                    trust_zone=TrustZone.WORKLOAD,
                    stage=KillChainStage.BENIGN_NOISE,
                    host=host,
                    relevance=0.18,
                    attempt_count=raw_noise_hits,
                    is_noise=True,
                    evidence=noise_samples,
                )
            )

        # Precompute EDR upload/download context before evaluating WAF & Firewall telemetry
        edr_download_ips: set[str] = set()
        upload_dst_ips: set[str] = set()
        forwarder_ips: set[str] = set()
        _ip_scan_re = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
        has_upload_proof = False
        for _, _, pobj, _, _ in sysmon_data["procs"]:
            pcmd_low = str(pobj.get("CommandLine", "")).lower()
            pbin = _bin_name(str(pobj.get("Image", "")))
            if pbin in ("mysqldump", "pg_dump", "split", "scp", "sftp", "rsync") or any(fl in pcmd_low for fl in ("-x post", "--data", " -d ", " -f ", " -t ", "--upload")):
                has_upload_proof = True
                upload_dst_ips.update(_ip_scan_re.findall(pcmd_low))
            elif pbin in ("socat", "chisel", "gost", "ngrok"):
                forwarder_ips.update(_ip_scan_re.findall(pcmd_low))
            elif pbin in ("curl", "wget") and (" -o " in pcmd_low or "--output" in pcmd_low or "| sh" in pcmd_low or "| bash" in pcmd_low):
                for dl_ip in re.findall(r"https?://(\d{1,3}(?:\.\d{1,3}){3})\b", pcmd_low):
                    edr_download_ips.add(dl_ip)

        if has_upload_proof:
            upload_dst_ips |= forwarder_ips

        # Correlate WAF events (Cloudflare, AWS WAF, ModSecurity): cluster blocks vs alert on detect/bypass hits
        waf_blocks_by_ip: Dict[str, List[Dict[str, str]]] = {}
        waf_bypasses: List[Dict[str, str]] = []
        waf_file = "waf.log"
        for idx, raw in enumerate(sections.get("WAF", "").splitlines(), start=1):
            if raw.startswith("FILE:"):
                waf_file = raw.split("FILE:", 1)[1].strip() or waf_file
                continue
            line_no, body = _extract_line_num(raw, idx)
            parts = body.split("|", 11)
            if len(parts) < 9:
                continue
            w_rec = {
                "line": str(line_no),
                "ts": normalize_timestamp(parts[0], collected_at),
                "vendor": parts[1],
                "action": parts[2].upper(),
                "rule_id": parts[3],
                "ip": parts[4],
                "method": parts[5],
                "vhost": parts[6],
                "uri": parts[7],
                "status": parts[8],
                "msg": parts[10] if len(parts) > 10 else parts[3],
                "raw": parts[11] if len(parts) > 11 else body[:320],
            }
            has_waf_rule = w_rec["rule_id"] not in ("", "-", "none", "allow")
            if w_rec["action"] in ("BLOCK", "DENY", "CHALLENGE", "JS_CHALLENGE", "MANAGED_CHALLENGE", "DROP"):
                waf_blocks_by_ip.setdefault(w_rec["ip"], []).append(w_rec)
            elif w_rec["status"] in ("200", "201", "500") and (
                SUSPICIOUS_URI_RE.search(w_rec["uri"])
                or (w_rec["action"] in ("DETECT", "MONITOR", "AUDIT", "BYPASS", "PASSTHROUGH", "LOG", "ALLOW", "COUNT") and has_waf_rule)
                or any(k in w_rec["rule_id"].lower() or k in w_rec["msg"].lower() for k in ("sqli", "rce", "942", "932", "930", "exec", "exploit", "command", "inject", "xss", "lfi", "traversal"))
            ):
                waf_bypasses.append(w_rec)

        waf_sha_resolved = _lookup_manifest_sha(manifest, host, "waf", waf_file) or waf_sha
        for wb in waf_bypasses[:4]:
            bip = wb["ip"]
            if bip:
                anchor_ips.add(bip)
            attack_family = _crs_attack_family(wb["rule_id"], wb["msg"], wb["uri"])
            is_true_bypass = wb["action"] in ("BYPASS", "PASSTHROUGH", "ALLOW")
            waf_badge = "WAF_BYPASS" if is_true_bypass else "WAF_DETECT"
            had_prior_block = any(
                b["uri"] == wb["uri"] and b["rule_id"] == wb["rule_id"] and b["status"] == "403" and b["ts"] <= wb["ts"]
                for b in waf_blocks_by_ip.get(bip, [])
            )
            policy_note = (
                f" Observed disposition discrepancy: rule {wb['rule_id']} produced BLOCK (HTTP 403) and then {wb['action']} (HTTP {wb['status']}) on the same URI. "
                "No configuration, rule-version, or policy-reload evidence is in scope, so a rule mode change is NOT established "
                "(other explanations: different sub-condition, anomaly-score threshold, multi-instance drift)."
                if had_prior_block
                else ""
            )
            if bip:
                ext_ip_nid = f"ip:{bip}"
                if ext_ip_nid not in nodes:
                    add_node(
                        GraphNode(
                            id=ext_ip_nid,
                            label=bip,
                            subtitle=f"{'WAF Bypass' if is_true_bypass else 'WAF Detected'} ({wb['vendor']})",
                            node_type=NodeType.EXTERNAL_IP,
                            trust_zone=TrustZone.PERIMETER,
                            stage=KillChainStage.INITIAL_ACCESS,
                            host=host,
                            timestamp=wb["ts"],
                            relevance=0.97,
                            badges=[waf_badge, wb["rule_id"][:14]],
                            ttp=map_ttp(KillChainStage.INITIAL_ACCESS, f"waf_detect {attack_family} {wb['rule_id']}"),
                            evidence=[EvidenceRef(source=waf_file, line_start=int(wb["line"]), line_end=int(wb["line"]), sha256=waf_sha_resolved, snippet=wb["raw"][:260], raw_line=wb["raw"])],
                            ai_rationale=f"{attack_family} request from {bip} matched {wb['vendor']} rule {wb['rule_id']} ({wb['action']}, HTTP {wb['status']}).",
                            remediation=f"Switch {wb['vendor']} rule {wb['rule_id']} from {wb['action']} to blocking mode and inspect requests from {bip}.",
                        )
                    )
                else:
                    existing_ip = nodes[ext_ip_nid]
                    for bdg in (waf_badge, wb["rule_id"][:14]):
                        if bdg and bdg not in existing_ip.badges:
                            existing_ip.badges.append(bdg)
                    existing_ip.evidence.append(
                        EvidenceRef(source=waf_file, line_start=int(wb["line"]), line_end=int(wb["line"]), sha256=waf_sha_resolved, snippet=wb["raw"][:260], raw_line=wb["raw"])
                    )
            waf_nid = f"wafbypass:{host}:{wb['line']}"
            add_node(
                GraphNode(
                    id=waf_nid,
                    label=f"WAF {wb['action']} ({wb['rule_id'][:14]})",
                    subtitle=f"{attack_family}: {wb['method']} {wb['uri'][:24]}",
                    node_type=NodeType.WEB_ENDPOINT,
                    trust_zone=TrustZone.PERIMETER,
                    stage=KillChainStage.INITIAL_ACCESS,
                    host=host,
                    timestamp=wb["ts"],
                    relevance=0.96,
                    outcome="permitted_to_backend" if wb["status"] in ("200", "201", "500") else "observed",
                    epistemic_status="unverified",
                    epistemic_notes=["waf_action_is_not_execution_proof", "no_request_id_or_request_body", "http_status_is_not_exploit_success"],
                    badges=[waf_badge, "T1190"],
                    ttp=map_ttp(KillChainStage.INITIAL_ACCESS, f"waf_detect {attack_family} {wb['rule_id']}"),
                    evidence=[EvidenceRef(source=waf_file, line_start=int(wb["line"]), line_end=int(wb["line"]), sha256=waf_sha_resolved, snippet=wb["raw"][:260], raw_line=wb["raw"])],
                    ai_rationale=(
                        f"{wb['vendor'].upper()} logged {attack_family} rule {wb['rule_id']} ({wb['msg']}) with action={wb['action']} and HTTP {wb['status']} "
                        f"(forwarded to origin; backend exploit causation requires request-ID or body evidence beyond timestamp correlation).{policy_note}"
                    ),
                    remediation=f"Enforce blocking enforcement on rule {wb['rule_id']} and audit backend handler {wb['uri'].split('?')[0]}.",
                )
            )
            if bip:
                add_edge(f"ip:{bip}", waf_nid, f"WAF_{wb['action']}:{wb['status']}", f"{waf_file}:{wb['line']}", True, wb["ts"], confidence="direct", correlation_basis="client_ip")
            if web_entry_node_id and web_entry_node_id != waf_nid:
                add_edge(waf_nid, web_entry_node_id, "TEMPORAL_MATCH", f"{waf_file}:{wb['line']}", True, wb["ts"], confidence="temporal_correlation", correlation_basis="timestamp+endpoint")
            elif not web_entry_node_id:
                web_entry_node_id = waf_nid

        for wip, blk_list in waf_blocks_by_ip.items():
            if len(blk_list) >= 2 or f"ip:{wip}" in nodes:
                first_b = blk_list[0]
                wb_nid = f"wafblk:{host}:{wip}"
                is_linked_attacker = (f"ip:{wip}" in nodes) or (wip in anchor_ips)
                is_blocked_probe = len(blk_list) >= 2
                is_signal = is_linked_attacker or is_blocked_probe
                if is_blocked_probe and f"ip:{wip}" not in nodes:
                    add_node(
                        GraphNode(
                            id=f"ip:{wip}",
                            label=wip,
                            subtitle=f"Blocked Probe ({first_b['vendor']})",
                            node_type=NodeType.EXTERNAL_IP,
                            trust_zone=TrustZone.PERIMETER,
                            stage=KillChainStage.INITIAL_ACCESS,
                            host=host,
                            timestamp=first_b["ts"],
                            relevance=0.82,
                            outcome="blocked",
                            attempt_count=len(blk_list),
                            badges=[f"x{len(blk_list)}", "WAF_BLOCK", "NO_EXECUTION"],
                            ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "blocked"),
                            evidence=[EvidenceRef(source=waf_file, line_start=int(b["line"]), line_end=int(b["line"]), sha256=waf_sha_resolved, snippet=b["raw"][:260], raw_line=b["raw"]) for b in blk_list[:3]],
                            ai_rationale=f"External IP {wip} triggered {len(blk_list)} blocked WAF rule hit(s); all requests returned HTTP 403 BLOCK with no backend execution observed.",
                            remediation=f"Monitor or rate-limit {wip}; WAF enforcement blocked the observed requests.",
                        )
                    )
                add_node(
                    GraphNode(
                        id=wb_nid,
                        label=f"{len(blk_list)} WAF Block(s)",
                        subtitle=f"{first_b['vendor']} ({first_b['rule_id'][:18]})",
                        node_type=NodeType.WEB_ENDPOINT,
                        trust_zone=TrustZone.PERIMETER,
                        stage=KillChainStage.INITIAL_ACCESS if is_signal else KillChainStage.BENIGN_NOISE,
                        host=host,
                        timestamp=first_b["ts"],
                        relevance=0.84 if is_signal else 0.22,
                        outcome="blocked",
                        attempt_count=len(blk_list),
                        is_grouped_attempts=True,
                        is_noise=not is_signal,
                        badges=[f"x{len(blk_list)}", "WAF_BLOCK", "SC-7"],
                        ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "blocked") if is_signal else map_ttp(KillChainStage.BENIGN_NOISE),
                        evidence=[EvidenceRef(source=waf_file, line_start=int(b["line"]), line_end=int(b["line"]), sha256=waf_sha_resolved, snippet=b["raw"][:260], raw_line=b["raw"]) for b in blk_list[:3]],
                        ai_rationale=f"Grouped {len(blk_list)} blocked WAF request(s) from {wip} via {first_b['vendor']} ({first_b['rule_id']}); enforcement action BLOCK prevented execution on this request.",
                        remediation=f"Maintain WAF/edge blocking against {wip}.",
                    )
                )
                if f"ip:{wip}" in nodes:
                    add_edge(f"ip:{wip}", wb_nid, f"WAF_BLOCKED_{len(blk_list)}x", f"{waf_file}:{first_b['line']}", True, first_b["ts"], confidence="direct", correlation_basis="client_ip")
                if not is_linked_attacker:
                    raw_noise_hits += len(blk_list)

        # Correlate Firewall & Flow events (UFW/iptables, FortiGate, PAN-OS, pfSense, VPC Flow)
        fw_drops_by_src: Dict[str, List[Dict[str, str]]] = {}
        fw_egress_allows: Dict[str, List[Dict[str, str]]] = {}
        fw_blocked_egress: Dict[str, List[Dict[str, str]]] = {}
        fw_threats: List[Dict[str, str]] = []
        fw_file = "firewall.log"
        for idx, raw in enumerate(sections.get("FIREWALL", "").splitlines(), start=1):
            if raw.startswith("FILE:"):
                fw_file = raw.split("FILE:", 1)[1].strip() or fw_file
                continue
            line_no, body = _extract_line_num(raw, idx)
            parts = body.split("|", 10)
            if len(parts) < 9:
                continue
            frec = {
                "line": str(line_no),
                "ts": normalize_timestamp(parts[0], collected_at),
                "vendor": parts[1],
                "action": parts[2].upper(),
                "src": parts[3],
                "spt": parts[4],
                "dst": parts[5],
                "dpt": parts[6],
                "proto": parts[7],
                "fw_host": parts[8],
                "rule": parts[9] if len(parts) > 9 else "",
                "raw": parts[10] if len(parts) > 10 else body[:320],
            }
            is_allow = any(k in frec["action"] for k in ("ACCEPT", "ALLOW", "PERMIT", "PASS"))
            is_deny = any(k in frec["action"] for k in ("BLOCK", "DENY", "DROP", "REJECT", "RESET"))
            if "THREAT" in frec["rule"].upper() or "IPS" in frec["rule"].upper() or "ATTACK" in frec["rule"].upper():
                fw_threats.append(frec)
            elif is_allow and _is_internal_ip(frec["src"]) and frec["dst"] and not _is_internal_ip(frec["dst"]):
                if frec["dpt"] not in ("80", "443", "53", "123") or frec["dst"] in anchor_ips or frec["dst"] in edr_download_ips:
                    fw_egress_allows.setdefault(frec["dst"], []).append(frec)
            elif is_deny and _is_internal_ip(frec["src"]) and frec["dst"] and not _is_internal_ip(frec["dst"]):
                if frec["dpt"] in ("4444", "1337", "31337", "5555", "6666", "8080", "8443", "9001") or "EGRESS" in frec["rule"].upper():
                    fw_blocked_egress.setdefault(frec["dst"], []).append(frec)
            elif is_deny and frec["src"] and not _is_internal_ip(frec["src"]):
                fw_drops_by_src.setdefault(frec["src"], []).append(frec)

        fw_sha_resolved = _lookup_manifest_sha(manifest, host, "firewall", fw_file) or fw_sha
        for ft in fw_threats[:5]:
            ft_nid = f"fwthreat:{host}:{ft['line']}"
            add_node(
                GraphNode(
                    id=ft_nid,
                    label=f"FW IPS Alert ({ft['rule'][:18]})",
                    subtitle=f"{ft['src']} -> {ft['dst']}:{ft['dpt']}",
                    node_type=NodeType.EXTERNAL_IP,
                    trust_zone=TrustZone.PERIMETER,
                    stage=KillChainStage.INITIAL_ACCESS,
                    host=host,
                    timestamp=ft["ts"],
                    relevance=0.89,
                    outcome="blocked" if "DENY" in ft["action"] or "BLOCK" in ft["action"] else "observed",
                    badges=["FW_IPS", "T1190", "SC-7"],
                    ttp=map_ttp(KillChainStage.INITIAL_ACCESS, f"threat {ft['rule']}"),
                    evidence=[EvidenceRef(source=fw_file, line_start=int(ft["line"]), line_end=int(ft["line"]), sha256=fw_sha_resolved, snippet=ft["raw"][:260], raw_line=ft["raw"])],
                    ai_rationale=f"Firewall IPS rule {ft['rule']} triggered action={ft['action']} for {ft['src']} -> {ft['dst']}:{ft['dpt']}.",
                    remediation=f"Review IPS alert signature {ft['rule']} and block {ft['src']}.",
                )
            )
            if f"ip:{ft['src']}" in nodes:
                add_edge(f"ip:{ft['src']}", ft_nid, f"FW_{ft['action']}", f"{fw_file}:{ft['line']}", True, ft["ts"], confidence="direct", correlation_basis="src_ip")

        for src_ip, dlist in fw_drops_by_src.items():
            ports = sorted({x["dpt"] for x in dlist if x["dpt"] and x["dpt"] != "0"})
            is_portscan = len(ports) >= 3 or len(dlist) >= 5
            is_linked = (f"ip:{src_ip}" in nodes) or (src_ip in anchor_ips)
            if is_portscan or is_linked:
                first_fw = dlist[0]
                if is_portscan:
                    scan_nid = f"fwscan:{host}:{src_ip}"
                    is_rel = is_linked or len(ports) >= 3
                    add_node(
                        GraphNode(
                            id=scan_nid,
                            label=f"FW Port Scan ({len(dlist)}x)",
                            subtitle=f"{first_fw['vendor']}: {', '.join(f':{p}' for p in ports[:4])}",
                            node_type=NodeType.EXTERNAL_IP,
                            trust_zone=TrustZone.PERIMETER,
                            stage=KillChainStage.INITIAL_ACCESS if is_rel else KillChainStage.BENIGN_NOISE,
                            host=host,
                            timestamp=first_fw["ts"],
                            relevance=0.86 if is_rel else 0.20,
                            outcome="blocked",
                            attempt_count=len(dlist),
                            is_grouped_attempts=True,
                            is_noise=not is_rel,
                            badges=[f"x{len(dlist)}", "T1046", "SC-7"],
                            ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "portscan") if is_rel else map_ttp(KillChainStage.BENIGN_NOISE),
                            evidence=[EvidenceRef(source=fw_file, line_start=int(x["line"]), line_end=int(x["line"]), sha256=fw_sha_resolved, snippet=x["raw"][:260], raw_line=x["raw"]) for x in dlist[:3]],
                            ai_rationale=f"Firewall ({first_fw['vendor']}) blocked {len(dlist)} inbound probes from {src_ip} across {len(ports)} port(s): {', '.join(ports[:6])}.",
                            remediation=f"Block scanning origin {src_ip} at perimeter firewall.",
                        )
                    )
                else:
                    scan_nid = f"fwblk_in:{host}:{src_ip}"
                    is_rel = True
                    ports_lbl = ", ".join(f":{p}" for p in ports[:4]) or ":tcp"
                    add_node(
                        GraphNode(
                            id=scan_nid,
                            label=f"Blocked Inbound ({ports_lbl})",
                            subtitle=f"{first_fw['vendor']} DENY ({len(dlist)}x)",
                            node_type=NodeType.EXTERNAL_IP,
                            trust_zone=TrustZone.PERIMETER,
                            stage=KillChainStage.INITIAL_ACCESS,
                            host=host,
                            timestamp=first_fw["ts"],
                            relevance=0.82,
                            outcome="blocked",
                            attempt_count=len(dlist),
                            is_grouped_attempts=len(dlist) > 1,
                            badges=[f"x{len(dlist)}", "FW_DENY", "SC-7"],
                            ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "blocked"),
                            evidence=[EvidenceRef(source=fw_file, line_start=int(x["line"]), line_end=int(x["line"]), sha256=fw_sha_resolved, snippet=x["raw"][:260], raw_line=x["raw"]) for x in dlist[:3]],
                            ai_rationale=f"Firewall ({first_fw['vendor']}) denied {len(dlist)} inbound connection(s) from {src_ip} to {ports_lbl}; below port-scan threshold ({len(ports)} port, {len(dlist)} event).",
                            remediation=f"Maintain perimeter block on {src_ip} for {ports_lbl}.",
                        )
                    )
                if f"ip:{src_ip}" in nodes:
                    edge_lbl = f"FW_SCAN_{len(dlist)}x" if is_portscan else f"FW_DENY_{len(dlist)}x"
                    add_edge(f"ip:{src_ip}", scan_nid, edge_lbl, f"{fw_file}:{first_fw['line']}", True, first_fw["ts"], confidence="direct", correlation_basis="src_ip")
                elif is_portscan and is_rel and web_entry_node_id:
                    add_edge(scan_nid, web_entry_node_id, "RECON_PRE_BREACH", f"{fw_file}:{first_fw['line']}", True, first_fw["ts"], confidence="temporal_correlation", correlation_basis="src_ip+window")
                if not is_rel:
                    raw_noise_hits += len(dlist)

        for dst_ip, elist in fw_egress_allows.items():
            ports = sorted({x["dpt"] for x in elist if x["dpt"] and x["dpt"] != "0"})
            ports_lbl = ",".join(f":{p}" for p in ports[:3]) or ":tcp"
            first_e = elist[0]
            if dst_ip in edr_download_ips:
                dl_nid = f"ingress_dl:{host}:{dst_ip}"
                add_node(
                    GraphNode(
                        id=dl_nid,
                        label=dst_ip,
                        subtitle=f"Payload Fetch Origin ({ports_lbl})",
                        node_type=NodeType.EXTERNAL_IP,
                        trust_zone=TrustZone.PERIMETER,
                        stage=KillChainStage.POST_EXPLOIT,
                        host=host,
                        timestamp=first_e["ts"],
                        relevance=0.92,
                        outcome="observed_download",
                        badges=["FW_EGRESS", "T1105", "PAYLOAD_ORIGIN"],
                        ttp=map_ttp(KillChainStage.POST_EXPLOIT, "download t1105"),
                        evidence=[EvidenceRef(source=fw_file, line_start=int(x["line"]), line_end=int(x["line"]), sha256=fw_sha_resolved, snippet=x["raw"][:260], raw_line=x["raw"]) for x in elist[:3]],
                        ai_rationale=f"Firewall ({first_e['vendor']}) permitted outbound TCP flow {first_e['src']} -> {dst_ip} ({ports_lbl}); paired EDR command shows ingress payload fetch (-o), not exfiltration.",
                        remediation=f"Block payload hosting origin {dst_ip} ({ports_lbl}) at egress firewall and quarantine downloaded artifacts.",
                    )
                )
            elif dst_ip in upload_dst_ips:
                fw_exfil_id = f"exfil:{host}:{dst_ip}"
                if fw_exfil_id not in nodes:
                    add_node(
                        GraphNode(
                            id=fw_exfil_id,
                            label=dst_ip,
                            subtitle=f"{first_e['vendor']} {first_e['action']} ({ports_lbl} exfil)",
                            node_type=NodeType.EXTERNAL_IP,
                            trust_zone=TrustZone.IMPACT,
                            stage=KillChainStage.EXFILTRATION,
                            host=host,
                            timestamp=first_e["ts"],
                            relevance=0.95,
                            outcome="allowed_egress",
                            badges=["FW_EGRESS", "T1041", "SC-7"],
                            ttp=map_ttp(KillChainStage.EXFILTRATION, "t1041 exfil"),
                            evidence=[EvidenceRef(source=fw_file, line_start=int(x["line"]), line_end=int(x["line"]), sha256=fw_sha_resolved, snippet=x["raw"][:260], raw_line=x["raw"]) for x in elist[:3]],
                            ai_rationale=f"Firewall ({first_e['vendor']}) permitted outbound session from {first_e['src']} to external IP {dst_ip} on {ports_lbl} alongside host staging/upload indicators.",
                            remediation=f"Block outbound egress to {dst_ip} ({ports_lbl}) at firewall ({first_e['vendor']}) and inspect internal source {first_e['src']}.",
                        )
                    )
                deferred_fw_egress.append((fw_exfil_id, f"FW_EGRESS {ports_lbl}", f"{fw_file}:{first_e['line']}", first_e["ts"]))
            else:
                fw_egr_id = f"egress:{host}:{dst_ip}"
                if fw_egr_id not in nodes:
                    add_node(
                        GraphNode(
                            id=fw_egr_id,
                            label=dst_ip,
                            subtitle=f"{first_e['vendor']} {first_e['action']} ({ports_lbl} outbound)",
                            node_type=NodeType.EXTERNAL_IP,
                            trust_zone=TrustZone.WORKLOAD,
                            stage=KillChainStage.POST_EXPLOIT,
                            host=host,
                            timestamp=first_e["ts"],
                            relevance=0.88,
                            outcome="allowed_egress_unconfirmed_transfer",
                            badges=["FW_EGRESS", "OUTBOUND_CONN", "SC-7"],
                            ttp=map_ttp(KillChainStage.POST_EXPLOIT, "http_c2 c2_domain"),
                            evidence=[EvidenceRef(source=fw_file, line_start=int(x["line"]), line_end=int(x["line"]), sha256=fw_sha_resolved, snippet=x["raw"][:260], raw_line=x["raw"]) for x in elist[:3]],
                            ai_rationale=f"Firewall ({first_e['vendor']}) allowed outbound TCP flow {first_e['src']} -> {dst_ip} on {ports_lbl}; no packet byte volume or upload payload telemetry confirms exfiltration.",
                            remediation=f"Restrict outbound egress to {dst_ip} ({ports_lbl}) and inspect host process/proxy telemetry.",
                        )
                    )
                deferred_fw_egress.append((fw_egr_id, f"OUTBOUND_ALLOW {ports_lbl}", f"{fw_file}:{first_e['line']}", first_e["ts"]))

        for dst_ip, blist in fw_blocked_egress.items():
            ports = sorted({x["dpt"] for x in blist if x["dpt"] and x["dpt"] != "0"})
            ports_lbl = ",".join(f":{p}" for p in ports[:3]) or ":tcp"
            first_be = blist[0]
            fw_blk_id = f"fwblkegress:{host}:{dst_ip}"
            if fw_blk_id not in nodes and f"exfil:{host}:{dst_ip}" not in nodes:
                add_node(
                    GraphNode(
                        id=fw_blk_id,
                        label=dst_ip,
                        subtitle=f"{first_be['vendor']} DENY ({ports_lbl} blocked egress)",
                        node_type=NodeType.EXTERNAL_IP,
                        trust_zone=TrustZone.PERIMETER,
                        stage=KillChainStage.POST_EXPLOIT,
                        host=host,
                        timestamp=first_be["ts"],
                        relevance=0.78,
                        outcome="blocked",
                        badges=["FW_BLOCKED_EGRESS", "DENY", "SC-7"],
                        ttp=map_ttp(KillChainStage.BENIGN_NOISE, "blocked"),
                        evidence=[EvidenceRef(source=fw_file, line_start=int(x["line"]), line_end=int(x["line"]), sha256=fw_sha_resolved, snippet=x["raw"][:260], raw_line=x["raw"]) for x in blist[:3]],
                        ai_rationale=f"Firewall ({first_be['vendor']}) blocked outbound connection attempt from {first_be['src']} to {dst_ip} ({ports_lbl}); no data transfer succeeded on this blocked flow.",
                        remediation=f"Identify the internal process initiating outbound traffic to {dst_ip} ({ports_lbl}) and keep egress block active.",
                    )
                )
                deferred_fw_egress.append((fw_blk_id, f"BLOCKED_EGRESS {ports_lbl}", f"{fw_file}:{first_be['line']}", first_be["ts"]))

        # Webroot / staging newly created or timestomped artifacts (supports mtime|size|path and mtime|ctime|size|path)
        for idx, line in enumerate(sections.get("WEBROOT", "").splitlines(), start=1):
            parts = line.split("|")
            w_ts = ""
            w_cts = ""
            w_path = ""
            if len(parts) == 3:
                w_ts, _, w_path = parts
            elif len(parts) >= 4:
                w_ts, w_cts, _, w_path = parts[0], parts[1], parts[2], "|".join(parts[3:])
            if not w_path:
                continue

            # Detect timestomping (ctime vs mtime divergence > 24h on recent artifacts)
            ts_mtime = _parse_dt(w_ts[:19] + "Z" if "T" in w_ts else w_ts)
            ts_ctime = _parse_dt(w_cts[:19] + "Z" if "T" in w_cts else w_cts) if w_cts else None
            if ts_mtime and ts_ctime and abs((ts_ctime - ts_mtime).total_seconds()) > 86400:
                ts_id = f"timestomp:{host}:{w_path.rsplit('/', 1)[-1]}"
                norm_cts = normalize_timestamp(w_cts[:19] + "Z" if "T" in w_cts else w_cts, collected_at)
                add_node(
                    GraphNode(
                        id=ts_id,
                        label=f"timestomp: {w_path.rsplit('/', 1)[-1]}",
                        subtitle=w_path,
                        node_type=NodeType.ANTI_FORENSIC_EVENT,
                        trust_zone=TrustZone.IMPACT,
                        stage=KillChainStage.COVERING_TRACKS,
                        host=host,
                        timestamp=norm_cts,
                        relevance=0.95,
                        badges=["T1070.006", "TIMESTOMP"],
                        ttp=map_ttp(KillChainStage.COVERING_TRACKS, "timestomp"),
                        evidence=[EvidenceRef(source=w_path, line_start=idx, line_end=idx, sha256=webroot_sha, snippet=f"Timestomp detected: mtime={w_ts[:19]} vs ctime={w_cts[:19]}")],
                        remediation=f"Quarantine timestomped file {w_path} and audit inode history before removal.",
                    )
                )
                if web_entry_node_id:
                    add_edge(web_entry_node_id, ts_id, "TIMESTOMP", w_path, True, norm_cts)

            if any(w_path.lower().endswith(ext) for ext in (".php", ".jsp", ".py", ".sh", ".elf")) or "/dev/shm/" in w_path:
                dropped_file_node_id = f"webfile:{host}:{w_path.rsplit('/', 1)[-1]}"
                norm_wts = normalize_timestamp((w_cts or w_ts)[:19] + "Z" if "T" in (w_cts or w_ts) else (w_cts or w_ts), collected_at)
                add_node(
                    GraphNode(
                        id=dropped_file_node_id,
                        label=w_path.rsplit("/", 1)[-1],
                        subtitle=w_path,
                        node_type=NodeType.FILE_ARTIFACT,
                        trust_zone=TrustZone.WORKLOAD,
                        stage=KillChainStage.POST_EXPLOIT,
                        host=host,
                        timestamp=norm_wts,
                        relevance=0.95,
                        badges=["T1505.003", "WEBSHELL"],
                        ttp=map_ttp(KillChainStage.POST_EXPLOIT),
                        evidence=[EvidenceRef(source=w_path, line_start=1, line_end=1, sha256=webroot_sha, snippet=f"Modified artifact: {w_path}")],
                        remediation=f"Quarantine and inspect unauthorized file {w_path}.",
                    )
                )
                if web_entry_node_id:
                    add_edge(web_entry_node_id, dropped_file_node_id, "DROPPED", w_path, True, norm_wts)

        # Collect Post-Exploit Enumeration & Failed Sudo attempts inside pivot window
        enum_evidence: List[EvidenceRef] = []
        enum_first_ts: Optional[str] = None
        for line_no, body, ts, user in sudo_failures:
            if in_pivot_window(ts):
                if enum_first_ts is None:
                    enum_first_ts = ts
                enum_evidence.append(EvidenceRef(source="/var/log/auth.log", line_start=line_no, line_end=line_no, sha256=auth_sha, snippet=body[:180]))

        cur_hist = "/root/.bash_history"
        hist_antiforensic: List[Tuple[str, int, str]] = []
        hist_suid_drops: List[Tuple[str, int, str, str]] = []
        hist_privesc_cmds: List[Tuple[str, int, str]] = []
        hist_exfil_cmds: List[Tuple[str, int, str]] = []
        exfil_url_targets: Dict[str, Tuple[str, str, str]] = {}
        for idx, raw in enumerate(sections.get("HISTORY", "").splitlines(), start=1):
            if raw.startswith("HIST:"):
                cur_hist = raw.split("HIST:", 1)[1].strip()
                continue
            line_no, body = _extract_line_num(raw, idx)
            if ENUM_CMD_RE.search(body):
                enum_evidence.append(EvidenceRef(source=cur_hist, line_start=line_no, line_end=line_no, sha256=hist_sha, snippet=body[:180]))
            if HIST_PRIVESC_RE.search(body):
                hist_privesc_cmds.append((cur_hist, line_no, body))
            if EXFIL_CMD_RE.search(body):
                hist_exfil_cmds.append((cur_hist, line_no, body))
                for m_ip in re.findall(r"https?://(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?", body):
                    ip_s, port_s = m_ip[0], m_ip[1] or "443"
                    if not _is_internal_ip(ip_s) and ip_s != "127.0.0.1":
                        exfil_url_targets.setdefault(ip_s, (port_s, cur_hist, body[:180]))
            if HISTORY_ANTIFORENSIC_RE.search(body):
                hist_antiforensic.append((cur_hist, line_no, body))
            sm_suid = HISTORY_SUID_RE.search(body)
            if sm_suid:
                hist_suid_drops.append((cur_hist, line_no, body, sm_suid.group("path")))

        # Parse Process & Network sections (defer exfil processes until after PrivEsc/root is emitted)
        proc_text = sections.get("PROC", "")
        net_text = sections.get("NET", "")
        deferred_proc_exfil: List[Tuple[str, int, str, str, str]] = []
        for idx, line in enumerate(proc_text.splitlines(), start=1):
            lower = line.lower()
            is_literal_grep_proc = bool(re.match(r"^\s*\d+\s+\d+\s+\S+\s+\S+\s+(?:\S+\s+)?(?:/\S*/)?(?:grep|egrep|fgrep)\b", lower))
            if PROC_SUSPICIOUS_RE.search(line) and not is_literal_grep_proc:
                pid_match = re.match(r"^\s*(\d+)\s+(\d+)\s+(\S+)", line)
                pid = pid_match.group(1) if pid_match else str(idx)
                time_match = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", line)
                proc_ts = normalize_timestamp(time_match.group(1), collected_at) if time_match else collected_at
                is_curl_upload = any(fl in lower for fl in ("-x post", "--data", " -d ", " -f ", " -t ", "--upload"))
                if EXFIL_CMD_RE.search(line) or ("base64" in lower and "curl" in lower and is_curl_upload):
                    ex_lbl = "chunked base64 exfil" if ("base64" in lower or "split" in lower) else "outbound curl exfil"
                    deferred_proc_exfil.append((pid, idx, line, proc_ts, ex_lbl))
                    for m_ip in re.findall(r"https?://(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?", line):
                        ip_s, port_s = m_ip[0], m_ip[1] or "443"
                        if not _is_internal_ip(ip_s) and ip_s != "127.0.0.1":
                            exfil_url_targets.setdefault(ip_s, (port_s, "ps", line[:180]))
                    continue
                shell_node_id = f"proc:{host}:{pid}"
                lbl = "curl | bash" if ("curl" in lower and ("| bash" in lower or "| sh" in lower)) else (
                    "curl download" if "curl" in lower else (
                        "python revshell" if "python" in lower else (
                            "reverse shell" if "/dev/tcp" in lower or "socat" in lower or "nc " in lower else "suspicious shell"
                        )
                    )
                )
                add_node(
                    GraphNode(
                        id=shell_node_id,
                        label=lbl,
                        subtitle=f"pid {pid}",
                        node_type=NodeType.PROCESS,
                        trust_zone=TrustZone.WORKLOAD,
                        stage=KillChainStage.POST_EXPLOIT,
                        host=host,
                        timestamp=proc_ts,
                        relevance=0.94,
                        badges=["T1059.004" if "python" not in lower else "T1059.006"],
                        ttp=map_ttp(KillChainStage.POST_EXPLOIT),
                        evidence=[EvidenceRef(source="ps", line_start=idx, line_end=idx, sha256=proc_sha, snippet=line[:180])],
                        remediation=f"Terminate suspicious process PID {pid} and inspect /tmp and /dev/shm for dropped payloads.",
                    )
                )
                parent_web = dropped_file_node_id or web_entry_node_id
                if parent_web:
                    add_edge(parent_web, shell_node_id, "SPAWNED", f"proc:pid:{pid}", True, proc_ts)
            elif "logrotate" in lower or "systemd-tmpfiles" in lower:
                raw_noise_hits += 1
                add_node(
                    GraphNode(
                        id=f"noise:{host}:cron",
                        label="logrotate / cron",
                        subtitle="Scheduled baseline task",
                        node_type=NodeType.PROCESS,
                        trust_zone=TrustZone.WORKLOAD,
                        stage=KillChainStage.BENIGN_NOISE,
                        host=host,
                        relevance=0.12,
                        is_noise=True,
                        evidence=[EvidenceRef(source="ps", line_start=idx, line_end=idx, sha256=proc_sha, snippet=line[:140])],
                    )
                )

        if ":4444" in net_text and shell_node_id and shell_node_id in nodes:
            nodes[shell_node_id].subtitle += " (:4444)"

        if enum_evidence:
            enum_node_id = f"enum:{host}"
            add_node(
                GraphNode(
                    id=enum_node_id,
                    label=f"{len(enum_evidence)} Enum / Sudo Fails",
                    subtitle="Post-exploit trial-and-error",
                    node_type=NodeType.PROCESS,
                    trust_zone=TrustZone.WORKLOAD,
                    stage=KillChainStage.POST_EXPLOIT,
                    host=host,
                    timestamp=enum_first_ts or collected_at,
                    relevance=0.87,
                    attempt_count=len(enum_evidence),
                    is_grouped_attempts=True,
                    badges=[f"x{len(enum_evidence)}", "T1082"],
                    ttp=map_ttp(KillChainStage.POST_EXPLOIT),
                    evidence=enum_evidence[:6],
                    ai_rationale=f"Aggregated {len(enum_evidence)} post-exploit enumeration and failed sudo commands inside pivot window.",
                    remediation="Alert on repeated sudo failures from service accounts and restrict shell binaries.",
                )
            )
            parent = shell_node_id or dropped_file_node_id or web_entry_node_id
            if parent:
                add_edge(parent, enum_node_id, f"TRIED_{len(enum_evidence)}x", enum_evidence[0].source, True, enum_first_ts)

        # Emit Sysmon for Linux correlated process tree, file drops, persistence, forwarders & exfiltration
        sysmon_sha = _lookup_manifest_sha(manifest, host, "sysmon") or _lookup_manifest_sha(manifest, host, "auth") or _lookup_manifest_sha(manifest, host, "web")
        sysmon_proc_nodes: Dict[int, str] = {}
        sysmon_proc_meta: Dict[int, Tuple[str, str]] = {}
        sysmon_proc_user: Dict[int, str] = {}
        sysmon_file_meta: Dict[str, Tuple[str, Optional[int]]] = {}
        sysmon_persist_files: List[Tuple[str, int, str, str, str, Optional[int]]] = []
        sysmon_staging_files: List[Tuple[str, int, str, str, str, Optional[int], Optional[int], str]] = []
        sysmon_exec_by_path: List[Tuple[str, str, str, str]] = []
        staging_prefixes: Dict[str, str] = {}
        forwarder_ports: Dict[str, str] = {}

        for src_file, line_no, fobj, fts, raw_fjson in sysmon_data["files"]:
            tf_raw = str(fobj.get("TargetFilename", "")).strip()
            tf = tf_raw.lower()
            fpid = int(fobj.get("ProcessId") or 0) or None
            fppid = int(fobj.get("ParentProcessId") or 0) or None
            fhashes = str(fobj.get("Hashes") or "")
            raw_forig = str(fobj.get("_raw_line") or raw_fjson)
            fsha = _lookup_manifest_sha(manifest, host, "sysmon", src_file) or sysmon_sha
            if tf and tf not in sysmon_file_meta:
                sysmon_file_meta[tf] = (fts, fpid)
            if any(p in tf for p in ("/etc/systemd/", "/etc/pam.d/", "/etc/cron", "/etc/udev/rules.d", "authorized_keys", "ld.so.preload", "systemd/user")):
                sysmon_persist_files.append((src_file, line_no, tf_raw, fts, raw_forig, fpid))
            elif any(w in tf for w in ("/var/www", "/wp-content/")) and tf.endswith((".php", ".jsp", ".py", ".sh", ".elf")) and not dropped_file_node_id:
                short_f = tf_raw.rsplit("/", 1)[-1]
                dropped_file_node_id = f"sysfile:{host}:{short_f}"
                add_node(
                    GraphNode(
                        id=dropped_file_node_id,
                        label=short_f,
                        subtitle=tf_raw[:48],
                        node_type=NodeType.FILE_ARTIFACT,
                        trust_zone=TrustZone.WORKLOAD,
                        stage=KillChainStage.POST_EXPLOIT,
                        host=sysmon_data["computer"] or host,
                        timestamp=fts,
                        relevance=0.96,
                        badges=["T1505.003" if tf.endswith(".php") else "T1105", "DROP"],
                        ttp=map_ttp(KillChainStage.POST_EXPLOIT, "webshell" if tf.endswith(".php") else tf_raw),
                        evidence=[EvidenceRef(source=src_file, line_start=line_no, line_end=line_no, sha256=fsha, snippet=raw_forig[:260], raw_line=raw_forig)],
                        ai_rationale=f"Endpoint FileCreate: web/staging payload written to {tf_raw}.",
                        remediation=f"Quarantine and remove dropped webroot/staging artifact {tf_raw}.",
                    )
                )
                if web_entry_node_id:
                    add_edge(web_entry_node_id, dropped_file_node_id, "DROPPED_FILE", f"{src_file}:{line_no}", True, fts, confidence="temporal_correlation")
            elif any(w in tf for w in ("/tmp/", "/dev/shm/", "/var/tmp/")) and (
                tf.endswith((".php", ".jsp", ".py", ".sh", ".elf", ".bin")) or tf.rsplit("/", 1)[-1].startswith(".")
            ):
                sysmon_staging_files.append((src_file, line_no, tf_raw, fts, raw_forig, fpid, fppid, fhashes))

        sysmon_privesc_src_id: Optional[str] = None
        for src_file, line_no, obj, ts, raw_json in sysmon_data["procs"]:
            pid = int(obj.get("ProcessId") or line_no)
            ppid = int(obj.get("ParentProcessId") or 0)
            img = str(obj.get("Image", ""))
            bname = _bin_name(img) or "proc"
            cmd = str(obj.get("CommandLine", ""))
            low_cmd = cmd.lower()
            user = str(obj.get("User", ""))
            low_user = user.lower()
            pimg = str(obj.get("ParentImage", ""))
            pbname = _bin_name(pimg)
            raw_porig = str(obj.get("_raw_line") or raw_json)
            psha = _lookup_manifest_sha(manifest, host, "sysmon", src_file) or sysmon_sha
            sysmon_proc_meta[pid] = (bname, cmd)
            sysmon_proc_user[pid] = low_user

            is_covering = (
                bname in ("shred", "truncate", "srm")
                or ("truncate" in low_cmd and "/var/log" in low_cmd)
                or (bool(HISTORY_ANTIFORENSIC_RE.search(cmd)) and not any(x in low_cmd for x in ("uname", "id;", "find ", "lsmod")))
            )
            is_forwarder = bname in ("socat", "chisel", "gost", "ngrok") or (
                bname == "ssh" and any(fl in low_cmd for fl in (" -l ", " -d ", " -r "))
            )
            is_lateral = bname == "ssh" and not is_forwarder
            is_upload_cmd = any(fl in low_cmd for fl in ("-x post", "--data", " -d ", " -f ", " -t ", "--upload", "--post"))
            is_download_proc = (not is_covering and not is_forwarder) and (
                bname in ("curl", "wget")
                and (" -o " in low_cmd or "--output" in low_cmd or "| sh" in low_cmd or "| bash" in low_cmd)
                and not is_upload_cmd
            )
            is_exfil_proc = (not is_covering and not is_forwarder and not is_download_proc) and (
                bname in ("mysqldump", "pg_dump", "split", "base64", "scp", "sftp", "rsync")
                or (bname in ("curl", "wget") and (is_upload_cmd or "chunk" in low_cmd))
            )
            is_memfd_or_masq = (
                "memfd:" in img.lower()
                or "(deleted)" in img.lower()
                or bool(re.search(r"^\[(?:kworker|migration|watchdog)", low_cmd))
            )
            is_kernel_exploit = any(k in low_cmd for k in ("cve-", "nf_tables", "userns", "kallsyms"))
            is_uid0_transition = (
                ppid in sysmon_proc_user
                and sysmon_proc_user[ppid] not in ("", "root")
                and low_user == "root"
            )
            is_privesc_bin = (
                not is_covering
                and not is_exfil_proc
                and not is_forwarder
                and not is_download_proc
                and (
                    bname in ("pkexec", "sudo", "su", "getcap", "setcap")
                    or "os.setuid" in low_cmd
                    or "--checkpoint" in low_cmd
                    or is_kernel_exploit
                    or is_memfd_or_masq
                    or is_uid0_transition
                    or (low_user == "root" and bname in ("bash", "sh") and pbname in ("python", "python3", "python3.11", "tar", "pkexec", "sudo", "su"))
                )
            )

            hint_str = "ssh" if is_lateral else (f"download {img} {cmd}" if is_download_proc else f"{img} {cmd}")
            if HISTORY_ANTIFORENSIC_RE.search(cmd):
                hint_str += " histfile"
            if is_memfd_or_masq:
                hint_str += " memfd masquerade"

            is_ctx = bool(obj.get("_context_ancestor"))
            if is_ctx:
                stage = KillChainStage.POST_EXPLOIT
                zone = TrustZone.WORKLOAD
                badges = ["CONTEXT_PARENT", f"user:{user}" if user else "sysmon"]
            elif is_covering:
                stage = KillChainStage.COVERING_TRACKS
                zone = TrustZone.IMPACT
                badges = ["T1070.004", "ANTI_FORENSIC"]
                if "/var/log/" in low_cmd or "wtmp" in low_cmd:
                    badges.append("T1070.002")
            elif is_forwarder:
                stage = KillChainStage.EXFILTRATION
                zone = TrustZone.WORKLOAD
                badges = ["T1090", "FORWARDER", f"user:{user}" if user else "sysmon"]
            elif is_lateral:
                stage = KillChainStage.LATERAL_MOVEMENT
                zone = TrustZone.PRIVILEGE
                badges = ["T1021.004", f"user:{user}" if user else "sysmon"]
            elif is_exfil_proc:
                stage = KillChainStage.EXFILTRATION
                zone = TrustZone.WORKLOAD
                badges = ["T1041" if bname in ("curl", "wget") else ("T1030" if bname == "split" else "T1560"), f"user:{user}" if user else "sysmon"]
            elif is_download_proc:
                stage = KillChainStage.POST_EXPLOIT
                zone = TrustZone.WORKLOAD
                badges = ["T1105", "DOWNLOAD", f"user:{user}" if user else "sysmon"]
            elif is_privesc_bin:
                stage = KillChainStage.PRIVILEGE_ESCALATION
                zone = TrustZone.PRIVILEGE
                badges = ["T1068" if is_kernel_exploit else "T1548", f"user:{user}" if user else "sysmon"]
                if "memfd:" in img.lower():
                    badges.append("T1620")
                if "[kworker" in low_cmd or "[migration" in low_cmd:
                    badges.append("T1036")
            else:
                stage = KillChainStage.POST_EXPLOIT
                zone = TrustZone.WORKLOAD
                if bname in ("chmod", "chown"):
                    badges = ["T1222.002"]
                elif bname in ("whoami", "id"):
                    badges = ["T1033"]
                elif bname in ("sh", "bash", "dash", "zsh", "ash"):
                    badges = ["T1059.004"]
                else:
                    badges = ["EXEC_FROM_TMP" if img.lower().startswith(("/tmp/", "/dev/shm/", "/var/tmp/")) else "PROCESS_EVENT"]
                if user:
                    badges.append(f"user:{user}")
                if HISTORY_ANTIFORENSIC_RE.search(cmd):
                    badges.append("T1070.003")

            node_id = f"sysmon:{host}:pid:{pid}"
            sysmon_proc_nodes[pid] = node_id
            if shell_node_id is None and bname in ("bash", "sh", "dash", "zsh") and low_user != "root":
                shell_node_id = node_id
            if sysmon_privesc_src_id is None and is_privesc_bin and low_user != "root":
                sysmon_privesc_src_id = node_id
            if sysmon_root_proc_id is None and low_user == "root" and (is_privesc_bin or is_uid0_transition):
                sysmon_root_proc_id = node_id

            if is_forwarder:
                pm_port = re.search(r"(?:tcp-listen:|tcp4-listen:|-l\s*(?:[\d.]+:)?)(\d{2,5})", low_cmd)
                if pm_port:
                    forwarder_ports[pm_port.group(1)] = node_id
            for st_m in re.findall(r"((?:/dev/shm|/tmp)/\.[a-zA-Z0-9_.-]+)", cmd):
                pref = st_m.rstrip("*")
                if bname in ("mysqldump", "pg_dump", "split", "tar"):
                    staging_prefixes[pref] = node_id

            add_node(
                GraphNode(
                    id=node_id,
                    label=f"{bname} (pid {pid})",
                    subtitle=(cmd or img)[:44],
                    node_type=NodeType.ANTI_FORENSIC_EVENT if is_covering else NodeType.PROCESS,
                    trust_zone=zone,
                    stage=stage,
                    host=sysmon_data["computer"] or host,
                    timestamp=ts,
                    relevance=0.78 if is_ctx else (0.97 if is_privesc_bin else (0.96 if (is_exfil_proc or is_forwarder) else (0.94 if is_download_proc or bname in ("bash", "sh", "ssh") else 0.90))),
                    is_context_ancestor=is_ctx,
                    badges=badges,
                    ttp=map_ttp(stage, hint_str),
                    evidence=[EvidenceRef(source=src_file, line_start=line_no, line_end=line_no, sha256=psha, snippet=raw_porig[:280], raw_line=raw_porig)],
                    ai_rationale=str(
                        obj.get("annotation")
                        or (
                            f"Endpoint download command ({bname} pid={pid}, ppid={ppid}): {cmd[:110]} (ingress fetch, not exfiltration)."
                            if is_download_proc
                            else f"Endpoint ProcessCreate: {user or 'unknown'} ran {cmd[:95]} (ppid={ppid}, parent={pbname or 'unobserved'})."
                        )
                    ),
                    remediation=f"Inspect PID {pid} ({cmd[:120]}) under {user} and verify parent lineage (PPID {ppid}).",
                )
            )
            if is_ctx:
                nodes[node_id].ai_rationale = f"Observed process-lineage ancestor ({bname} pid {pid}, ppid {ppid}). Retained only to preserve the PID/PPID chain; not itself flagged as suspicious."
                nodes[node_id].epistemic_notes = ["lineage_context_only"]
            if ppid in sysmon_proc_nodes:
                parent_nid = sysmon_proc_nodes[ppid]
                pn_ = nodes.get(parent_nid)
                we_ = nodes.get(web_entry_node_id) if web_entry_node_id else None
                if pn_ is not None and pn_.is_context_ancestor and we_ is not None and we_.timestamp and web_entry_node_id != parent_nid and any(w in pn_.label.lower() for w in _WEB_PARENT_BINS):
                    d_t = _parse_dt(ts)
                    d_w = _parse_dt(we_.timestamp)
                    if d_t and d_w and -5.0 <= (d_t - d_w).total_seconds() <= 30.0:
                        add_edge(web_entry_node_id, parent_nid, "TEMPORAL_MATCH", f"{src_file}:{line_no}", True, ts, confidence="temporal_correlation", correlation_basis="timestamp_proximity_only_no_request_id")
                if parent_nid != node_id:
                    add_edge(parent_nid, node_id, "SPAWNED", f"{src_file}:{line_no}", True, ts, confidence="direct_ppid", correlation_basis=f"pid={pid},ppid={ppid}")
            elif ppid > 1:
                ctx_nid = f"ctx:{host}:ppid:{ppid}"
                if ctx_nid not in nodes:
                    add_node(
                        GraphNode(
                            id=ctx_nid,
                            label=f"{pbname or 'parent worker'} (ppid {ppid})",
                            subtitle="Unobserved parent (telemetry gap)",
                            node_type=NodeType.PROCESS,
                            trust_zone=TrustZone.WORKLOAD,
                            stage=KillChainStage.POST_EXPLOIT,
                            host=sysmon_data["computer"] or host,
                            timestamp=ts,
                            relevance=0.78,
                            is_context_ancestor=True,
                            epistemic_status="inferred",
                            badges=["UNOBSERVED_PPID", f"ppid:{ppid}"],
                            ttp=map_ttp(KillChainStage.BENIGN_NOISE),
                            evidence=[EvidenceRef(source=src_file, line_start=line_no, line_end=line_no, sha256=psha, snippet=f"Inferred parent PPID={ppid} referenced by child PID={pid} ({bname}).", raw_line=raw_porig)],
                            ai_rationale=f"Parent PID {ppid} referenced by child process PID {pid} ({bname}) is missing from endpoint process creation logs; sibling processes under PPID {ppid} are grouped here.",
                            remediation=f"Inspect running parent process {ppid} (e.g. php-fpm/web worker) for arbitrary command execution.",
                        )
                    )
                    anchor_parent = dropped_file_node_id or web_entry_node_id
                    if anchor_parent and anchor_parent != ctx_nid:
                        add_edge(anchor_parent, ctx_nid, "PROBABLE_PARENT", f"{src_file}:{line_no}", True, ts, confidence="temporal_correlation", correlation_basis="timestamp+service_user")
                add_edge(ctx_nid, node_id, "SPAWNED", f"{src_file}:{line_no}", True, ts, confidence="direct_ppid", correlation_basis=f"ppid={ppid}")
            else:
                parent_nid = dropped_file_node_id or web_entry_node_id
                if parent_nid and parent_nid != node_id and not is_ctx:
                    add_edge(parent_nid, node_id, "PROBABLE_SPAWN", f"{src_file}:{line_no}", True, ts, confidence="temporal_correlation")

            if is_exfil_proc:
                for pref, prod_nid in staging_prefixes.items():
                    if prod_nid != node_id and pref in cmd:
                        add_edge(prod_nid, node_id, "STAGED_CHUNK", pref, True, ts)
                fwd_m = re.search(r"(?:127\.0\.0\.1|localhost):(\d{2,5})", low_cmd)
                if fwd_m and fwd_m.group(1) in forwarder_ports:
                    add_edge(node_id, forwarder_ports[fwd_m.group(1)], f"LOCAL_FORWARD :{fwd_m.group(1)}", f"127.0.0.1:{fwd_m.group(1)}", True, ts)
            if "/tmp/" in low_cmd or "/dev/shm/" in low_cmd or "/var/tmp/" in low_cmd or img.lower().startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
                sysmon_exec_by_path.append((node_id, img.lower(), low_cmd, ts))

        # Emit staged /tmp/ and /dev/shm/ payload drops after processes so causal & permission edges stay exact
        for src_file, line_no, tf_raw, fts, raw_forig, fpid, fppid, fhashes in sysmon_staging_files[:6]:
            short_f = tf_raw.rsplit("/", 1)[-1]
            sf_nid = f"sysfile:{host}:{short_f}"
            fsha = _lookup_manifest_sha(manifest, host, "sysmon", src_file) or sysmon_sha
            dl_match = next(
                ((enid, ecmd) for enid, _, ecmd, _ in sysmon_exec_by_path if tf_raw.lower() in ecmd and ("curl" in ecmd or "wget" in ecmd)),
                (None, ""),
            )
            dl_nid = dl_match[0]
            hash_warn = ""
            file_badges = ["T1105", "STAGED_BIN"] if dl_nid else ["TEMP_FILE", "STAGED_FILE"]
            hm = re.search(r"sha256=([0-9a-f]+)", raw_forig, re.IGNORECASE)
            hval = hm.group(1) if hm else (fhashes.strip() if re.fullmatch(r"[0-9a-fA-F]+", fhashes.strip() or "-") else "")
            if hval and len(hval) != 64:
                file_badges.append("INVALID_HASH_LEN")
                hash_warn = f" Warning: logged file hash length is {len(hval)} hex chars (expected 64 for SHA-256)."
            elif not hval:
                file_badges.append("NO_ARTIFACT_HASH")
                hash_warn = " No file-level SHA-256 was recorded in the source event."
            pid_note = ""
            if fpid and dl_nid and f"pid:{fpid}" not in dl_nid:
                pid_note = f" Attribution note: file event PID {fpid} (PPID {fppid or '?'}) differs from downloader process ({dl_nid.rsplit(':', 1)[-1]})."
            add_node(
                GraphNode(
                    id=sf_nid,
                    label=short_f,
                    subtitle=tf_raw[:48],
                    node_type=NodeType.FILE_ARTIFACT,
                    trust_zone=TrustZone.WORKLOAD,
                    stage=KillChainStage.POST_EXPLOIT,
                    host=sysmon_data["computer"] or host,
                    timestamp=fts,
                    relevance=0.95 if dl_nid else 0.86,
                    badges=file_badges,
                    ttp=map_ttp(KillChainStage.POST_EXPLOIT, f"download {tf_raw}" if dl_nid else tf_raw),
                    evidence=[EvidenceRef(source=src_file, line_start=line_no, line_end=line_no, sha256=fsha, snippet=raw_forig[:280], raw_line=raw_forig)],
                    ai_rationale=f"Endpoint FileCreate event (pid={fpid or '?'}, ppid={fppid or '?'}): staged file {tf_raw}.{pid_note}{hash_warn}",
                    remediation=f"Quarantine staged file {tf_raw}, capture full 64-hex SHA-256 on disk, and verify creating PID.",
                )
            )
            if dl_nid and dl_nid != sf_nid:
                add_edge(dl_nid, sf_nid, "DOWNLOADED_TO", f"{src_file}:{line_no}", True, fts, confidence="heuristic_path_match" if pid_note else "direct", correlation_basis="output_path_match")
            if fppid and fppid in sysmon_proc_nodes and sysmon_proc_nodes[fppid] != dl_nid:
                add_edge(sysmon_proc_nodes[fppid], sf_nid, "CHILD_FILE_EVENT", f"{src_file}:{line_no}", True, fts, confidence="direct_ppid", correlation_basis=f"fpid={fpid},ppid={fppid}")
            elif not dl_nid:
                fallback_fnid = (sysmon_proc_nodes.get(fpid) if fpid else None) or shell_node_id or web_entry_node_id
                if fallback_fnid and fallback_fnid != sf_nid:
                    add_edge(fallback_fnid, sf_nid, "DROPPED_FILE", f"{src_file}:{line_no}", True, fts, confidence="temporal_correlation")
            for enid, eimg, ecmd, ets in sysmon_exec_by_path:
                if enid != sf_nid and enid != dl_nid and tf_raw.lower() in f"{eimg} {ecmd}":
                    ebin = _bin_name(eimg)
                    if ebin in ("chmod", "chown", "chattr"):
                        add_edge(sf_nid, enid, "MODIFIED_PERMS", tf_raw, True, ets, confidence="direct", correlation_basis="path_arg")
                    elif tf_raw.lower() in eimg or ebin in ("sh", "bash", "python", "python3", "php") or short_f.lower() == ebin:
                        add_edge(sf_nid, enid, "EXECUTED_PAYLOAD", tf_raw, True, ets, confidence="direct", correlation_basis="image_or_interpreter")

        # Emit Sysmon EventID 11 Persistence Artifacts (systemd, PAM, cron, udev)
        for src_file, line_no, tf_raw, fts, raw_forig, fpid in sysmon_persist_files:
            short_name = tf_raw.rsplit("/", 1)[-1]
            p_nid = f"persist:{host}:{short_name}"
            psha_f = _lookup_manifest_sha(manifest, host, "sysmon", src_file) or sysmon_sha
            add_node(
                GraphNode(
                    id=p_nid,
                    label=short_name,
                    subtitle=tf_raw[:48],
                    node_type=NodeType.PERSISTENCE_UNIT,
                    trust_zone=TrustZone.IMPACT,
                    stage=KillChainStage.PERSISTENCE,
                    host=sysmon_data["computer"] or host,
                    timestamp=fts,
                    relevance=0.95,
                    badges=["T1543.002" if "systemd" in tf_raw.lower() else ("T1556" if "pam" in tf_raw.lower() else ("T1546.017" if "udev" in tf_raw.lower() else "T1053.003")), "SYSMON_EID11"],
                    ttp=map_ttp(KillChainStage.PERSISTENCE, tf_raw),
                    evidence=[EvidenceRef(source=src_file, line_start=line_no, line_end=line_no, sha256=psha_f, snippet=raw_forig[:260], raw_line=raw_forig)],
                    ai_rationale=f"Endpoint FileCreate: persistence artifact written to {tf_raw}.",
                    remediation=f"Inspect and eradicate unauthorized persistence file {tf_raw}.",
                )
            )
            creator_nid = (sysmon_proc_nodes.get(fpid) if fpid else None) or sysmon_root_proc_id or shell_node_id or web_entry_node_id
            if creator_nid and creator_nid != p_nid:
                add_edge(creator_nid, p_nid, "PERSIST_WRITE", f"{src_file}:{line_no}", True, fts)

        # Group Sysmon outbound NetworkConnect events accurately (lateral vs download vs blocked vs exfil)
        sysmon_net_groups: Dict[str, Dict[str, Any]] = {}
        for src_file, line_no, obj, ts, raw_json in sysmon_data["nets"]:
            dst_ip = str(obj.get("DestinationIp", "")).strip()
            if not dst_ip:
                continue
            dst_host = str(obj.get("DestinationHostname", "")).strip()
            dst_port = str(obj.get("DestinationPort", "")).strip()
            pid = int(obj.get("ProcessId") or 0)
            raw_norig = str(obj.get("_raw_line") or raw_json)
            nsha = _lookup_manifest_sha(manifest, host, "sysmon", src_file) or sysmon_sha
            grp = sysmon_net_groups.setdefault(
                dst_ip,
                {
                    "ip": dst_ip,
                    "hostname": dst_host,
                    "ports": [],
                    "ts": ts,
                    "pids": [],
                    "ev": [],
                    "notes": [],
                    "outcomes": [],
                    "img": _bin_name(str(obj.get("Image", ""))),
                },
            )
            if dst_host and not grp["hostname"]:
                grp["hostname"] = dst_host
            if dst_port and dst_port not in grp["ports"]:
                grp["ports"].append(dst_port)
            if pid and pid not in grp["pids"]:
                grp["pids"].append(pid)
            if obj.get("Outcome"):
                grp["outcomes"].append(str(obj["Outcome"]).lower())
            if obj.get("annotation") and str(obj["annotation"]) not in grp["notes"]:
                grp["notes"].append(str(obj["annotation"]))
            if len(grp["ev"]) < 4:
                grp["ev"].append(EvidenceRef(source=src_file, line_start=line_no, line_end=line_no, sha256=nsha, snippet=raw_norig[:260], raw_line=raw_norig))

        sysmon_exfil_node_ids: List[str] = []
        for dst_ip, grp in sysmon_net_groups.items():
            ports_str = ",".join(f":{p}" for p in grp["ports"]) or "tcp"
            hname = grp["hostname"] or dst_ip
            proc_bin = grp["img"]
            proc_cmd = ""
            for gp in grp["pids"]:
                if gp in sysmon_proc_meta:
                    proc_bin, proc_cmd = sysmon_proc_meta[gp]
                    break
            low_pcmd = proc_cmd.lower()
            is_lateral_dst = _is_internal_ip(dst_ip) or proc_bin == "ssh" or "22" in grp["ports"]
            is_net_blocked = any(o in ("deny", "block", "blocked", "drop", "failed", "refused") for o in grp["outcomes"])
            is_dl_conn = (not is_net_blocked and not is_lateral_dst) and (
                dst_ip in edr_download_ips
                or (proc_bin in ("curl", "wget") and (" -o " in low_pcmd or "--output" in low_pcmd or not any(fl in low_pcmd for fl in ("-x post", "--data", " -d ", " -f ", " -t ", "--upload"))))
            )
            is_confirmed_upload = (not is_net_blocked and not is_lateral_dst and not is_dl_conn) and (
                dst_ip in upload_dst_ips or any(fl in low_pcmd for fl in ("-x post", "--data", " -d ", " -f ", " -t ", "--upload"))
            )
            if is_lateral_dst:
                target_id = f"pivot:{host}:{dst_ip}"
                stage_net = KillChainStage.LATERAL_MOVEMENT
                zone_net = TrustZone.PRIVILEGE
                outcome_net = "blocked" if is_net_blocked else "attempted"
                sub_net = f"{hname} ({ports_str} attempt)"
                badges_net = ["T1021.004", "ATTEMPT"]
                ttp_net = map_ttp(KillChainStage.LATERAL_MOVEMENT, "ssh")
                edge_net = f"PIVOT_ATTEMPT {ports_str}"
                rat_net = grp["notes"][0] if grp["notes"] else f"Outbound lateral connection attempt from {host} to internal host {hname} ({dst_ip}) on {ports_str}."
                rem_net = f"Enforce egress firewall segmentation from web tier to {dst_ip} ({hname}) and verify target audit logs."
                rel_net = 0.92
            elif is_net_blocked:
                target_id = f"fwblkegress:{host}:{dst_ip}"
                stage_net = KillChainStage.POST_EXPLOIT
                zone_net = TrustZone.PERIMETER
                outcome_net = "blocked"
                sub_net = f"{hname} ({ports_str} blocked)"
                badges_net = ["BLOCKED_EGRESS", "SC-7"]
                ttp_net = map_ttp(KillChainStage.BENIGN_NOISE, "blocked")
                edge_net = f"BLOCKED_NET {ports_str}"
                rat_net = f"Blocked outbound connection from {proc_bin or 'process'} toward {dst_ip} ({ports_str}); no transfer succeeded."
                rem_net = f"Audit process {proc_bin or 'PID'} initiating blocked connection to {dst_ip}."
                rel_net = 0.78
            elif is_dl_conn:
                target_id = f"ingress_dl:{host}:{dst_ip}"
                stage_net = KillChainStage.POST_EXPLOIT
                zone_net = TrustZone.PERIMETER
                outcome_net = "observed_download"
                sub_net = f"Payload Fetch Origin ({ports_str})"
                badges_net = ["T1105", "PAYLOAD_ORIGIN"]
                ttp_net = map_ttp(KillChainStage.POST_EXPLOIT, f"download {low_pcmd}")
                edge_net = f"INGRESS_FETCH {ports_str}"
                rat_net = f"Outbound download connection via {proc_bin or 'curl'} to {hname} ({dst_ip}:{ports_str}) fetched payload (-o); ingress transfer, not outbound exfiltration."
                rem_net = f"Block payload origin {dst_ip} ({ports_str}) and remove fetched files."
                rel_net = 0.93
            elif is_confirmed_upload:
                target_id = f"exfil:{host}:{dst_ip}"
                sysmon_exfil_node_ids.append(target_id)
                stage_net = KillChainStage.EXFILTRATION
                zone_net = TrustZone.IMPACT
                outcome_net = "allowed_egress"
                sub_net = f"{hname} ({ports_str} exfil sink)"
                badges_net = ["T1041", "EXFIL"]
                ttp_net = map_ttp(KillChainStage.EXFILTRATION, f"t1041 {proc_cmd or proc_bin}")
                edge_net = f"EXFIL_DATA {ports_str}"
                rat_net = grp["notes"][0] if grp["notes"] else f"Outbound upload/exfiltration channel via {proc_bin or 'process'} to external sink {hname} ({dst_ip}) on {ports_str}."
                rem_net = f"Block outbound egress to {dst_ip} ({ports_str}) immediately and rotate exported credentials/secrets."
                rel_net = 0.96
            else:
                target_id = f"egress:{host}:{dst_ip}"
                stage_net = KillChainStage.POST_EXPLOIT
                zone_net = TrustZone.WORKLOAD
                outcome_net = "allowed_egress_unconfirmed_transfer"
                sub_net = f"{hname} ({ports_str} outbound)"
                badges_net = ["OUTBOUND_CONN", "SC-7"]
                ttp_net = map_ttp(KillChainStage.POST_EXPLOIT, "http_c2 c2_domain")
                edge_net = f"OUTBOUND_CONN {ports_str}"
                rat_net = f"Allowed outbound network connection via {proc_bin or 'process'} to {hname} ({dst_ip}:{ports_str}); transfer direction/byte volume unavailable."
                rem_net = f"Restrict egress to {dst_ip} ({ports_str}) and verify payload intent."
                rel_net = 0.88

            add_node(
                GraphNode(
                    id=target_id,
                    label=dst_ip,
                    subtitle=sub_net,
                    node_type=NodeType.EXTERNAL_IP,
                    trust_zone=zone_net,
                    stage=stage_net,
                    host=sysmon_data["computer"] or host,
                    timestamp=grp["ts"],
                    relevance=rel_net,
                    is_crown_jewel=False,
                    outcome=outcome_net,
                    badges=badges_net,
                    ttp=ttp_net,
                    evidence=grp["ev"],
                    ai_rationale=rat_net,
                    remediation=rem_net,
                )
            )
            src_nid = next((sysmon_proc_nodes[p] for p in grp["pids"] if p in sysmon_proc_nodes), None) or shell_node_id
            if src_nid and src_nid != target_id:
                add_edge(src_nid, target_id, edge_net, f"sysmon:{dst_ip}", True, grp["ts"], confidence="direct", correlation_basis="pid+dst_ip")
            if hname and hname != dst_ip and any(c.isalpha() for c in hname):
                dom_id = f"domain:{host}:{hname}"
                add_node(
                    GraphNode(
                        id=dom_id,
                        label=hname,
                        subtitle=f"External Domain -> {dst_ip} ({ports_str})",
                        node_type=NodeType.EXTERNAL_IP,
                        trust_zone=zone_net,
                        stage=stage_net,
                        host=sysmon_data["computer"] or host,
                        timestamp=grp["ts"],
                        relevance=min(0.95, rel_net),
                        badges=["C2_DOMAIN", "T1071"],
                        ttp=map_ttp(stage_net, "c2_domain"),
                        evidence=grp["ev"][:1],
                        ai_rationale=f"External hostname {hname} connected via {dst_ip} ({ports_str}).",
                        remediation=f"Sinkhole/block DNS resolution for {hname} and block {dst_ip}.",
                    )
                )
                add_edge(target_id, dom_id, "DNS_C2", hname, True, grp["ts"])
            for _, _, pobj, pts, _ in sysmon_data["procs"]:
                ppid_val = int(pobj.get("ProcessId") or 0)
                pnid = sysmon_proc_nodes.get(ppid_val)
                pcmd = str(pobj.get("CommandLine", ""))
                if pnid and pnid != src_nid and ((hname and hname in pcmd) or (dst_ip in pcmd)):
                    has_fwd = bool(re.search(r"(?:127\.0\.0\.1|localhost):\d+", pcmd.lower()))
                    if not has_fwd:
                        edge_lbl = "SSH_PIVOT_ATTEMPT" if _bin_name(str(pobj.get("Image", ""))) == "ssh" else ("EXFIL_UPLOAD" if is_confirmed_upload else ("INGRESS_FETCH" if is_dl_conn else "OUTBOUND_CONN"))
                        add_edge(pnid, target_id, edge_lbl, f"sysmon:{dst_ip}", True, pts)

        if sysmon_data["noise_count"] > 0:
            raw_noise_hits += sysmon_data["noise_count"]
            add_node(
                GraphNode(
                    id=f"noise:{host}:sysmon",
                    label=f"{sysmon_data['noise_count']} sysmon baseline",
                    subtitle="Routine ProcessCreate & NetworkConnect",
                    node_type=NodeType.PROCESS,
                    trust_zone=TrustZone.WORKLOAD,
                    stage=KillChainStage.BENIGN_NOISE,
                    host=sysmon_data["computer"] or host,
                    relevance=0.14,
                    attempt_count=sysmon_data["noise_count"],
                    is_noise=True,
                    evidence=[
                        EvidenceRef(source=sf, line_start=ln, line_end=ln, sha256=sysmon_sha, snippet=sn)
                        for sf, ln, sn in sysmon_data["noise_samples"]
                    ],
                )
            )

        # Emit Intermediate User Pivots (e.g. www-data -> svc_ops via misconfigured sudo)
        pivot_user_node_id: Optional[str] = None
        for line_no, body, ts, src_u, tgt_u, pid in user_pivot_events:
            pivot_user_node_id = f"userpivot:{host}:{tgt_u}"
            add_node(
                GraphNode(
                    id=pivot_user_node_id,
                    label=f"user: {tgt_u}",
                    subtitle=f"sudo from {src_u} (pid {pid})",
                    node_type=NodeType.USER_ACCOUNT,
                    trust_zone=TrustZone.PRIVILEGE,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    host=host,
                    timestamp=ts,
                    relevance=0.95,
                    badges=["T1548.003", f"{src_u}->{tgt_u}"],
                    ttp=map_ttp(KillChainStage.PRIVILEGE_ESCALATION, "sudo"),
                    evidence=[EvidenceRef(source="/var/log/auth.log", line_start=line_no, line_end=line_no, sha256=auth_sha, snippet=body[:180])],
                    remediation=f"Remove overly permissive NOPASSWD sudo rule allowing {src_u} to run commands as {tgt_u}.",
                )
            )
            parent = enum_node_id or shell_node_id or dropped_file_node_id or web_entry_node_id
            if parent:
                add_edge(parent, pivot_user_node_id, f"SUDO:{tgt_u}", f"/var/log/auth.log:{line_no}", True, ts)

        # Emit Shell History Privilege Escalation cues (getcap / python os.setuid / tar checkpoint / docker)
        hist_privesc_node_id: Optional[str] = None
        if hist_privesc_cmds:
            first_h, first_ln, first_body = hist_privesc_cmds[0]
            hist_privesc_node_id = f"histprivesc:{host}"
            add_node(
                GraphNode(
                    id=hist_privesc_node_id,
                    label="local privesc abuse",
                    subtitle=f"{first_h.rsplit('/', 1)[-1]} ({len(hist_privesc_cmds)} cmds)",
                    node_type=NodeType.PROCESS,
                    trust_zone=TrustZone.PRIVILEGE,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    host=host,
                    relevance=0.96,
                    badges=["T1548", "HIST_ESC"],
                    ttp=map_ttp(KillChainStage.PRIVILEGE_ESCALATION, "suid"),
                    evidence=[
                        EvidenceRef(source=hfile, line_start=ln, line_end=ln, sha256=hist_sha, snippet=cmd[:180])
                        for hfile, ln, cmd in hist_privesc_cmds[:4]
                    ],
                    remediation="Audit POSIX file capabilities (getcap), writable scripts, and SUID binaries immediately.",
                )
            )
            parent = pivot_user_node_id or enum_node_id or shell_node_id or dropped_file_node_id
            if parent:
                add_edge(parent, hist_privesc_node_id, "ABUSED_CAP", f"{first_h}:{first_ln}", True)

        # Emit Privilege Escalation & Crown Jewel Root nodes
        for line_no, body, ts, bin_name, pid in privesc_events:
            privesc_node_id = f"privesc:{host}:{bin_name}:{pid}"
            add_node(
                GraphNode(
                    id=privesc_node_id,
                    label=f"{bin_name} (pid {pid})",
                    subtitle="Root PrivEsc Transition",
                    node_type=NodeType.PROCESS,
                    trust_zone=TrustZone.PRIVILEGE,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    host=host,
                    timestamp=ts,
                    relevance=0.98,
                    badges=["T1548", "AC-6"],
                    ttp=map_ttp(KillChainStage.PRIVILEGE_ESCALATION, bin_name),
                    evidence=[EvidenceRef(source="/var/log/auth.log", line_start=line_no, line_end=line_no, sha256=auth_sha, snippet=body[:180])],
                    remediation=f"Remove SUID/capability abuse or patch {bin_name} and audit sudoers policy.",
                )
            )
            parent = hist_privesc_node_id or pivot_user_node_id or enum_node_id or shell_node_id or dropped_file_node_id or web_entry_node_id
            if parent:
                add_edge(parent, privesc_node_id, "ESCALATED", f"/var/log/auth.log:{line_no}", True, ts)

            root_node_id = f"uid0:{host}"
            add_node(
                GraphNode(
                    id=root_node_id,
                    label="root (uid=0)",
                    subtitle=f"{host}",
                    node_type=NodeType.USER_ACCOUNT,
                    trust_zone=TrustZone.IMPACT,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    host=host,
                    timestamp=ts,
                    relevance=0.99,
                    is_crown_jewel=True,
                    badges=["OWNED", "OJK-11"],
                    ttp=map_ttp(KillChainStage.PRIVILEGE_ESCALATION),
                    evidence=[EvidenceRef(source="/var/log/auth.log", line_start=line_no, line_end=line_no, sha256=auth_sha, snippet=body[:180])],
                    remediation="Rotate root credentials/SSH keys and isolate host for full eradication.",
                )
            )
            add_edge(privesc_node_id, root_node_id, "EUID = 0", f"/var/log/auth.log:{line_no}", True, ts)

        # Ensure Crown Jewel Root node exists when Sysmon confirms UID=0 transition, even without AUTH log
        if sysmon_root_proc_id and not root_node_id:
            root_node_id = f"uid0:{host}"
            root_nd = nodes.get(sysmon_root_proc_id)
            add_node(
                GraphNode(
                    id=root_node_id,
                    label="root (uid=0)",
                    subtitle=f"{sysmon_data['computer'] or host}",
                    node_type=NodeType.USER_ACCOUNT,
                    trust_zone=TrustZone.IMPACT,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    host=sysmon_data["computer"] or host,
                    timestamp=root_nd.timestamp if root_nd else None,
                    relevance=0.99,
                    is_crown_jewel=True,
                    badges=["OWNED", "OJK-11"],
                    ttp=map_ttp(KillChainStage.PRIVILEGE_ESCALATION),
                    evidence=root_nd.evidence[:1] if root_nd else [],
                    ai_rationale="Sysmon confirmed transition to privileged root (uid=0) shell execution.",
                    remediation="Rotate root credentials/SSH keys and isolate host for full eradication.",
                )
            )
            add_edge(sysmon_privesc_src_id or sysmon_root_proc_id, root_node_id, "EUID = 0", "sysmon:uid0", True, root_nd.timestamp if root_nd else None)
        elif sysmon_root_proc_id and root_node_id:
            add_edge(sysmon_root_proc_id, root_node_id, "ROOT_SESSION", "sysmon:uid0", True)

        for fw_exfil_id, fw_lbl, fw_ev_ref, fw_ts in deferred_fw_egress:
            anchor_fw = sysmon_root_proc_id or shell_node_id or web_entry_node_id
            if anchor_fw:
                add_edge(anchor_fw, fw_exfil_id, fw_lbl, fw_ev_ref, True, fw_ts, confidence="temporal_correlation", correlation_basis="firewall_record_has_no_pid")

        # Emit deferred live Exfiltration PROC nodes & Shell History Chunked Exfiltration after Root/PrivEsc
        exfil_chain_anchor: Optional[str] = next(iter(sysmon_exfil_node_ids), None)
        if not exfil_chain_anchor and sysmon_proc_nodes:
            for spid, (sbname, _) in sysmon_proc_meta.items():
                if sbname in ("curl", "wget", "scp", "sftp", "rsync", "split", "mysqldump"):
                    exfil_chain_anchor = sysmon_proc_nodes.get(spid)
        for pid, idx, line, proc_ts, ex_lbl in deferred_proc_exfil:
            existing_sysmon_nid = sysmon_proc_nodes.get(int(pid)) if pid.isdigit() else None
            if existing_sysmon_nid and existing_sysmon_nid in nodes:
                nodes[existing_sysmon_nid].evidence.append(
                    EvidenceRef(source="ps", line_start=idx, line_end=idx, sha256=proc_sha, snippet=line[:180])
                )
                exfil_chain_anchor = existing_sysmon_nid
                continue
            px_id = f"proc:{host}:{pid}"
            exfil_chain_anchor = px_id
            add_node(
                GraphNode(
                    id=px_id,
                    label=ex_lbl,
                    subtitle=f"pid {pid}",
                    node_type=NodeType.PROCESS,
                    trust_zone=TrustZone.WORKLOAD,
                    stage=KillChainStage.EXFILTRATION,
                    host=host,
                    timestamp=proc_ts,
                    relevance=0.96,
                    badges=["T1041", "T1132.001"],
                    ttp=map_ttp(KillChainStage.EXFILTRATION, line),
                    evidence=[EvidenceRef(source="ps", line_start=idx, line_end=idx, sha256=proc_sha, snippet=line[:180])],
                    remediation=f"Terminate exfiltration PID {pid} and purge staged chunks under /dev/shm or /tmp.",
                )
            )
            anchor_ex = root_node_id or privesc_node_id or hist_privesc_node_id or shell_node_id or web_entry_node_id
            if anchor_ex:
                add_edge(anchor_ex, px_id, "EXFIL_EXEC", f"proc:pid:{pid}", True, proc_ts)

        if hist_exfil_cmds:
            hx_id = f"histexfil:{host}"
            exfil_chain_anchor = exfil_chain_anchor or hx_id
            add_node(
                GraphNode(
                    id=hx_id,
                    label=f"chunked exfil ({len(hist_exfil_cmds)} steps)",
                    subtitle="mysqldump -> split -> base64 -> curl",
                    node_type=NodeType.PROCESS,
                    trust_zone=TrustZone.WORKLOAD,
                    stage=KillChainStage.EXFILTRATION,
                    host=host,
                    relevance=0.96,
                    badges=["T1560", "T1030", "T1132.001"],
                    ttp=map_ttp(KillChainStage.EXFILTRATION, "mysqldump split base64"),
                    evidence=[
                        EvidenceRef(source=hf, line_start=ln, line_end=ln, sha256=hist_sha, snippet=cmd[:180])
                        for hf, ln, cmd in hist_exfil_cmds[:5]
                    ],
                    remediation="Revoke exported DB secrets, inspect egress proxy logs, and remove /dev/shm staging chunks.",
                )
            )
            anchor_hx = root_node_id or privesc_node_id or hist_privesc_node_id or shell_node_id
            if anchor_hx:
                add_edge(anchor_hx, hx_id, "STAGED_EXFIL", hist_exfil_cmds[0][0], True)

        for ex_ip, (ex_port, ex_src, ex_snip) in exfil_url_targets.items():
            target_id = f"exfil:{host}:{ex_ip}"
            if target_id not in nodes:
                add_node(
                    GraphNode(
                        id=target_id,
                        label=ex_ip,
                        subtitle=f"{ex_ip} (:{ex_port} exfil sink)",
                        node_type=NodeType.EXTERNAL_IP,
                        trust_zone=TrustZone.IMPACT,
                        stage=KillChainStage.EXFILTRATION,
                        host=host,
                        relevance=0.96,
                        badges=["T1041", "EXFIL"],
                        ttp=map_ttp(KillChainStage.EXFILTRATION, "base64 curl"),
                        evidence=[EvidenceRef(source=ex_src, sha256=hist_sha or proc_sha, snippet=ex_snip)],
                        remediation=f"Block outbound egress to {ex_ip}:{ex_port} immediately and assess stolen database scope.",
                    )
                )
            if exfil_chain_anchor:
                add_edge(exfil_chain_anchor, target_id, f"EXFIL_DATA :{ex_port}", f"{ex_src}:{ex_ip}", True)

        # Backdoor / privileged user account creations (useradd UID=0 / usermod sudo)
        for line_no, body, ts, bin_name, pid, acct_meta in backdoor_user_events:
            acct, uid_val = acct_meta.split(":", 1)
            bd_id = f"backdoor_user:{host}:{acct}"
            add_node(
                GraphNode(
                    id=bd_id,
                    label=f"user: {acct}",
                    subtitle=f"{bin_name} (UID={uid_val or 'sudo'})",
                    node_type=NodeType.USER_ACCOUNT,
                    trust_zone=TrustZone.PRIVILEGE,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    host=host,
                    timestamp=ts,
                    relevance=0.97,
                    is_crown_jewel=(uid_val == "0"),
                    badges=["T1136.001", "AC-2"],
                    ttp=map_ttp(KillChainStage.PRIVILEGE_ESCALATION, "account"),
                    evidence=[EvidenceRef(source="/var/log/auth.log", line_start=line_no, line_end=line_no, sha256=auth_sha, snippet=body[:180])],
                    remediation=f"Lock and remove unauthorized privileged account {acct} and audit /etc/passwd & /etc/sudoers.",
                )
            )
            parent = enum_node_id or shell_node_id or dropped_file_node_id or web_entry_node_id
            if parent:
                add_edge(parent, bd_id, "CREATED_PRIV_USER", f"/var/log/auth.log:{line_no}", True, ts)
            if uid_val == "0":
                root_node_id = root_node_id or bd_id
            privesc_node_id = privesc_node_id or bd_id

        # SUID drops observed in shell history (chmod +s / 4755)
        for cur_hist, line_no, body, suid_path in hist_suid_drops:
            suid_id = f"suid:{host}:{suid_path.rsplit('/', 1)[-1]}"
            add_node(
                GraphNode(
                    id=suid_id,
                    label=f"chmod +s ({suid_path.rsplit('/', 1)[-1]})",
                    subtitle=suid_path,
                    node_type=NodeType.FILE_ARTIFACT,
                    trust_zone=TrustZone.PRIVILEGE,
                    stage=KillChainStage.PRIVILEGE_ESCALATION,
                    host=host,
                    relevance=0.95,
                    badges=["T1548.001", "SUID"],
                    ttp=map_ttp(KillChainStage.PRIVILEGE_ESCALATION, "suid"),
                    evidence=[EvidenceRef(source=cur_hist, line_start=line_no, line_end=line_no, sha256=hist_sha, snippet=body[:180])],
                    remediation=f"Remove SUID bit and quarantine binary {suid_path}.",
                )
            )
            parent = shell_node_id or privesc_node_id or web_entry_node_id
            if parent and parent != suid_id:
                add_edge(parent, suid_id, "SET_SUID", f"{cur_hist}:{line_no}", True)
            privesc_node_id = privesc_node_id or suid_id

        # Lateral SSH acceptances (avoid connecting unanchored admin SSH logins to compromise graph)
        for line_no, body, ts, src_ip, user in auth_accept_events:
            is_anchored_ssh = src_ip in anchor_ips or user in ("root", "www-data")
            piv_src = f"ip:{src_ip}"
            add_node(
                GraphNode(
                    id=piv_src,
                    label=src_ip,
                    subtitle=f"SSH login ({user})" if is_anchored_ssh else f"SSH session ({user}) - verify admin",
                    node_type=NodeType.EXTERNAL_IP,
                    trust_zone=TrustZone.PERIMETER,
                    stage=KillChainStage.LATERAL_MOVEMENT if is_anchored_ssh else KillChainStage.POST_EXPLOIT,
                    host=host,
                    timestamp=ts,
                    relevance=0.89 if is_anchored_ssh else 0.72,
                    outcome="observed" if is_anchored_ssh else "unverified",
                    epistemic_status="observed" if is_anchored_ssh else "unverified",
                    epistemic_notes=[] if is_anchored_ssh else ["ssh_login_not_linked_to_compromise_chain", "authorization_of_account_unverified"],
                    badges=["T1021.004"] if is_anchored_ssh else ["SSH_AUTH", "VERIFY_ADMIN"],
                    ttp=map_ttp(KillChainStage.LATERAL_MOVEMENT, "ssh"),
                    evidence=[EvidenceRef(source="/var/log/auth.log", line_start=line_no, line_end=line_no, sha256=auth_sha, snippet=body[:220], raw_line=body)],
                    ai_rationale=(
                        f"SSH login accepted for {user} from {src_ip}; correlated with incident activity."
                        if is_anchored_ssh
                        else f"SSH publickey/password login accepted for {user} from {src_ip}; verify whether authorized administrative access."
                    ),
                )
            )
            if not is_anchored_ssh:
                raw_noise_hits += 1
            if is_anchored_ssh:
                target_after_ssh = root_node_id or privesc_node_id or shell_node_id
                if target_after_ssh and target_after_ssh != piv_src:
                    add_edge(piv_src, target_after_ssh, f"SSH_ACCEPT:{user}", f"/var/log/auth.log:{line_no}", True, ts, confidence="temporal_correlation")

        # Persistence units (correlate Sysmon EventID 11 creation timestamp when available)
        cur_unit = ""
        for idx, line in enumerate(sections.get("PERSISTENCE", "").splitlines(), start=1):
            if line.startswith("UNIT:"):
                cur_unit = line.split("UNIT:", 1)[1].strip()
                continue
            if cur_unit and any(k in cur_unit.lower() or k in line.lower() for k in (
                "helper.service", "backdoor", "/tmp/", "/dev/shm/", "ld.so.preload",
                "pam_exec", "run+=", "systemd/user",
                "nc ", "curl ", "wget ", "cache.php", "python", "base64", "b64decode",
                "xxd", "eval", "printf", "@reboot", "/dev/tcp", "| sh", "| bash", "* * * * *",
            )):
                short_name = cur_unit.rsplit("/", 1)[-1]
                disp_label = f"crontab:{short_name}" if "/crontabs/" in cur_unit or "/cron/" in cur_unit else short_name
                pid_node = f"persist:{host}:{short_name}"
                f_ts, f_pid = sysmon_file_meta.get(cur_unit.lower(), (None, None))
                add_node(
                    GraphNode(
                        id=pid_node,
                        label=disp_label,
                        subtitle=cur_unit,
                        node_type=NodeType.PERSISTENCE_UNIT,
                        trust_zone=TrustZone.IMPACT,
                        stage=KillChainStage.PERSISTENCE,
                        host=host,
                        timestamp=f_ts,
                        relevance=0.93,
                        badges=["T1543" if "systemd" in cur_unit else "T1053.003", "BI-23"],
                        ttp=map_ttp(KillChainStage.PERSISTENCE, f"{cur_unit} {line}"),
                        evidence=[EvidenceRef(source=cur_unit, line_start=idx, line_end=idx, sha256=pers_sha, snippet=line[:180])],
                        remediation=f"Disable and delete unauthorized persistence artifact {cur_unit}.",
                    )
                )
                anchor = (sysmon_proc_nodes.get(f_pid) if f_pid else None) or root_node_id or privesc_node_id or shell_node_id or web_entry_node_id
                if anchor:
                    add_edge(anchor, pid_node, "PERSIST", f"{cur_unit}:{idx}", True, f_ts)

        # Anti-forensics (truncated logs + history evasion commands)
        for idx, line in enumerate(sections.get("ANTIFORENSIC", "").splitlines(), start=1):
            parts = line.split("|")
            if len(parts) >= 2 and parts[1].strip() == "0" and any(x in parts[0] for x in ("btmp", "wtmp", "bash_history")):
                fpath = parts[0].strip()
                af_id = f"antiforensic:{host}:{fpath}"
                add_node(
                    GraphNode(
                        id=af_id,
                        label=fpath,
                        subtitle="Truncated (0 bytes)",
                        node_type=NodeType.ANTI_FORENSIC_EVENT,
                        trust_zone=TrustZone.IMPACT,
                        stage=KillChainStage.COVERING_TRACKS,
                        host=host,
                        relevance=0.91,
                        badges=["T1070", "AU-9"],
                        ttp=map_ttp(KillChainStage.COVERING_TRACKS),
                        evidence=[EvidenceRef(source=fpath, line_start=1, line_end=1, sha256=anti_sha, snippet=f"stat size=0 detected on {fpath}")],
                        remediation=f"Enable append-only attribute (chattr +a) and remote syslog forwarding for {fpath}.",
                    )
                )
                anchor = root_node_id or privesc_node_id or shell_node_id
                if anchor:
                    add_edge(anchor, af_id, "TRUNCATE", f"stat:{fpath}", True)

        for cur_hist, line_no, body in hist_antiforensic:
            af_id = f"antiforensic:{host}:hist:{cur_hist}"
            add_node(
                GraphNode(
                    id=af_id,
                    label="history evasion",
                    subtitle=cur_hist,
                    node_type=NodeType.ANTI_FORENSIC_EVENT,
                    trust_zone=TrustZone.IMPACT,
                    stage=KillChainStage.COVERING_TRACKS,
                    host=host,
                    relevance=0.91,
                    badges=["T1070.003", "AU-9"],
                    ttp=map_ttp(KillChainStage.COVERING_TRACKS),
                    evidence=[EvidenceRef(source=cur_hist, line_start=line_no, line_end=line_no, sha256=hist_sha, snippet=body[:180])],
                    remediation=f"Forward shell audit logs to central SIEM via auditd/syslog to counter {cur_hist} evasion.",
                )
            )
            anchor = root_node_id or privesc_node_id or shell_node_id or web_entry_node_id
            if anchor:
                add_edge(anchor, af_id, "COVERED", f"{cur_hist}:{line_no}", True)

        # Deleted-but-running executables, memfd: fileless binaries, process masquerading, and rwxp injection
        for idx, line in enumerate(sections.get("DELETED_EXE", "").splitlines(), start=1):
            if "(deleted)" in line or "memfd:" in line:
                proc_m = re.search(r"/proc/(\d+)/exe\s*->\s*(\S+)", line)
                dpid = proc_m.group(1) if proc_m else str(idx)
                dpath = proc_m.group(2) if proc_m else "/tmp/deleted"
                is_memfd = "memfd:" in line
                d_id = f"{'memfd' if is_memfd else 'deleted-exe'}:{host}:{dpid}"
                add_node(
                    GraphNode(
                        id=d_id,
                        label=f"{'memfd fileless' if is_memfd else 'deleted exe'} (pid {dpid})",
                        subtitle=dpath[:44],
                        node_type=NodeType.PROCESS,
                        trust_zone=TrustZone.WORKLOAD,
                        stage=KillChainStage.COVERING_TRACKS,
                        host=host,
                        relevance=0.96 if is_memfd else 0.95,
                        badges=["T1620", "MEMFD"] if is_memfd else ["T1070.004", "DELETED"],
                        ttp=map_ttp(KillChainStage.COVERING_TRACKS, "memfd" if is_memfd else "deleted"),
                        evidence=[EvidenceRef(source=f"/proc/{dpid}/exe", line_start=idx, line_end=idx, sha256=del_sha, snippet=line[:180])],
                        remediation=f"Capture /proc/{dpid}/exe memory binary for static dissection before killing PID {dpid}.",
                    )
                )
                parent = root_node_id or shell_node_id or web_entry_node_id
                if parent:
                    add_edge(parent, d_id, "FILELESS_MEMFD" if is_memfd else "RUNNING_DELETED", f"/proc/{dpid}/exe", True)

        masq_raw = sections.get("MASQUERADE", "")
        masq_sha = manifest.get(f"{host}:masquerade") or hashlib.sha256(masq_raw.encode("utf-8", errors="replace")).hexdigest()[:16]
        for idx, line in enumerate(masq_raw.splitlines(), start=1):
            parts = line.split("|", 3)
            if len(parts) >= 3:
                mpid, mcomm, mexe = parts[0].strip(), parts[1].strip(), parts[2].strip()
                mcmd = parts[3].strip() if len(parts) > 3 else ""
                m_id = f"masquerade:{host}:{mpid}"
                add_node(
                    GraphNode(
                        id=m_id,
                        label=f"masq: {mcomm} (pid {mpid})",
                        subtitle=mexe[:48],
                        node_type=NodeType.PROCESS,
                        trust_zone=TrustZone.WORKLOAD,
                        stage=KillChainStage.POST_EXPLOIT,
                        host=host,
                        relevance=0.95,
                        badges=["T1036", "MASQUERADE"],
                        ttp=map_ttp(KillChainStage.POST_EXPLOIT, "masquerade"),
                        evidence=[EvidenceRef(source=f"/proc/{mpid}/cmdline", line_start=idx, line_end=idx, sha256=masq_sha, snippet=f"comm={mcomm} exe={mexe} cmd={mcmd}"[:200])],
                        remediation=f"Inspect /proc/{mpid}/exe ({mexe}) vs spoofed process name '{mcomm}' and terminate after memory capture.",
                    )
                )
                parent = root_node_id or shell_node_id or web_entry_node_id
                if parent:
                    add_edge(parent, m_id, "MASQUERADE_EXEC", mexe[:40], True)

        rwx_raw = sections.get("MEM_RWX", "")
        rwx_sha = manifest.get(f"{host}:mem_rwx") or hashlib.sha256(rwx_raw.encode("utf-8", errors="replace")).hexdigest()[:16]
        for idx, line in enumerate(rwx_raw.splitlines()[:5], start=1):
            pm = re.search(r"/proc/(\d+)/maps:(.*)", line)
            rpid = pm.group(1) if pm else str(idx)
            detail = pm.group(2).strip() if pm else line
            r_id = f"rwxp:{host}:{rpid}:{idx}"
            add_node(
                GraphNode(
                    id=r_id,
                    label=f"rwxp anon memory (pid {rpid})",
                    subtitle=detail[:44],
                    node_type=NodeType.PROCESS,
                    trust_zone=TrustZone.WORKLOAD,
                    stage=KillChainStage.POST_EXPLOIT,
                    host=host,
                    relevance=0.94,
                    badges=["T1055", "RWX_MEM"],
                    ttp=map_ttp(KillChainStage.POST_EXPLOIT, "process_injection"),
                    evidence=[EvidenceRef(source=f"/proc/{rpid}/maps", line_start=idx, line_end=idx, sha256=rwx_sha, snippet=detail[:180])],
                    remediation=f"Dump anonymous RWX region for PID {rpid} before remediation.",
                )
            )
            parent = shell_node_id or root_node_id or web_entry_node_id
            if parent:
                add_edge(parent, r_id, "RWX_INJECTION", f"/proc/{rpid}/maps", True)

        # Web error log RCE/stderr indicators
        cur_err_file = "/var/log/nginx/error.log"
        for idx, raw in enumerate(sections.get("WEB_ERROR", "").splitlines(), start=1):
            if raw.startswith("ERRFILE:"):
                cur_err_file = raw.split("ERRFILE:", 1)[1].strip()
                continue
            line_no, body = _extract_line_num(raw[:2048], idx)
            if WEB_ERROR_EXEC_RE.search(body):
                we_id = f"weberr:{host}:{line_no}"
                add_node(
                    GraphNode(
                        id=we_id,
                        label="RCE stderr in error.log",
                        subtitle=cur_err_file,
                        node_type=NodeType.PROCESS,
                        trust_zone=TrustZone.WORKLOAD,
                        stage=KillChainStage.POST_EXPLOIT,
                        host=host,
                        relevance=0.92,
                        badges=["T1059.004", "ERR_LOG"],
                        ttp=map_ttp(KillChainStage.POST_EXPLOIT),
                        evidence=[EvidenceRef(source=cur_err_file, line_start=line_no, line_end=line_no, sha256=err_sha, snippet=body[:180])],
                        remediation="Inspect application RCE vector triggering shell execution errors.",
                    )
                )
                if web_entry_node_id:
                    add_edge(web_entry_node_id, we_id, "EXEC_ERR", f"{cur_err_file}:{line_no}", True)
                break

        # Recently modified SSH authorized_keys or sudoers.d (time-scoped to avoid false positives)
        cur_keyfile = ""
        for idx, line in enumerate(sections.get("SSH_KEYS", "").splitlines(), start=1):
            if line.startswith("KEYFILE:") or line.startswith("SUDOERS:"):
                cur_keyfile = line.split(":", 1)[1].strip()
                continue
            if cur_keyfile and line.strip() and not line.strip().startswith("#"):
                sk_id = f"sshkey:{host}:{cur_keyfile}"
                add_node(
                    GraphNode(
                        id=sk_id,
                        label=cur_keyfile.rsplit("/", 1)[-1],
                        subtitle=f"Modified: {cur_keyfile}",
                        node_type=NodeType.PERSISTENCE_UNIT,
                        trust_zone=TrustZone.IMPACT,
                        stage=KillChainStage.PERSISTENCE,
                        host=host,
                        relevance=0.93,
                        badges=["T1098.004", "SSH_KEY"],
                        ttp=map_ttp(KillChainStage.PERSISTENCE, "ssh"),
                        evidence=[EvidenceRef(source=cur_keyfile, line_start=idx, line_end=idx, sha256=key_sha, snippet=line[:180])],
                        remediation=f"Audit and remove unauthorized SSH key or sudoers entry in {cur_keyfile}.",
                    )
                )
                anchor = root_node_id or privesc_node_id
                if anchor:
                    add_edge(anchor, sk_id, "PERSIST_KEY", cur_keyfile, True)
                cur_keyfile = ""

        # Brute-force SSH attempts from lastb (>= 5 hits per IP)
        lastb_counts: Dict[str, int] = {}
        for line in sections.get("LASTB", "").splitlines():
            ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
            if ip_m:
                lip = ip_m.group(1)
                lastb_counts[lip] = lastb_counts.get(lip, 0) + 1
        for lip, cnt in lastb_counts.items():
            if cnt >= 5:
                lb_id = f"lastb:{host}:{lip}"
                add_node(
                    GraphNode(
                        id=lb_id,
                        label=f"{cnt} SSH Brute Fails",
                        subtitle=f"Source {lip}",
                        node_type=NodeType.EXTERNAL_IP,
                        trust_zone=TrustZone.PERIMETER,
                        stage=KillChainStage.INITIAL_ACCESS,
                        host=host,
                        relevance=0.81 if lip in anchor_ips else 0.76,
                        attempt_count=cnt,
                        is_grouped_attempts=True,
                        badges=[f"x{cnt}", "T1110"],
                        ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "ssh"),
                        evidence=[EvidenceRef(source="lastb", snippet=f"{cnt} failed SSH logins from {lip}")],
                    )
                )

    # Docker image findings if present
    docker_info = bundle.get("docker")
    if docker_info:
        img_name = docker_info.get("image_name", "image.tar")
        img_sha = docker_info.get("sha256", "")
        if img_name not in target_hosts:
            target_hosts.append(img_name)
        c_node = f"docker:{img_name}"
        add_node(
            GraphNode(
                id=c_node,
                label=img_name,
                subtitle=f"User: {docker_info.get('config', {}).get('user', 'root')}",
                node_type=NodeType.CONTAINER,
                trust_zone=TrustZone.WORKLOAD,
                stage=KillChainStage.INITIAL_ACCESS,
                host=img_name,
                relevance=0.88,
                badges=["T1611", "DOCKER"],
                ttp=map_ttp(KillChainStage.INITIAL_ACCESS, "docker"),
                evidence=[EvidenceRef(source=f"{img_name}:manifest.json", sha256=img_sha, snippet=f"layers={docker_info.get('layers_inspected', 0)}")],
            )
        )
        for idx, f in enumerate(docker_info.get("findings", []), start=1):
            kind = f.get("kind", "finding")
            layer = f.get("layer", "layer")
            path = f.get("path", f.get("detail", kind))
            stage = KillChainStage.PRIVILEGE_ESCALATION if "suid" in kind else KillChainStage.PERSISTENCE
            f_id = f"docker-finding:{idx}"
            lbl = (
                f"user: {docker_info.get('config', {}).get('user', 'root')}"
                if kind == "root_user_config"
                else str(path).rsplit("/", 1)[-1][:26]
            )
            add_node(
                GraphNode(
                    id=f_id,
                    label=lbl,
                    subtitle=str(f.get("detail", kind)),
                    node_type=NodeType.FILE_ARTIFACT,
                    trust_zone=TrustZone.IMPACT if stage == KillChainStage.PERSISTENCE else TrustZone.PRIVILEGE,
                    stage=stage,
                    host=img_name,
                    relevance=0.95 if f.get("severity") in ("high", "critical") else 0.82,
                    is_crown_jewel=(f.get("severity") == "critical"),
                    badges=["T1548" if "suid" in kind else "T1543", "BI-PADG"],
                    ttp=map_ttp(stage, "docker suid"),
                    evidence=[EvidenceRef(source=layer, sha256=img_sha, snippet=f"{kind}: {path}")],
                    remediation="Rebuild container image from clean pinned base digest without SUID/backdoor layers.",
                )
            )
            add_edge(c_node, f_id, "LAYER_ADDED", layer, True)

    # Track B: Canonical-Event Entity & Behavioral Correlator (for unfamiliar/non-legacy formats & uncovered actors)
    canon_events = bundle.get("canonical_events") or []
    if canon_events:
        from .canonical_correlator import correlate_canonical_events
        c_nodes, c_edges = await correlate_canonical_events(
            canon_events,
            nodes,
            edges,
            default_host=(target_hosts[0] if target_hosts else "collected-host"),
            manifest=manifest,
        )
        for cn in c_nodes:
            add_node(cn)
        for ce in c_edges:
            edges.append(ce)

    # External AI Behavioral Hunter: inspect per-IP web digest for overlooked anomalies when external AI is active
    if web_events:
        from .ai_behavioral_hunter import hunt_behavioral_anomalies_with_ai
        flagged_ips = {n.label for n in nodes.values() if n.node_type == NodeType.EXTERNAL_IP and not n.is_noise}
        h_nodes, h_edges = await hunt_behavioral_anomalies_with_ai(
            web_events,
            host=(target_hosts[0] if target_hosts else "collected-host"),
            already_flagged_ips=flagged_ips,
            web_sha=web_sha,
            canon_events=canon_events,
        )
        for hn in h_nodes:
            add_node(hn)
        for he in h_edges:
            edges.append(he)

    node_list = await score_nodes_with_ai(list(nodes.values()), noise_threshold=resolved_threshold, case_hint=hint)
    llm_used = any(n.scored_by != "heuristic" for n in node_list)
    active_engine = get_active_engine_label() if llm_used else "heuristic"

    g = nx.DiGraph()
    for n in node_list:
        if not n.is_noise:
            g.add_node(n.id)
    for e in edges:
        if e.is_attack_path and e.source in g and e.target in g:
            g.add_edge(e.source, e.target)

    choke_points: List[str] = []
    if len(g.nodes) >= 3:
        betw = nx.betweenness_centrality(g)
        best_id = max(betw, key=lambda k: betw[k])
        if betw[best_id] > 0:
            choke_points.append(best_id)
            for n in node_list:
                if n.id == best_id and not n.is_crown_jewel:
                    n.is_choke_point = True

    blast_radius = [
        n.id for n in node_list
        if not n.is_noise and (n.is_crown_jewel or n.trust_zone == TrustZone.IMPACT)
    ]

    node_by_id = {n.id: n for n in node_list}
    timeline = [
        TimelineEvent(
            timestamp=normalize_timestamp(n.timestamp, collected_at) if n.timestamp else "",
            node_id=n.id,
            stage=n.stage,
            title=n.label,
            host=n.host,
        )
        for n in node_list
        if not n.is_noise
    ]
    timeline.sort(
        key=lambda t: (
            0 if t.timestamp else 1,
            t.timestamp,
            STAGE_ORDER.get(t.stage, 50),
            1 if node_by_id[t.node_id].is_crown_jewel else 0,
            0 if node_by_id[t.node_id].node_type == NodeType.EXTERNAL_IP and not node_by_id[t.node_id].is_grouped_attempts else 1,
        )
    )

    noise_count = max(
        raw_noise_hits + int(stream_stats.get("overflow_noise_404", 0)),
        sum(1 for n in node_list if n.is_noise),
    )
    narrative = build_narrative(node_list, timeline, choke_points)
    for n_ in node_list:
        if n_.ttp.mitre:
            n_.metadata["ttp_basis"] = explain_ttp(n_.ttp.mitre)

    signal_nd = [n for n in node_list if not n.is_noise]
    sig_lines = {(e.source, e.line_start) for n in signal_nd for e in n.evidence if e.line_start}
    kept_total = int(stream_stats.get("kept_lines", 0) or 0)
    accounting = {
        "raw_lines_total": int(stream_stats.get("total_lines", 0) or 0) + int(stream_stats.get("comment_header_lines", 0) or 0),
        "comment_header_lines": int(stream_stats.get("comment_header_lines", 0) or 0),
        "parsed_records": int(stream_stats.get("total_lines", 0) or 0),
        "kept_records": kept_total,
        "signal_nodes": len(signal_nd),
        "observed_signal_nodes": sum(1 for n in signal_nd if n.epistemic_status == "observed" and not n.is_context_ancestor),
        "inferred_or_context_nodes": sum(1 for n in signal_nd if n.epistemic_status == "inferred" or n.is_context_ancestor),
        "distinct_source_lines_in_signals": len(sig_lines),
        "noise_suppressed_records": noise_count,
        "routine_records_not_promoted": max(0, kept_total - len(sig_lines) - noise_count) if kept_total else 0,
        "ingestion_reports": bundle.get("ingestion_observability") or [],
        "note": "signal_nodes are derived entities; one source line can yield several nodes. Use distinct_source_lines_in_signals for evidence volume.",
    }
    scope_gaps: List[Dict[str, str]] = []
    if any(n.id.startswith(("wafbypass:", "ip:")) and "WAF" in " ".join(n.badges) for n in node_list):
        scope_gaps.append({"area": "HTTP request-to-process attribution", "status": "NOT OBSERVED WITHIN SCOPE", "detail": "No request ID, request body, upstream status or application trace was supplied; WAF-to-EDR linkage is timestamp proximity only."})
        scope_gaps.append({"area": "WAF rule configuration / version", "status": "NOT OBSERVED WITHIN SCOPE", "detail": "No rule-set version, paranoia level or configuration-change audit record supplied; rule mode changes cannot be established."})
    if not any(n.stage == KillChainStage.PERSISTENCE for n in signal_nd):
        scope_gaps.append({"area": "Persistence configuration (systemd, cron, authorized_keys, shell profiles)", "status": "NOT OBSERVED WITHIN SCOPE", "detail": "No configuration-file modification telemetry was supplied; absence of findings does not prove no persistence exists."})
    if any(n.outcome == "allowed_egress_unconfirmed_transfer" or "OUTBOUND_CONN" in n.badges for n in signal_nd):
        scope_gaps.append({"area": "Network transfer volume / direction", "status": "NOT OBSERVED WITHIN SCOPE", "detail": "No byte counts, payload or proxy logs supplied; allowed outbound connections cannot be classified as upload or download."})
    if not any(n.stage == KillChainStage.EXFILTRATION and n.outcome != "blocked" for n in signal_nd):
        scope_gaps.append({"area": "Data exfiltration", "status": "NOT OBSERVED WITHIN SCOPE", "detail": "No upload command, transfer metadata or content evidence supplied; this does not prove exfiltration did not occur outside the supplied telemetry."})
    scope_gaps.append({"area": "Memory / disk images and host configuration", "status": "NOT OBSERVED WITHIN SCOPE", "detail": "Only the supplied log files were examined."})
    return ForensicGraph(
        case_id=cid,
        title=title or f"Forensic Trace ({', '.join(target_hosts) or 'bundle'})",
        target_hosts=target_hosts or ["localhost"],
        collection_mode=bundle.get("collection_mode", "zero-drop"),
        bytes_dropped_on_target=bundle.get("bytes_dropped_on_target"),
        created_at=collected_at,
        noise_count=noise_count,
        noise_threshold=resolved_threshold,
        ai_engine=active_engine,
        narrative=narrative,
        case_hint=hint or None,
        is_demo=is_demo,
        stream_stats=stream_stats,
        ingestion_warnings=list(bundle.get("warnings", [])),
        scope_gaps=scope_gaps,
        accounting=accounting,
        choke_points=choke_points,
        blast_radius_node_ids=blast_radius,
        nodes=node_list,
        edges=edges,
        timeline=timeline,
        artifacts_manifest=manifest,
    )


def build_narrative(
    nodes: List[GraphNode],
    timeline: List[TimelineEvent],
    choke_points: List[str],
) -> str:
    """Generate a concise 1-line deterministic incident summary for L1/L3 analysts."""
    signal = [n for n in nodes if not n.is_noise]
    if not signal:
        return "No correlated attack path detected in scanned telemetry."
    by_id = {n.id: n for n in signal}
    ordered_labels: List[str] = []
    for ev in timeline:
        node = by_id.get(ev.node_id)
        if node and not node.is_grouped_attempts and node.label not in ordered_labels:
            ordered_labels.append(node.label)
    if not ordered_labels:
        ordered_labels = [n.label for n in signal[:4]]
    if len(ordered_labels) > 5:
        ordered_labels = [*ordered_labels[:3], "...", ordered_labels[-1]]
    choke_label = by_id[choke_points[0]].label if choke_points and choke_points[0] in by_id else ""
    chain_str = " -> ".join(ordered_labels)
    if choke_label:
        return f"Chain ({len(timeline)} events): {chain_str} | Choke Point: {choke_label}"
    return f"Chain ({len(timeline)} events): {chain_str}"


def run_graph_query(graph: ForensicGraph, query_name: str) -> Dict[str, Any]:
    """Execute BloodHound-style graph queries (shortest_path_to_root, persistence, etc.)."""
    g = nx.DiGraph()
    for n in graph.nodes:
        if not n.is_noise:
            g.add_node(n.id)
    for e in graph.edges:
        if e.is_attack_path and e.source in g and e.target in g:
            g.add_edge(e.source, e.target)

    q = query_name.lower().strip()
    highlighted_nodes: set[str] = set()
    highlighted_edges: set[str] = set()

    if "root" in q or "shortest" in q:
        sources = [n.id for n in graph.nodes if n.node_type == NodeType.EXTERNAL_IP and not n.is_grouped_attempts]
        targets = [n.id for n in graph.nodes if n.is_crown_jewel]
        if not targets:
            targets = list(graph.blast_radius_node_ids) or [
                n.id for n in graph.nodes if not n.is_noise and g.out_degree(n.id) == 0
            ]
        if not sources:
            sources = [n.id for n in graph.nodes if not n.is_noise and g.in_degree(n.id) == 0]
        for s in sources:
            for t in targets:
                if s == t:
                    continue
                if s in g and t in g and nx.has_path(g, s, t):
                    path = nx.shortest_path(g, s, t)
                    highlighted_nodes.update(path)
                    for i in range(len(path) - 1):
                        for e in graph.edges:
                            if e.source == path[i] and e.target == path[i + 1]:
                                highlighted_edges.add(e.id)
    elif "persist" in q or "cover" in q:
        for n in graph.nodes:
            if n.stage in (KillChainStage.PERSISTENCE, KillChainStage.COVERING_TRACKS):
                highlighted_nodes.add(n.id)
    elif "choke" in q:
        highlighted_nodes.update(graph.choke_points)
    elif "blast" in q:
        highlighted_nodes.update(graph.blast_radius_node_ids)
    else:
        for n in graph.nodes:
            ev_text = " ".join(f"{e.source} {e.snippet}" for e in n.evidence[:3]).lower()
            ttp_text = " ".join(n.ttp.mitre + n.ttp.owasp + n.ttp.nist).lower()
            if (
                q in n.label.lower()
                or q in n.subtitle.lower()
                or q in n.host.lower()
                or q in n.stage.value.lower()
                or q in ttp_text
                or q in ev_text
            ):
                highlighted_nodes.add(n.id)

    return {
        "query": query_name,
        "matched_node_ids": sorted(highlighted_nodes),
        "matched_edge_ids": sorted(highlighted_edges),
    }
