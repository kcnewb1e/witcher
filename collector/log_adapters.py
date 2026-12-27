"""Streaming Universal Log Adapters for Endpoint, WAF, Proxy, and Firewall Telemetry.

All parsers are constant-memory, line-oriented (or tiny bounded-serial window for auditd)
and emit canonical events into Witcher's existing SYSMON, AUTH, WEB, WAF, and FIREWALL streams.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

_KV_TOKEN_RE = re.compile(r'([A-Za-z0-9_.-]+)=("[^"]*"|\'[^\']*\'|\S+)')
_AUDIT_HDR_RE = re.compile(r"type=([A-Z_]+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)")
_MODSEC_ERR_RE = re.compile(
    r'(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}).*?ModSecurity:\s*(?P<action>Access denied|Warning)\..*?\[id\s+"(?P<id>[^"]+)"\](?:.*?\[msg\s+"(?P<msg>[^"]+)"\])?.*?(?:\[hostname\s+"(?P<host>[^"]+)"\])?.*?\[uri\s+"(?P<uri>[^"]+)"\]',
    re.IGNORECASE,
)
_NGINX_ERR_RE = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<lvl>emerg|alert|crit|error|warn|notice|info|debug)\]\s+\d+#\d+:\s+\*\d+\s+(?P<msg>[^,]+),\s+client:\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:,\s+server:\s+(?P<srv>[^\s,]+))?.*?request:\s+"(?P<method>[A-Z]+)\s+(?P<uri>[^\s"]+)(?:[^"]*?"(?:,\s+upstream:\s+"(?P<upstream>[^"]+)")?)?',
    re.IGNORECASE,
)
_MODSEC_CLIENT_RE = re.compile(r"\[client\s+(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\]")
_UFW_IPTABLES_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+(?P<host>\S+)\s+kernel:.*?(?P<ufw>\[UFW\s+(?P<ufw_act>BLOCK|ALLOW|AUDIT)\])?.*?\bIN=(?P<in_if>\S*)\s+OUT=(?P<out_if>\S*).*?\bSRC=(?P<src>\d{1,3}(?:\.\d{1,3}){3})\s+DST=(?P<dst>\d{1,3}(?:\.\d{1,3}){3}).*?\bPROTO=(?P<proto>\S+)(?:.*?\bSPT=(?P<spt>\d+))?(?:.*?\bDPT=(?P<dpt>\d+))?",
    re.IGNORECASE,
)
_PFSENSE_FILTERLOG_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*))\s+(?P<host>\S+)\s+filterlog(?:\[\d+\])?:\s+(?P<csv>.+)$"
)
_VPC_FLOW_RE = re.compile(
    r"^(?P<ver>\d+)\s+(?P<acct>\S+)\s+(?P<eni>eni-\S+|\S+)\s+(?P<src>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<dst>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<spt>\d+)\s+(?P<dpt>\d+)\s+(?P<proto>\d+)\s+(?P<pkts>\d+)\s+(?P<bytes>\d+)\s+(?P<start>\d{10})\s+(?P<end>\d{10})\s+(?P<action>ACCEPT|REJECT)\s+(?P<status>\S+)"
)
_HIGH_FIREWALL_THREAT_RE = re.compile(r"\b(accept|allow|permit|threat|ips|alert|utm|attack|critical|high)\b", re.IGNORECASE)
_SYSLOG_AUTH_RE = re.compile(
    r"(?:\bsudo\[\d+\]|\bsu\[\d+\]|\bsshd\[\d+\]|\bpkexec\[\d+\]|pam_unix|\buseradd\b|\bgroupadd\b|\bcron\[\d+\]|systemd\[\d+\])",
    re.IGNORECASE,
)


class AdapterStreamState:
    """Bounded per-stream state for multi-line auditd records, CSV headers, and #Fields schemas."""

    def __init__(self) -> None:
        self.csv_headers: Optional[List[str]] = None
        self.field_names: Optional[List[str]] = None
        self.audit_groups: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

    def flush_audit(self) -> List[Tuple[str, str]]:
        out: List[Tuple[str, str]] = []
        for _, grp in self.audit_groups.items():
            emitted = _emit_audit_group(grp)
            out.extend(emitted)
        self.audit_groups.clear()
        return out


def _clean_ts(raw_ts: Any) -> str:
    txt = str(raw_ts or "").strip()
    if not txt:
        return ""
    if txt.isdigit():
        try:
            sec = int(txt[:10])
            return datetime.fromtimestamp(sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OSError):
            pass
    if re.match(r"^\d{10}\.\d+$", txt):
        try:
            return datetime.fromtimestamp(float(txt), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OSError):
            pass
    try:
        iso_cand = txt.replace(" ", "T")
        if iso_cand.endswith("Z"):
            iso_cand = iso_cand[:-1] + "+00:00"
        dt = datetime.fromisoformat(iso_cand)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        if dt.microsecond:
            ms = f"{dt.microsecond // 1000:03d}"
            return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms}Z"
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    return txt[:32]


def _ts_to_clf(iso_or_raw: str) -> str:
    raw = (iso_or_raw or "").strip()
    try:
        if raw.endswith("Z"):
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        else:
            dt = datetime.fromisoformat(raw.replace(" ", "T"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")
    except Exception:
        return ""


def _parse_kv_pairs(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in _KV_TOKEN_RE.findall(text):
        out[k] = v.strip('"').strip("'")
    return out


def _decode_audit_proctitle(raw_val: str) -> str:
    clean = (raw_val or "").strip().strip('"')
    if clean and re.fullmatch(r"[0-9A-Fa-f]{4,}", clean) and len(clean) % 2 == 0:
        try:
            raw_b = bytes.fromhex(clean)
            return raw_b.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except ValueError:
            return clean
    return clean


def _emit_audit_group(grp: Dict[str, Any]) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    ts = _clean_ts(grp.get("epoch"))
    host = str(grp.get("host") or "auditd-host")
    pid = grp.get("pid") or 0
    ppid = grp.get("ppid") or 0
    exe = str(grp.get("exe") or "")
    comm = str(grp.get("comm") or "")
    uid = str(grp.get("uid") or "")
    euid = str(grp.get("euid") or "")
    cmd = str(grp.get("cmd") or grp.get("proctitle") or comm or exe).strip()
    user = "root" if (euid == "0" or uid == "0") else ("www-data" if uid == "33" else f"uid:{uid or 'user'}")

    if grp.get("syscall") in ("59", "322", "execve", "execveat") or grp.get("has_execve") or cmd:
        note = "auditd privilege escalation (euid=0 from non-zero uid)" if (euid == "0" and uid not in ("", "0")) else ""
        if comm and exe and not exe.endswith(f"/{comm}") and f"/{comm}" not in exe:
            # Preserve comm vs exe indicator for masquerade correlation
            if f"[{comm}]" not in cmd:
                cmd = f"{comm} | {cmd}" if cmd else comm
        ev = {
            "UtcTime": ts,
            "EventID": 1,
            "EventType": "ProcessCreate",
            "Computer": host,
            "User": user,
            "ProcessId": int(pid or 0),
            "ParentProcessId": int(ppid or 0),
            "Image": exe or f"/usr/bin/{comm or 'proc'}",
            "CommandLine": cmd or exe,
            "ParentImage": "",
            "annotation": note or f"Linux auditd ProcessCreate (uid={uid}, comm={comm})",
        }
        out.append(("SYSMON", json.dumps(ev)))

    for pth in grp.get("paths", []):
        if any(k in pth.lower() for k in ("/var/www", "/wp-content", "/etc/systemd", "/etc/pam.d", "/etc/cron", "/etc/udev", "/dev/shm", "/tmp/", "/var/tmp/", "authorized_keys", "ld.so.preload")):
            fev = {
                "UtcTime": ts,
                "EventID": 11,
                "EventType": "FileCreate",
                "Computer": host,
                "User": user,
                "ProcessId": int(pid or 0),
                "Image": exe or comm,
                "TargetFilename": pth,
            }
            out.append(("SYSMON", json.dumps(fev)))

    if grp.get("dst_ip"):
        nev = {
            "UtcTime": ts,
            "EventID": 3,
            "EventType": "NetworkConnect",
            "Computer": host,
            "User": user,
            "ProcessId": int(pid or 0),
            "Image": exe or comm,
            "DestinationIp": grp["dst_ip"],
            "DestinationPort": int(grp.get("dst_port") or 0),
        }
        out.append(("SYSMON", json.dumps(nev)))
    return out


def _normalize_auditd_line(line: str, state: AdapterStreamState) -> Optional[List[Tuple[str, str]]]:
    m = _AUDIT_HDR_RE.search(line)
    if not m:
        return None
    rec_type, epoch_str, serial, rest = m.groups()
    kv = _parse_kv_pairs(rest)
    emitted: List[Tuple[str, str]] = []

    if serial not in state.audit_groups and len(state.audit_groups) >= 128:
        _, oldest = state.audit_groups.popitem(last=False)
        emitted.extend(_emit_audit_group(oldest))

    grp = state.audit_groups.setdefault(
        serial,
        {"epoch": epoch_str, "paths": [], "has_execve": False},
    )
    if rec_type == "SYSCALL":
        grp["syscall"] = kv.get("syscall", "")
        if kv.get("pid", "").isdigit():
            grp["pid"] = int(kv["pid"])
        if kv.get("ppid", "").isdigit():
            grp["ppid"] = int(kv["ppid"])
        grp["uid"] = kv.get("uid", grp.get("uid", ""))
        grp["euid"] = kv.get("euid", grp.get("euid", ""))
        if kv.get("exe"):
            grp["exe"] = kv["exe"]
        if kv.get("comm"):
            grp["comm"] = kv["comm"]
        state.audit_groups.move_to_end(serial)
    elif rec_type == "EXECVE":
        grp["has_execve"] = True
        args = [kv[f"a{i}"] for i in range(16) if f"a{i}" in kv]
        if args:
            grp["cmd"] = " ".join(args)[:320]
    elif rec_type == "PROCTITLE":
        pt = _decode_audit_proctitle(kv.get("proctitle", ""))
        if pt:
            grp["proctitle"] = pt[:320]
    elif rec_type == "PATH":
        pth = kv.get("name", "")
        if pth and pth not in grp["paths"] and not pth.startswith("/lib"):
            grp["paths"].append(pth)
    elif rec_type == "SOCKADDR":
        saddr_host = kv.get("addr", "") or kv.get("saddr", "")
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", saddr_host):
            grp["dst_ip"] = saddr_host
            if kv.get("port", "").isdigit():
                grp["dst_port"] = int(kv["port"])
        elif re.fullmatch(r"[0-9A-Fa-f]{16,}", saddr_host) and len(saddr_host) >= 16:
            try:
                raw_sa = bytes.fromhex(saddr_host)
                fam = int.from_bytes(raw_sa[0:2], "little")
                if fam == 2 and len(raw_sa) >= 8:
                    grp["dst_port"] = int.from_bytes(raw_sa[2:4], "big")
                    grp["dst_ip"] = ".".join(str(b) for b in raw_sa[4:8])
            except ValueError:
                pass
    return emitted


def _format_waf_pipe(
    ts: str,
    vendor: str,
    action: str,
    rule_id: str,
    client_ip: str,
    method: str,
    host: str,
    uri: str,
    status: str,
    ua: str,
    msg: str,
    raw_line: str = "",
) -> str:
    clean = lambda s: str(s or "").replace("|", "/").replace("\n", " ").strip()
    parts = [
        clean(ts),
        clean(vendor),
        clean(action).upper(),
        clean(rule_id),
        clean(client_ip),
        clean(method).upper(),
        clean(host),
        clean(uri),
        clean(status),
        clean(ua)[:80],
        clean(msg)[:160],
    ]
    if raw_line:
        parts.append(str(raw_line).replace("\n", " ").replace("\r", " ")[:1024])
    return "|".join(parts)


def _format_fw_pipe(
    ts: str,
    vendor: str,
    action: str,
    src_ip: str,
    src_port: str,
    dst_ip: str,
    dst_port: str,
    proto: str,
    host: str,
    rule: str,
    snippet: str,
) -> str:
    clean = lambda s: str(s or "").replace("|", "/").replace("\n", " ").strip()
    return "|".join([
        clean(ts),
        clean(vendor),
        clean(action).upper(),
        clean(src_ip),
        clean(src_port),
        clean(dst_ip),
        clean(dst_port),
        clean(proto).upper(),
        clean(host),
        clean(rule),
        str(snippet or "").replace("\n", " ").replace("\r", " ").strip()[:512],
    ])


def _normalize_json_object(obj: Dict[str, Any], raw: str) -> Optional[List[Tuple[str, str]]]:
    # 0. ECS / Normalized JSONL (event.dataset / observer.type: waf, firewall, edr)
    ev_obj = obj.get("event") if isinstance(obj.get("event"), dict) else {}
    obs_obj = obj.get("observer") if isinstance(obj.get("observer"), dict) else {}
    dataset = str(ev_obj.get("dataset") or obs_obj.get("type") or "").strip().lower()
    host_obj = obj.get("host")
    ecs_host = str(
        ((host_obj.get("hostname") or host_obj.get("name")) if isinstance(host_obj, dict) else host_obj)
        or obj.get("hostname")
        or obj.get("Computer")
        or "collected-host"
    ).strip()
    ecs_ts = _clean_ts(obj.get("@timestamp") or obj.get("timestamp") or obj.get("UtcTime"))

    if dataset == "waf" or (isinstance(obj.get("waf"), dict) and isinstance(obj.get("http"), dict)):
        cip = str((obj.get("client") or {}).get("ip") or (obj.get("source") or {}).get("ip") or "").strip()
        req = (obj.get("http") or {}).get("request") or {}
        resp = (obj.get("http") or {}).get("response") or {}
        method = str(req.get("method") or "GET").upper()
        status = str(resp.get("status_code") or "200")
        u_obj = obj.get("url") or {}
        u_path = str(u_obj.get("path") or "/")
        u_query = str(u_obj.get("query") or "")
        uri = f"{u_path}?{u_query}" if u_query else u_path
        waf_act = str((obj.get("waf") or {}).get("action") or "LOG").upper()
        rule_obj = obj.get("rule") or {}
        rule_id = str(rule_obj.get("id") or rule_obj.get("name") or "-")
        msg = str(obj.get("message") or rule_obj.get("name") or waf_act)
        if cip:
            return [("WAF", _format_waf_pipe(ecs_ts, str(obs_obj.get("name") or "ecs-waf"), waf_act, rule_id, cip, method, ecs_host, uri, status, "-", msg, raw_line=raw))]

    if dataset == "firewall" or (
        isinstance(obj.get("source"), dict)
        and isinstance(obj.get("destination"), dict)
        and isinstance(obj.get("network"), dict)
    ):
        src_o = obj.get("source") or {}
        dst_o = obj.get("destination") or {}
        sip = str(src_o.get("ip") or "").strip()
        dip = str(dst_o.get("ip") or "").strip()
        if sip and dip:
            spt = str(src_o.get("port") or 0)
            dpt = str(dst_o.get("port") or 0)
            proto = str((obj.get("network") or {}).get("transport") or "TCP").upper()
            ev_act = str(ev_obj.get("action") or "").lower()
            fw_act = "DENY" if any(k in ev_act for k in ("deny", "block", "drop", "reject")) else "ALLOW"
            rule_name = str((obj.get("rule") or {}).get("name") or (obj.get("rule") or {}).get("id") or "fw-rule")
            return [("FIREWALL", _format_fw_pipe(ecs_ts, str(obs_obj.get("name") or "ecs-fw"), fw_act, sip, spt, dip, dpt, proto, ecs_host, rule_name, raw[:512]))]

    if dataset == "edr" and ("authentication" in (ev_obj.get("category") or []) or isinstance(obj.get("authentication"), dict)):
        user_o = obj.get("user")
        uname = str((user_o.get("name") if isinstance(user_o, dict) else user_o) or "unknown")
        sip = str((obj.get("source") or {}).get("ip") or "127.0.0.1")
        auth_o = obj.get("authentication") or {}
        auth_res = str(auth_o.get("result") or "success").lower()
        auth_meth = str(auth_o.get("method") or "publickey").lower()
        ev_act = str(ev_obj.get("action") or "").lower()
        pid = int((obj.get("process") or {}).get("pid") or 0)
        if "logout" in ev_act or "close" in ev_act:
            return [("AUTH", f"{ecs_ts} {ecs_host} sshd[{pid}]: pam_unix(sshd:session): session closed for user {uname}")]
        verb = f"Failed {auth_meth}" if "fail" in auth_res or "deny" in auth_res else f"Accepted {auth_meth}"
        return [("AUTH", f"{ecs_ts} {ecs_host} sshd[{pid}]: {verb} for {uname} from {sip} port 22 ssh2")]

    # 1. Native Sysmon Linux / Windows Sysmon JSONL (pass through cleanly)
    if "EventID" in obj or "SysmonForLinux" in obj or obj.get("EventType") in ("ProcessCreate", "NetworkConnect", "FileCreate"):
        eid = int(obj.get("EventID") or 0)
        # Windows Security 4624/4625 Auth events -> map into AUTH syslog so SSH/brute/account pivots correlate cleanly
        if eid in (4624, 4625):
            ts = _clean_ts(obj.get("UtcTime") or obj.get("TimeCreated") or obj.get("@timestamp"))
            host = str(obj.get("Computer") or "win-host")
            user = str(obj.get("TargetUserName") or obj.get("User") or "unknown")
            ip = str(obj.get("IpAddress") or obj.get("SourceIp") or "127.0.0.1")
            if eid == 4625:
                return [("AUTH", f"{ts} {host} sshd[4625]: Failed password for {user} from {ip} port 0 ssh2")]
            return [("AUTH", f"{ts} {host} sshd[4624]: Accepted password for {user} from {ip} port 0 ssh2")]
        # Windows 4688 (ProcessCreate) / 4104 (PowerShell ScriptBlockText) -> normalize into EventID 1 Sysmon format
        if eid in (4688, 4104):
            ts = _clean_ts(obj.get("UtcTime") or obj.get("TimeCreated") or obj.get("@timestamp"))
            cmd = str(obj.get("ScriptBlockText") or obj.get("CommandLine") or "")
            img = str(obj.get("NewProcessName") or obj.get("Image") or ("powershell.exe" if eid == 4104 else "proc"))
            ev = {
                "UtcTime": ts,
                "EventID": 1,
                "EventType": "ProcessCreate",
                "Computer": str(obj.get("Computer") or "win-host"),
                "User": str(obj.get("SubjectUserName") or obj.get("User") or "SYSTEM"),
                "ProcessId": int(obj.get("NewProcessId") or obj.get("ProcessId") or 0),
                "ParentProcessId": int(obj.get("ParentProcessId") or 0),
                "Image": img,
                "CommandLine": cmd,
                "ParentImage": str(obj.get("ParentProcessName") or ""),
            }
            return [("SYSMON", json.dumps(ev))]
        return [("SYSMON", raw[:4096])]

    # 2. Cloudflare WAF / HTTP Logpush JSON
    if "ClientIP" in obj and ("ClientRequestURI" in obj or "EdgeResponseStatus" in obj):
        ts = _clean_ts(obj.get("EdgeStartTimestamp") or obj.get("Timestamp"))
        ip = str(obj.get("ClientIP", ""))
        method = str(obj.get("ClientRequestMethod") or "GET")
        host = str(obj.get("ClientRequestHost") or obj.get("ZoneName") or "cf-edge")
        uri = str(obj.get("ClientRequestURI") or "/")
        status = str(obj.get("EdgeResponseStatus") or "200")
        ua = str(obj.get("ClientRequestUserAgent") or "-")
        action = str(
            obj.get("SecurityAction")
            or obj.get("WAFAction")
            or (obj.get("FirewallMatchesActions", ["allow"])[0] if isinstance(obj.get("FirewallMatchesActions"), list) and obj.get("FirewallMatchesActions") else "")
            or "allow"
        )
        rule_id = str(
            obj.get("SecurityRuleID")
            or obj.get("WAFRuleID")
            or (obj.get("FirewallMatchesRuleIDs", [""])[0] if isinstance(obj.get("FirewallMatchesRuleIDs"), list) and obj.get("FirewallMatchesRuleIDs") else "")
            or "cf-waf"
        )
        msg = str(obj.get("SecurityRuleDescription") or action)
        return [("WAF", _format_waf_pipe(ts, "cloudflare", action, rule_id, ip, method, host, uri, status, ua, msg, raw_line=raw))]

    # 3. AWS WAF JSONL
    if "httpRequest" in obj and ("terminatingRuleId" in obj or "action" in obj):
        req = obj.get("httpRequest") or {}
        ts = _clean_ts(obj.get("timestamp"))
        ip = str(req.get("clientIp") or "")
        method = str(req.get("httpMethod") or "GET")
        uri = str(req.get("uri") or "/")
        args = str(req.get("args") or "")
        full_uri = f"{uri}?{args}" if args else uri
        host = "aws-waf"
        ua = "-"
        for h in req.get("headers") or []:
            if isinstance(h, dict):
                n = str(h.get("name", "")).lower()
                if n == "host":
                    host = str(h.get("value") or host)
                elif n == "user-agent":
                    ua = str(h.get("value") or ua)
        action = str(obj.get("action") or "ALLOW")
        rule_id = str(obj.get("terminatingRuleId") or "aws-waf")
        status = "403" if action.upper() == "BLOCK" else "200"
        return [("WAF", _format_waf_pipe(ts, "aws-waf", action, rule_id, ip, method, host, full_uri, status, ua, rule_id, raw_line=raw))]

    # 4. ModSecurity JSON Audit Log
    if "transaction" in obj and isinstance(obj["transaction"], dict):
        tx = obj["transaction"]
        req = tx.get("request") or {}
        resp = tx.get("response") or {}
        ts = _clean_ts(tx.get("time_stamp"))
        ip = str(tx.get("client_ip") or "")
        method = str(req.get("method") or "GET")
        uri = str(req.get("uri") or "/")
        headers = req.get("headers") or {}
        host = str(headers.get("Host") or headers.get("host") or tx.get("host_ip") or "modsec")
        ua = str(headers.get("User-Agent") or "-")
        status = str(resp.get("http_code") or "403")
        msgs = ((tx.get("messages") or [{}]) if isinstance(tx.get("messages"), list) and tx.get("messages") else [{}])
        rule_id = str((msgs[0].get("details") or {}).get("ruleId") or "modsec")
        msg = str(msgs[0].get("message") or "ModSecurity Match")
        action = "BLOCK" if status in ("403", "406", "400") else "LOG"
        return [("WAF", _format_waf_pipe(ts, "modsecurity", action, rule_id, ip, method, host, uri, status, ua, msg, raw_line=raw))]

    # 5. Wazuh / OSSEC JSONL (alerts.json)
    if "rule" in obj and isinstance(obj["rule"], dict) and ("agent" in obj or "data" in obj):
        ts = _clean_ts(obj.get("timestamp"))
        agent = obj.get("agent") or {}
        host = str(agent.get("name") or obj.get("location") or "wazuh-agent")
        rule = obj.get("rule") or {}
        data = obj.get("data") or {}
        syscheck = obj.get("syscheck") or {}
        desc = str(rule.get("description") or obj.get("full_log") or "Wazuh alert")
        mitres = rule.get("mitre", {}).get("id") or []
        mitre_txt = ",".join(mitres) if isinstance(mitres, list) else str(mitres)
        if syscheck.get("path"):
            ev = {
                "UtcTime": ts,
                "EventID": 11,
                "EventType": "FileCreate",
                "Computer": host,
                "User": str(syscheck.get("uname_after") or data.get("dstuser") or "root"),
                "ProcessId": int(data.get("pid") or 0),
                "Image": str(data.get("program_name") or "wazuh-fim"),
                "TargetFilename": str(syscheck["path"]),
                "annotation": f"Wazuh FIM ({rule.get('id')} {mitre_txt}): {desc}",
            }
            return [("SYSMON", json.dumps(ev))]
        if data.get("command") or data.get("cmd") or data.get("process"):
            ev = {
                "UtcTime": ts,
                "EventID": 1,
                "EventType": "ProcessCreate",
                "Computer": host,
                "User": str(data.get("srcuser") or data.get("dstuser") or "root"),
                "ProcessId": int(data.get("pid") or rule.get("id") or 1),
                "ParentProcessId": int(data.get("ppid") or 0),
                "Image": str(data.get("process") or data.get("program_name") or "/bin/sh"),
                "CommandLine": str(data.get("command") or data.get("cmd") or desc),
                "ParentImage": "",
                "annotation": f"Wazuh ({rule.get('id')} {mitre_txt}): {desc}",
            }
            return [("SYSMON", json.dumps(ev))]
        if data.get("dstip") and data.get("dstport"):
            ev = {
                "UtcTime": ts,
                "EventID": 3,
                "EventType": "NetworkConnect",
                "Computer": host,
                "User": str(data.get("srcuser") or "root"),
                "ProcessId": int(data.get("pid") or 0),
                "Image": str(data.get("program_name") or "network"),
                "DestinationIp": str(data["dstip"]),
                "DestinationPort": int(data.get("dstport") or 0),
                "annotation": f"Wazuh Net ({rule.get('id')}): {desc}",
            }
            return [("SYSMON", json.dumps(ev))]
        if data.get("srcip"):
            verb = "Failed password" if any(k in desc.lower() for k in ("fail", "invalid", "brute")) else "Accepted publickey"
            u = str(data.get("dstuser") or data.get("srcuser") or "root")
            return [("AUTH", f"{ts} {host} sshd[{rule.get('id', 100)}]: {verb} for {u} from {data['srcip']} port 22 ssh2")]

    # 6. Structured JSON Web Access Logs (Nginx JSON, Envoy, Traefik, Kong)
    if any(k in obj for k in ("remote_addr", "client_ip", "ClientAddr")) and any(k in obj for k in ("request_uri", "uri", "RequestPath", "path")):
        ts = _clean_ts(obj.get("time_iso8601") or obj.get("@timestamp") or obj.get("timestamp") or obj.get("StartUTC"))
        ip = str(obj.get("remote_addr") or obj.get("client_ip") or obj.get("ClientAddr") or "").split(":")[0]
        method = str(obj.get("request_method") or obj.get("method") or obj.get("RequestMethod") or "GET")
        uri = str(obj.get("request_uri") or obj.get("uri") or obj.get("RequestPath") or obj.get("path") or "/")
        status = str(obj.get("status") or obj.get("DownstreamStatus") or obj.get("response_code") or "200")
        ua = str(obj.get("http_user_agent") or obj.get("user_agent") or "-")
        host = str(obj.get("host") or obj.get("RequestHost") or "web-json")
        return [("WEB", f'{ip} - - [{_ts_to_clf(ts)}] "{method} {uri} HTTP/1.1" {status} 512 "-" "{ua}" host={host}')]

    # 7. Generic Endpoint EDR JSON (Elastic / CrowdStrike / SentinelOne / Defender aliases)
    proc_img = obj.get("process_executable") or obj.get("TargetFilename") or (obj.get("process") or {}).get("executable") or obj.get("ImageFileName")
    proc_cmd = obj.get("command_line") or obj.get("CommandLine") or (obj.get("process") or {}).get("command_line")
    if proc_img or proc_cmd:
        ts = _clean_ts(obj.get("@timestamp") or obj.get("timestamp") or obj.get("Timestamp"))
        host_obj = obj.get("host")
        host = str(((host_obj.get("hostname") or host_obj.get("name")) if isinstance(host_obj, dict) else host_obj) or obj.get("DeviceName") or obj.get("hostname") or "edr-host")
        user_obj = obj.get("user")
        user = str((user_obj.get("name") if isinstance(user_obj, dict) else user_obj) or obj.get("UserName") or obj.get("AccountName") or "unknown")
        ev = {
            "UtcTime": ts,
            "EventID": 1,
            "EventType": "ProcessCreate",
            "Computer": host,
            "User": user,
            "ProcessId": int((obj.get("process") or {}).get("pid") or obj.get("ProcessId") or 100),
            "ParentProcessId": int(((obj.get("process") or {}).get("parent") or {}).get("pid") or obj.get("ParentProcessId") or 0),
            "Image": str(proc_img or "edr-proc"),
            "CommandLine": str(proc_cmd or proc_img or ""),
            "ParentImage": str(((obj.get("process") or {}).get("parent") or {}).get("executable") or ""),
            "_raw_line": raw[:1024],
        }
        return [("SYSMON", json.dumps(ev))]

    # 8. Schema-agnostic semantic record fallback for generic JSONL objects
    return _map_generic_record(obj, raw)


def _split_ip_port(val: Any) -> Tuple[str, str]:
    s = str(val or "").strip()
    if ":" in s and not s.startswith("["):
        ip_p, pt = s.rsplit(":", 1)
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip_p) and pt.isdigit():
            return ip_p, pt
    return s, "0"


def _map_generic_record(obj: Dict[str, Any], raw: str, default_host: str = "") -> Optional[List[Tuple[str, str]]]:
    """Map arbitrary schema JSON/CSV/#Fields/KV records into canonical Witcher sections without hardcoding vendor layouts."""
    lk: Dict[str, Any] = {str(k).strip().lower(): v for k, v in obj.items() if k is not None}
    ts = _clean_ts(
        lk.get("timestamp")
        or lk.get("@timestamp")
        or lk.get("ts")
        or lk.get("time")
        or lk.get("utctime")
        or lk.get("timecreated")
        or lk.get("datetime")
        or lk.get("date")
    )
    host_raw = (
        lk.get("host")
        or lk.get("hostname")
        or lk.get("computer")
        or lk.get("devicename")
        or lk.get("server")
        or lk.get("node")
        or default_host
    )
    if isinstance(host_raw, dict):
        host_raw = host_raw.get("name") or host_raw.get("hostname")
    host = str(host_raw or "collected-host").strip()

    details = str(lk.get("details") or lk.get("msg") or lk.get("message") or "").strip()
    cmd = str(lk.get("command_line") or lk.get("cmdline") or lk.get("cmd") or "").strip()
    inline_kv = _parse_kv_pairs(f"{cmd} {details} {raw}") if ("=" in cmd or "=" in details) else {}

    action = str(lk.get("action") or lk.get("disposition") or lk.get("verdict") or lk.get("waf_action") or "").strip().upper()
    ev_type = str(lk.get("event_type") or lk.get("eventtype") or lk.get("type") or lk.get("category") or "").strip().upper()

    # Firewall / Netflow semantic match
    raw_src = lk.get("src_ip:src_port") or lk.get("src_ip") or lk.get("srcip") or lk.get("src") or inline_kv.get("src")
    raw_dst = lk.get("dst_ip:dst_port") or lk.get("dst_ip") or lk.get("dstip") or lk.get("dst") or inline_kv.get("dst")
    if raw_src and raw_dst and action in ("ALLOW", "DENY", "DROP", "ACCEPT", "BLOCK", "REJECT", "PASS", "RESET"):
        sip, spt = _split_ip_port(raw_src)
        dip, dpt = _split_ip_port(raw_dst)
        spt = str(lk.get("src_port") or lk.get("srcport") or lk.get("spt") or spt or "0")
        dpt = str(lk.get("dst_port") or lk.get("dstport") or lk.get("dpt") or dpt or "0")
        proto = str(lk.get("proto") or lk.get("protocol") or "TCP").upper()
        rule = str(lk.get("rule") or lk.get("rule_id") or lk.get("policy") or "fw-rule")
        vendor = str(lk.get("device") or lk.get("vendor") or lk.get("firewall") or "firewall")
        return [("FIREWALL", _format_fw_pipe(ts, vendor, action, sip, spt, dip, dpt, proto, host, rule, raw[:512]))]

    # WAF / Proxy semantic match
    uri = str(lk.get("uri") or lk.get("url") or lk.get("path") or lk.get("request_uri") or "").strip()
    cip = str(lk.get("client_ip") or lk.get("clientip") or lk.get("remote_addr") or lk.get("src_ip") or lk.get("ip") or "").strip()
    rule_id = str(lk.get("rule_id") or lk.get("rule") or lk.get("waf_rule") or "").strip()
    status = str(lk.get("status") or lk.get("status_code") or lk.get("http_status") or "").strip()
    method = str(lk.get("method") or lk.get("http_method") or "GET").strip().upper()
    if uri and cip and (action or rule_id):
        waf_act = action or "LOG"
        waf_rule = rule_id or "-"
        st = status or ("403" if waf_act in ("BLOCK", "DENY", "DROP") else "200")
        vendor = str(lk.get("vendor") or lk.get("waf") or "waf")
        return [("WAF", _format_waf_pipe(ts, vendor, waf_act, waf_rule, cip, method, host, uri, st, "-", details or waf_rule, raw_line=raw))]
    if uri and cip and status.isdigit():
        return [("WEB", f'{cip} - - [{_ts_to_clf(ts)}] "{method} {uri} HTTP/1.1" {status} 512 "-" "-" host={host}')]

    # Endpoint EDR / Process / File / Network / Auth semantic match
    proc_name = str(lk.get("process") or lk.get("image") or lk.get("executable") or lk.get("comm") or "").strip()
    user = str(lk.get("user") or lk.get("username") or lk.get("account") or "unknown").strip()
    pid_raw = str(lk.get("pid") or lk.get("processid") or "0")
    ppid_raw = str(lk.get("ppid") or lk.get("parentprocessid") or "0")
    pid = int(pid_raw) if pid_raw.isdigit() else 0
    ppid = int(ppid_raw) if ppid_raw.isdigit() else 0

    is_explicit_auth = ev_type in ("AUTH", "LOGIN", "SSH", "AUTHENTICATION") or (
        not ev_type and ("Accepted " in f"{cmd} {details}" or "Failed password" in f"{cmd} {details}")
    )
    if is_explicit_auth:
        msg_body = f"{cmd} {details}".strip() or proc_name or "auth event"
        return [("AUTH", f"{ts} {host} {proc_name or 'sshd'}[{pid or 100}]: {msg_body}")]

    file_path = str(lk.get("targetfilename") or lk.get("path") or lk.get("file_path") or inline_kv.get("path") or "").strip()
    if (ev_type in ("FILE", "FILE_CREATE", "CREATE", "WRITE") or ("file_create" in cmd.lower() and file_path)) and file_path:
        fev = {
            "UtcTime": ts,
            "EventID": 11,
            "EventType": "FileCreate",
            "Computer": host,
            "User": user,
            "ProcessId": pid,
            "ParentProcessId": ppid,
            "Image": proc_name or "edr-file",
            "TargetFilename": file_path,
            "Hashes": str(lk.get("sha256") or inline_kv.get("sha256") or ""),
            "FileSize": str(lk.get("size") or inline_kv.get("size") or ""),
            "annotation": details or cmd,
            "_raw_line": raw[:1024],
        }
        return [("SYSMON", json.dumps(fev))]

    dst_net = lk.get("dst_ip") or lk.get("destinationip") or lk.get("dst") or inline_kv.get("dst")
    if (ev_type in ("NETWORK", "NET", "CONNECT", "NETWORK_CONNECT") or ("outbound_connection" in cmd.lower() and dst_net)) and dst_net:
        dip, dpt = _split_ip_port(dst_net)
        if not dpt.isdigit() or dpt == "0":
            dpt = str(lk.get("dst_port") or lk.get("destinationport") or "0")
        nev = {
            "UtcTime": ts,
            "EventID": 3,
            "EventType": "NetworkConnect",
            "Computer": host,
            "User": user,
            "ProcessId": pid,
            "ParentProcessId": ppid,
            "Image": proc_name or "edr-net",
            "CommandLine": f"{cmd} {details}".strip(),
            "DestinationIp": dip,
            "DestinationPort": int(dpt) if str(dpt).isdigit() else 0,
            "Outcome": str(lk.get("result") or inline_kv.get("result") or ""),
            "annotation": details or cmd,
            "_raw_line": raw[:1024],
        }
        return [("SYSMON", json.dumps(nev))]

    if ev_type in ("PROCESS", "PROC", "EXEC", "PROCESS_CREATE") or proc_name or cmd:
        full_cmd = cmd or details or proc_name
        ev = {
            "UtcTime": ts,
            "EventID": 1,
            "EventType": "ProcessCreate",
            "Computer": host,
            "User": user,
            "ProcessId": pid,
            "ParentProcessId": ppid,
            "Image": proc_name or "edr-proc",
            "CommandLine": full_cmd,
            "ParentImage": "",
            "annotation": details or f"EDR ProcessCreate ({user}): {full_cmd[:140]}",
            "_raw_line": raw[:1024],
        }
        return [("SYSMON", json.dumps(ev))]

    return None


def _normalize_csv_line(line: str, state: AdapterStreamState) -> Optional[List[Tuple[str, str]]]:
    low = line.lower()
    # Dynamic CSV header detection for EVTX/EDR/WAF/Firewall CSV exports
    if state.csv_headers is None and ("," in line) and any(
        h in low for h in ("eventid", "commandline", "command_line", "targetfilename", "scriptblocktext", "utctime", "client_ip", "src_ip", "dst_ip")
    ):
        row = next(csv.reader([line]), [])
        state.csv_headers = [c.strip() for c in row]
        return []

    if state.csv_headers and "," in line:
        row = next(csv.reader([line]), [])
        if len(row) >= 3:
            rec = {state.csv_headers[i]: row[i] for i in range(min(len(state.csv_headers), len(row)))}
            norm_res = _normalize_json_object(rec, json.dumps(rec))
            if norm_res:
                return norm_res

    # Palo Alto PAN-OS TRAFFIC / THREAT syslog/CSV (headerless or syslog prefix)
    if ",TRAFFIC," in line or ",THREAT," in line:
        parts = next(csv.reader([line]), [])
        if len(parts) >= 31:
            log_type = parts[3].strip().upper()
            ts = _clean_ts(parts[6] if parts[6] else parts[1])
            src_ip = parts[7].strip()
            dst_ip = parts[8].strip()
            rule = parts[11].strip() or log_type
            app = parts[14].strip() or "tcp"
            spt = parts[24].strip() or "0"
            dpt = parts[25].strip() or "0"
            proto = parts[29].strip() or app
            action = parts[30].strip().upper() or "ALLOW"
            host = parts[1].strip() or "pan-os"
            msg = parts[32].strip() if len(parts) > 32 and parts[32] else f"PAN-OS {log_type} {rule} ({app})"
            return [("FIREWALL", _format_fw_pipe(ts, "paloalto", action, src_ip, spt, dst_ip, dpt, proto, host, rule, msg))]

    return None


_FIELDS_HDR_RE = re.compile(r"^#\s*(?:fields?|columns)\s*:?\s+(.+)$", re.IGNORECASE)


def _normalize_fields_line(line: str, state: AdapterStreamState) -> Optional[List[Tuple[str, str]]]:
    """Parse dynamic # Fields: / #fields columnar logs (W3C, Zeek, EDR, WAF, Firewall)."""
    fm = _FIELDS_HDR_RE.match(line.strip())
    if fm:
        raw_cols = re.split(r"[\t\s]+", fm.group(1).strip())
        cols = [c.strip().lower() for c in raw_cols if c.strip()]
        if len(cols) >= 3:
            state.field_names = cols
            return []
    if state.field_names is None:
        return None
    if line.lstrip().startswith("#"):
        return []

    cols = state.field_names
    n = len(cols)
    if "\t" in line and len(line.split("\t")) >= n:
        vals = [v.strip() for v in line.split("\t", n - 1)]
    else:
        cmd_idx = next((i for i, c in enumerate(cols) if c in ("command_line", "cmdline", "cmd", "details", "message")), None)
        if cmd_idx is not None and cmd_idx < n - 1:
            prefix_parts = line.split(None, cmd_idx)
            if len(prefix_parts) == cmd_idx + 1:
                tail_count = n - 1 - cmd_idx
                rest = prefix_parts[-1]
                tail_cols = [c.lower() for c in cols[cmd_idx + 1 :]]
                if tail_count == 1 and tail_cols[0] in ("details", "message", "note", "info"):
                    vals = prefix_parts[:-1] + [rest, ""]
                else:
                    tail_split = rest.rsplit(None, tail_count)
                    if len(tail_split) == tail_count + 1:
                        vals = prefix_parts[:-1] + tail_split
                    else:
                        vals = line.split(None, n - 1)
            else:
                vals = line.split(None, n - 1)
        else:
            vals = line.split(None, n - 1)

    if len(vals) < min(3, n):
        return None
    rec = {cols[i]: vals[i] for i in range(min(len(cols), len(vals)))}
    return _map_generic_record(rec, line)


def _normalize_headerless_columnar(line: str, state: AdapterStreamState) -> Optional[List[Tuple[str, str]]]:
    """Schema-free fallback for space/KV logs without # Fields or vendor-specific JSON wrappers."""
    s = line.strip()
    if s.startswith("#"):
        return []

    # Fallback 1: Generic KV line with >= 3 k=v pairs
    kv = _parse_kv_pairs(s)
    if len(kv) >= 3:
        res = _map_generic_record(kv, s)
        if res is not None:
            return res

    # Fallback 2: Headerless timestamped columnar telemetry (FW, WAF/Web, or EDR)
    tm = re.match(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.+)$", s)
    if not tm:
        return None
    ts = _clean_ts(tm.group("ts"))
    toks = tm.group("rest").split()
    if len(toks) < 4:
        return None
    host = toks[0] if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", toks[0]) else "collected-host"

    # Firewall tokens: action + two IP(:port) endpoints
    ip_port_toks = [t for t in toks if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", t)]
    act_tok = next((t.upper() for t in toks if t.upper() in ("ALLOW", "DENY", "DROP", "REJECT", "ACCEPT", "BLOCK", "PASS")), "")
    if act_tok and len(ip_port_toks) >= 2:
        sip, spt = _split_ip_port(ip_port_toks[0])
        dip, dpt = _split_ip_port(ip_port_toks[1])
        proto = next((t.upper() for t in toks if t.upper() in ("TCP", "UDP", "ICMP")), "TCP")
        rule_tok = next((kv[k] for k in ("rule", "policy", "rule_id") if k in kv), proto)
        return [("FIREWALL", _format_fw_pipe(ts, "fw-generic", act_tok, sip, spt, dip, dpt, proto, host, rule_tok, s[:512]))]

    # WAF / HTTP columnar tokens: IP + HTTP_METHOD + /uri + status
    method_idx = next((i for i, t in enumerate(toks) if t.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD")), None)
    if method_idx is not None and method_idx + 2 < len(toks):
        uri_tok = toks[method_idx + 1]
        status_tok = toks[method_idx + 2]
        ip_tok = next((t for t in toks[:method_idx] if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", t)), "")
        if ip_tok and uri_tok.startswith("/") and status_tok.isdigit():
            waf_act = toks[method_idx + 3].upper() if len(toks) > method_idx + 3 else ""
            rule_tok = toks[method_idx + 4] if len(toks) > method_idx + 4 else "-"
            msg_tok = " ".join(toks[method_idx + 5 :]) if len(toks) > method_idx + 5 else ""
            if waf_act in ("BLOCK", "DENY", "ALLOW", "DETECT", "LOG", "MONITOR", "COUNT", "BYPASS", "CHALLENGE"):
                return [
                    ("WAF", _format_waf_pipe(ts, "waf-generic", waf_act, rule_tok, ip_tok, toks[method_idx].upper(), host, uri_tok, status_tok, "-", msg_tok or rule_tok, raw_line=s))
                ]
            return [("WEB", f'{ip_tok} - - [{_ts_to_clf(ts)}] "{toks[method_idx].upper()} {uri_tok} HTTP/1.1" {status_tok} 512 "-" "-" host={host}')]

    # Endpoint EDR columnar tokens without # Fields: host EV_TYPE user pid ppid proc cmd...
    if len(toks) >= 6 and toks[1].upper() in ("PROCESS", "PROC", "EXEC", "NETWORK", "NET", "FILE", "AUTH"):
        ev_type = toks[1].upper()
        user_tok = toks[2]
        pid_tok = toks[3] if toks[3].isdigit() else "0"
        ppid_tok = toks[4] if toks[4].isdigit() else "0"
        proc_tok = toks[5]
        rest_cmd = " ".join(toks[6:]) if len(toks) > 6 else proc_tok
        return _map_generic_record(
            {
                "timestamp": ts,
                "host": host,
                "event_type": ev_type,
                "user": user_tok,
                "pid": pid_tok,
                "ppid": ppid_tok,
                "process": proc_tok,
                "command_line": rest_cmd,
            },
            s,
            default_host=host,
        )

    return None


def normalize_log_line(line: str, source_name: str, state: AdapterStreamState) -> Optional[List[Tuple[str, str]]]:
    """Classify and normalize one streaming log line into canonical Witcher section tuples."""
    s = line.lstrip()
    if not s:
        return None

    # 1. JSON Lines (Sysmon, Cloudflare WAF, AWS WAF, ModSecurity JSON, Wazuh, Web JSON, EDR)
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            res = _normalize_json_object(obj, s)
            if res is not None:
                return res

    # 2. Linux auditd raw records (type=SYSCALL / EXECVE / PROCTITLE / PATH / SOCKADDR)
    if "type=" in s[:40] and "msg=audit(" in s:
        res = _normalize_auditd_line(s, state)
        if res is not None:
            return res

    # 3. ModSecurity Nginx/Apache error line
    if "ModSecurity:" in line:
        mm = _MODSEC_ERR_RE.search(line)
        if mm:
            cm = _MODSEC_CLIENT_RE.search(line)
            cip = cm.group(1) if cm else "0.0.0.0"
            act = "BLOCK" if "access denied" in (mm.group("action") or "").lower() else "LOG"
            ts = mm.group("ts").replace("/", "-").replace(" ", "T") + "Z"
            return [(
                "WAF",
                _format_waf_pipe(
                    ts,
                    "modsecurity",
                    act,
                    mm.group("id") or "modsec",
                    cip,
                    "GET",
                    mm.group("host") or source_name,
                    mm.group("uri") or "/",
                    "403" if act == "BLOCK" else "200",
                    "-",
                    mm.group("msg") or "ModSecurity Match",
                    raw_line=line,
                ),
            )]

    # 3b. Native Nginx error log line
    nm = _NGINX_ERR_RE.search(line)
    if nm:
        ts = nm.group("ts").replace("/", "-").replace(" ", "T") + "Z"
        msg_raw = (nm.group("msg") or "").strip()
        msg_l = msg_raw.lower()
        lvl_l = (nm.group("lvl") or "").lower()
        st = "403" if "forbidden" in msg_l else ("400" if "invalid request" in msg_l else ("404" if "no such file" in msg_l else ("200" if lvl_l == "warn" else ("502" if ("upstream" in msg_l or "connect() failed" in msg_l) else "500"))))
        srv = nm.group("srv") or source_name or "nginx"
        up_raw = (nm.group("upstream") or "").strip()
        up_tok = f' upstream={up_raw}' if up_raw else ""
        safe_msg = msg_raw.replace('"', "'")[:140]
        return [(
            "WEB",
            f'{nm.group("ip")} - - [{_ts_to_clf(ts)}] "{nm.group("method").upper()} {nm.group("uri")} HTTP/1.1" {st} 0 "-" "nginx-error:{nm.group("lvl")}" host={srv}{up_tok} err="{safe_msg}"',
        )]

    # 4. Linux UFW / iptables / nftables kernel syslog
    um = _UFW_IPTABLES_RE.search(line)
    if um:
        raw_act = (um.group("ufw_act") or ("BLOCK" if "block" in line.lower() or "drop" in line.lower() else "ACCEPT")).upper()
        return [(
            "FIREWALL",
            _format_fw_pipe(
                _clean_ts(um.group("ts")),
                "ufw-iptables",
                raw_act,
                um.group("src"),
                um.group("spt") or "0",
                um.group("dst"),
                um.group("dpt") or "0",
                um.group("proto"),
                um.group("host"),
                f"in={um.group('in_if')} out={um.group('out_if')}",
                line[:200],
            ),
        )]

    # 5. FortiGate KV syslog (srcip= + dstip= + action=)
    if "srcip=" in line and "dstip=" in line and ("devname=" in line or "logid=" in line):
        kv = _parse_kv_pairs(line)
        ts = f"{kv.get('date', '')}T{kv.get('time', '')}Z".strip("TZ") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if "T" in ts and not ts.startswith("T"):
            ts = f"{kv['date']}T{kv['time']}Z"
        act = kv.get("action") or kv.get("utmaction") or "deny"
        return [(
            "FIREWALL",
            _format_fw_pipe(
                ts,
                "fortigate",
                act,
                kv.get("srcip", ""),
                kv.get("srcport", "0"),
                kv.get("dstip", ""),
                kv.get("dstport", "0"),
                kv.get("service") or kv.get("proto") or "tcp",
                kv.get("devname") or "fortigate",
                kv.get("policyname") or kv.get("attack") or kv.get("subtype") or "fg-policy",
                line[:200],
            ),
        )]

    # 6. pfSense / OPNsense filterlog CSV
    pm = _PFSENSE_FILTERLOG_RE.search(line)
    if pm:
        cols = pm.group("csv").split(",")
        if len(cols) >= 18 and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", cols[16]) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", cols[17]):
            act = cols[6] if cols[6] in ("block", "pass", "reject") else "block"
            proto = cols[15] if len(cols) > 15 else "tcp"
            spt = cols[18] if len(cols) > 18 else "0"
            dpt = cols[19] if len(cols) > 19 else "0"
            return [(
                "FIREWALL",
                _format_fw_pipe(_clean_ts(pm.group("ts")), "pfsense", act, cols[16], spt, cols[17], dpt, proto, pm.group("host"), f"rule:{cols[0]}", line[:200]),
            )]

    # 7. AWS VPC Flow Logs
    vm = _VPC_FLOW_RE.match(s)
    if vm:
        pnum = vm.group("proto")
        proto = {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(pnum, pnum)
        return [(
            "FIREWALL",
            _format_fw_pipe(
                _clean_ts(vm.group("start")),
                "vpc-flow",
                vm.group("action"),
                vm.group("src"),
                vm.group("spt"),
                vm.group("dst"),
                vm.group("dpt"),
                proto,
                vm.group("eni"),
                f"acct:{vm.group('acct')}",
                line[:180],
            ),
        )]

    # 8. Dynamic # Fields / #fields columnar logs (W3C, Zeek, EDR, WAF, Firewall)
    fres = _normalize_fields_line(s, state)
    if fres is not None:
        return fres

    # 9. CSV / PAN-OS / EVTX CSV exports
    if "," in s:
        res = _normalize_csv_line(s, state)
        if res is not None:
            return res

    # 10. Headerless columnar / generic KV telemetry fallback
    gres = _normalize_headerless_columnar(s, state)
    if gres is not None:
        return gres

    # 11. Native Linux Auth / Syslog
    if _SYSLOG_AUTH_RE.search(line):
        return [("AUTH", line)]

    return None
