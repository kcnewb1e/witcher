"""Cross-mapping between kill-chain observations and MITRE ATT&CK, OWASP, and NIST."""

from __future__ import annotations

import re
from typing import Dict, List, Tuple
from .models import KillChainStage, TTPMapping


STAGE_TTP_DEFAULTS: Dict[KillChainStage, TTPMapping] = {
    KillChainStage.INITIAL_ACCESS: TTPMapping(
        mitre=[],
        owasp=["A01:2021", "A03:2021"],
        nist=["SI-4", "SC-7"],
    ),
    KillChainStage.POST_EXPLOIT: TTPMapping(
        mitre=[],
        owasp=["A03:2021"],
        nist=["SI-3", "SI-4"],
    ),
    KillChainStage.PRIVILEGE_ESCALATION: TTPMapping(
        mitre=["T1548.001", "T1068"],
        owasp=["A01:2021"],
        nist=["AC-6", "SI-4"],
    ),
    KillChainStage.EXFILTRATION: TTPMapping(
        mitre=[],
        owasp=["A01:2021", "A04:2021"],
        nist=["SC-7", "AC-4", "SI-4"],
    ),
    KillChainStage.LATERAL_MOVEMENT: TTPMapping(
        mitre=["T1021.004"],
        owasp=["A07:2021"],
        nist=["AC-2", "IA-2"],
    ),
    KillChainStage.PERSISTENCE: TTPMapping(
        mitre=[],
        owasp=["A05:2021"],
        nist=["CM-7", "SI-7"],
    ),
    KillChainStage.COVERING_TRACKS: TTPMapping(
        mitre=["T1070.002", "T1070.003"],
        owasp=["A09:2021"],
        nist=["AU-9", "AU-6"],
    ),
    KillChainStage.BENIGN_NOISE: TTPMapping(),
}


def map_ttp(stage: KillChainStage, technique_hint: str = "") -> TTPMapping:
    """Return behavior-grounded MITRE ATT&CK, OWASP, and NIST tags for a kill-chain stage."""
    base = STAGE_TTP_DEFAULTS.get(stage, TTPMapping()).model_copy(deep=True)
    hint = (technique_hint or "").lower()

    if "blocked" in hint and "threat" not in hint:
        return TTPMapping(mitre=[], owasp=[], nist=["SC-7", "SI-4"])

    if stage == KillChainStage.INITIAL_ACCESS and not hint:
        base.mitre.append("T1190")
    if stage == KillChainStage.POST_EXPLOIT and not hint:
        base.mitre.append("T1059.004")

    if stage == KillChainStage.POST_EXPLOIT and (
        re.search(r"(?:^|[\s/;|&(])(?:sh|bash|dash|zsh|ash)(?:\s|$)", hint)
        or "webshell" in hint
        or "cmd=" in hint
        or "shell_exec" in hint
    ):
        if "T1059.004" not in base.mitre:
            base.mitre.append("T1059.004")
    if ("curl" in hint or "wget" in hint or "download" in hint or "t1105" in hint or "staged_bin" in hint) and "T1105" not in base.mitre:
        if not any(fl in hint for fl in ("-x post", "--data", " -t ", " -d ", " -f ", "--upload", "--post")):
            base.mitre.append("T1105")
    if re.search(r"(?<![\w/.-])(?:whoami|id)(?![\w/.=-])", hint) and "T1033" not in base.mitre:
        base.mitre.append("T1033")
    if re.search(r"(?<![\w-])(?:chmod|chown)(?![\w-])", hint) and "T1222.002" not in base.mitre:
        base.mitre.append("T1222.002")
    if any(k in hint for k in ("uname", "enum", "getcap", "sudo -l", "linpeas")) and "T1082" not in base.mitre:
        base.mitre.append("T1082")

    if "ssh" in hint and "T1021.004" not in base.mitre:
        base.mitre.append("T1021.004")
    if "docker" in hint and "T1611" not in base.mitre:
        base.mitre.append("T1611")
    if ("chmod +s" in hint or "chmod u+s" in hint or "4755" in hint or "suid" in hint) and "T1548.001" not in base.mitre:
        base.mitre.append("T1548.001")
    if ("cron" in hint or "@reboot" in hint) and "T1053.003" not in base.mitre:
        base.mitre.append("T1053.003")
    if "preload" in hint and "T1574.006" not in base.mitre:
        base.mitre.append("T1574.006")
    if ("sudo" in hint or "ops-sync" in hint) and "T1548.003" not in base.mitre:
        base.mitre.append("T1548.003")
    if ("base64" in hint or "b64decode" in hint) and "T1132.001" not in base.mitre:
        base.mitre.append("T1132.001")
    if ("split" in hint or "chunk" in hint) and "T1030" not in base.mitre:
        base.mitre.append("T1030")
    if (re.search(r"(?:mysqldump|pg_dump|tar\s+-[a-z]*c|sqlite3\s+.*dump)", hint)) and "T1560" not in base.mitre:
        base.mitre.append("T1560")
    if ("into outfile" in hint or "into%20outfile" in hint or "webshell" in hint) and "T1505.003" not in base.mitre:
        base.mitre.append("T1505.003")
    if "timestomp" in hint and "T1070.006" not in base.mitre:
        base.mitre.append("T1070.006")
    if "masquerade" in hint and "T1036" not in base.mitre:
        base.mitre.append("T1036")
    if "memfd" in hint and "T1620" not in base.mitre:
        base.mitre.append("T1620")
    if any(k in hint for k in ("process_injection", "process injection", "ptrace_inject", "rwx_injection")) and "T1055" not in base.mitre:
        base.mitre.append("T1055")
    if ("pam_exec" in hint or "pam.d" in hint) and "T1556" not in base.mitre:
        base.mitre.append("T1556")
    if ("udev" in hint or "/etc/udev" in hint) and "T1546.017" not in base.mitre:
        base.mitre.append("T1546.017")
    if ("cve-" in hint or "nf_tables" in hint or "userns" in hint or "kernel" in hint) and "T1068" not in base.mitre:
        base.mitre.append("T1068")
    if ("socat" in hint or "forwarder" in hint or "tunnel" in hint or "127.0.0.1:" in hint or "socks" in hint) and "T1090" not in base.mitre:
        base.mitre.append("T1090")
    if ("shred" in hint or "truncate" in hint or "unlink" in hint) and "T1070.004" not in base.mitre:
        base.mitre.append("T1070.004")
    if ("truncate" in hint or "/var/log/" in hint or "wtmp" in hint) and "T1070.002" not in base.mitre:
        base.mitre.append("T1070.002")
    if ("histfile" in hint or "histsize" in hint) and "T1070.003" not in base.mitre:
        base.mitre.append("T1070.003")
    if ("ffuf" in hint or "wpscan" in hint or "gobuster" in hint or "fuzz" in hint) and "T1595.003" not in base.mitre:
        base.mitre.append("T1595.003")
    if ("systemd" in hint or ".service" in hint) and "T1543.002" not in base.mitre:
        base.mitre.append("T1543.002")
    if ("portscan" in hint or "port scan" in hint) and "T1046" not in base.mitre:
        base.mitre.append("T1046")
    if (
        "waf_bypass" in hint
        or "waf_detect" in hint
        or re.search(r"\b(?:93[02]|94[12])\d{3}\b", hint)
        or re.search(r"\bsqli\b|\brce\b|exploit", hint)
    ) and "T1190" not in base.mitre:
        base.mitre.append("T1190")
    if ("powershell" in hint or "scriptblock" in hint or "encodedcommand" in hint) and "T1059.001" not in base.mitre:
        base.mitre.append("T1059.001")
    if ("4624" in hint or "4625" in hint or "accepted password" in hint) and "T1078" not in base.mitre:
        base.mitre.append("T1078")
    if ("exfil" in hint or "t1041" in hint or "-x post" in hint or "--data" in hint or " -t " in hint or "outbound_c2" in hint) and "T1041" not in base.mitre:
        base.mitre.append("T1041")
    if ("exfil_alt" in hint or "dns_exfil" in hint or "icmp_exfil" in hint) and "T1048" not in base.mitre:
        base.mitre.append("T1048")
    if ("c2_domain" in hint or "http_c2" in hint) and "T1071" not in base.mitre:
        base.mitre.append("T1071")
    if ("idor" in hint or "bola" in hint or "t1087" in hint) and "T1087" not in base.mitre:
        base.mitre.append("T1087")
        if "API1:2023" not in base.owasp:
            base.owasp.append("API1:2023")
    if ("bulk_export" in hint or "http_export" in hint or "t1530" in hint) and "T1530" not in base.mitre:
        base.mitre.append("T1530")
    return base


ATTACK_CATALOG_VERSION = "witcher-attack-catalog 1.0 (ATT&CK Enterprise technique IDs; upstream matrix release not pinned)"

ATTACK_CATALOG: Dict[str, Tuple[str, str, str]] = {
    "T1190": ("Exploit Public-Facing Application", "Initial Access", "exploit-pattern request seen by WAF/web log; success needs backend execution evidence"),
    "T1105": ("Ingress Tool Transfer", "Command and Control", "download command or transfer record retrieving an external file onto the host"),
    "T1059.004": ("Unix Shell", "Execution", "shell interpreter process creation"),
    "T1059.001": ("PowerShell", "Execution", "PowerShell process or script-block event"),
    "T1033": ("System Owner/User Discovery", "Discovery", "whoami or id command execution"),
    "T1082": ("System Information Discovery", "Discovery", "uname/enumeration command execution"),
    "T1222.002": ("Linux and Mac File and Directory Permissions Modification", "Defense Evasion", "chmod or chown command execution"),
    "T1055": ("Process Injection", "Defense Evasion", "ptrace or anonymous RWX memory injection evidence"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration", "upload command or transfer metadata linking data to a destination"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration", "non-C2 protocol transfer evidence"),
    "T1046": ("Network Service Discovery", "Discovery", "at least 3 distinct ports or 5 denied connections from one source"),
    "T1071": ("Application Layer Protocol", "Command and Control", "outbound application-layer connection (potential C2, not confirmed)"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement", "SSH session linked to the compromise chain"),
    "T1548.001": ("Setuid and Setgid", "Privilege Escalation", "SUID/SGID bit set or abused"),
    "T1548.003": ("Sudo and Sudo Caching", "Privilege Escalation", "sudo usage to switch account"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation", "kernel/CVE exploit indicator"),
    "T1053.003": ("Cron", "Persistence", "cron entry creation or modification"),
    "T1543.002": ("Systemd Service", "Persistence", "systemd unit creation or modification"),
    "T1546.017": ("Udev Rules", "Persistence", "udev rule creation"),
    "T1098.004": ("SSH Authorized Keys", "Persistence", "authorized_keys modification"),
    "T1505.003": ("Web Shell", "Persistence", "web-accessible script written or executed"),
    "T1070.002": ("Clear Linux or Mac System Logs", "Defense Evasion", "log truncation or removal"),
    "T1070.003": ("Clear Command History", "Defense Evasion", "history clearing command"),
    "T1070.004": ("File Deletion", "Defense Evasion", "file shredding or deletion"),
    "T1070.006": ("Timestomp", "Defense Evasion", "mtime/ctime divergence"),
    "T1036": ("Masquerading", "Defense Evasion", "process name differs from executable path"),
    "T1620": ("Reflective Code Loading", "Defense Evasion", "memfd or deleted executable"),
    "T1090": ("Proxy", "Command and Control", "forwarder/tunnel process"),
    "T1132.001": ("Standard Encoding", "Command and Control", "base64 encoding in transfer pipeline"),
    "T1030": ("Data Transfer Size Limits", "Exfiltration", "chunking command such as split"),
    "T1560": ("Archive Collected Data", "Collection", "dump or archive command"),
    "T1595.003": ("Wordlist Scanning", "Reconnaissance", "directory/plugin fuzzing burst"),
    "T1110": ("Brute Force", "Credential Access", "repeated authentication failures"),
    "T1078": ("Valid Accounts", "Defense Evasion", "successful authentication with an account"),
    "T1136.001": ("Local Account", "Persistence", "local account creation"),
    "T1574.006": ("Dynamic Linker Hijacking", "Persistence", "LD_PRELOAD or ld.so.preload change"),
    "T1556": ("Modify Authentication Process", "Credential Access", "PAM configuration change"),
    "T1611": ("Escape to Host", "Privilege Escalation", "container escape indicator"),
    "T1087": ("Account / Entity Discovery (BOLA/IDOR)", "Discovery", "sequential object/customer ID enumeration across API endpoints"),
    "T1530": ("Data from Information Repository", "Collection", "HTTP 200 bulk query/CSV export download with high response byte volume"),
}


def explain_ttp(mitre_ids: List[str]) -> Dict[str, str]:
    """Return per-technique name, tactic and the evidence class that justifies the mapping."""
    out: Dict[str, str] = {}
    for tid in mitre_ids:
        meta = ATTACK_CATALOG.get(tid)
        out[tid] = (
            f"{meta[0]} [{meta[1]}]: requires {meta[2]}"
            if meta
            else "uncataloged technique ID: manual review required"
        )
    return out
