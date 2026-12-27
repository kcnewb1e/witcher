"""IOC classification, defanging, pseudo-IP filtering, and known-good OSS library detection.

Prevents false positives in static artifact analysis:
- Separates C2/suspicious endpoints from CDN downloads, OSS docs, GitHub releases, and social links.
- Drops XML schema namespace URLs and version-string pseudo-IPs (e.g. 1.47.0.0, 1.0.0.0).
- Distinguishes benign app configs from genuine OS sensitive/persistence paths.
- Identifies known-good open-source compression/crypto libraries (e.g. liblzma/XZ Utils, zlib, OpenSSL).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

_XML_SCHEMA_SUBSTRS = (
    "schemas.microsoft.com",
    "www.w3.org",
    "schemas.xmlsoap.org",
    "schemas.openxmlformats.org",
    "schemas.android.com",
    "ns.adobe.com",
    "ns.google.com",
    "purl.org",
    "crl.microsoft.com",
    "ocsp.digicert.com",
    "www.digicert.com",
    "crl.digicert.com",
    "crl3.digicert.com",
    "crl4.digicert.com",
    "cacerts.digicert.com",
    "digicert.com",
    "crl.thawte.com",
    "ocsp.thawte.com",
    "thawte.com",
    "ts-aia.ws.symantec.com",
    "ts-crl.ws.symantec.com",
    "ts-ocsp.ws.symantec.com",
    "symantec.com/tss",
    "verisign.com",
    "globalsign.com",
    "sectigo.com",
    "www.avast.com",
    "/xml/schemas/",
    ".crl",
    ".crt",
    "/ocsp",
    "xmlns",
)

_DOCS_OSS_DOMAINS = (
    "tukaani.org",
    "zlib.net",
    "openssl.org",
    "gnu.org",
    "gcc.gnu.org",
    "mingw-w64.org",
    "python.org",
    "nodejs.org",
    "microsoft.com",
    "docs.microsoft.com",
    "learn.microsoft.com",
    "dotnet.microsoft.com",
    "mozilla.org",
    "ietf.org",
    "wikipedia.org",
    "stackoverflow.com",
    "freedesktop.org",
    "kernel.org",
    "unicode.org",
    "apache.org",
    "boost.org",
    "sqlite.org",
    "curl.se",
    "facebook.github.io",
)

_SOCIAL_DOMAINS = (
    "youtube.com",
    "youtu.be",
    "discord.gg",
    "discord.com",
    "discordapp.com",
    "boosty.to",
    "patreon.com",
    "twitter.com",
    "x.com",
    "vk.com",
    "reddit.com",
    "twitch.tv",
    "steamcommunity.com",
    "store.steampowered.com",
    "instagram.com",
    "tiktok.com",
    "t.me",
)

_REPO_DOMAINS = (
    "github.com",
    "raw.githubusercontent.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "npmjs.org",
    "pypi.org",
    "nuget.org",
    "crates.io",
)

_CDN_DOWNLOAD_PATTERNS = (
    "workers.dev",
    "pages.dev",
    "cloudfront.net",
    "s3.amazonaws.com",
    "storage.googleapis.com",
    "blob.core.windows.net",
    "yandex.net",
    "dropboxusercontent.com",
    "dropbox.com",
    "mediafire.com",
    "mega.nz",
    "drive.google.com",
    "pastebin.com",
    "paste.ee",
    "api.telegram.org",
)

_SUSPICIOUS_TLDS = (".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".pw", ".cc", ".click", ".buzz", ".su", ".onion", ".icu", ".shop", ".zip")
_SUSPICIOUS_DDNS = ("duckdns.org", "no-ip.com", "no-ip.org", "ddns.net", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "serveo.net")
_SUSPICIOUS_PORTS = {4444, 1337, 31337, 5555, 6667, 6697, 8080, 8443, 9001, 9090, 2222, 1234, 4321, 7777}
_SUSPICIOUS_PATH_HINTS = (".ps1", ".sh", ".elf", ".hta", ".vbs", "/beacon", "/c2", "/gate", "/shell", "/pwn", "/payload", "/stage2", "/upload", "/exfil")

_BENIGN_CONFIG_FILENAMES = {
    "config.json",
    "settings.json",
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "appsettings.json",
    "launcher.json",
    "catalog.json",
    "installs.json",
    "manifest.json",
    "version.json",
    "update.json",
    "feed.json",
    "fr_feed.json",
    "fr_install.json",
}

_OS_SENSITIVE_PATTERNS = re.compile(
    r"(?:/etc/shadow|/etc/passwd|/etc/sudoers|/etc/cron|/etc/systemd/|"
    r"/etc/ld\.so\.preload|/dev/shm/|/tmp/\.|/var/tmp/\.|/root/\.ssh|"
    r"authorized_keys|currentversion\\run|runonce|\\windows\\system32\\tasks|"
    r"\\windows\\temp\\|appdata\\roaming\\microsoft\\windows\\start menu|"
    r"login data|cookies\.sqlite|wallet\.dat|id_rsa)",
    re.IGNORECASE,
)

_FAKE_EXACT_IPS = {"0.0.0.0", "1.0.0.0", "2.0.0.0", "3.0.0.0", "4.0.0.0", "5.0.0.0", "6.0.0.0", "10.0.0.0"}

_KNOWN_GOOD_LIBS: List[Dict[str, Any]] = [
    {
        "id": "liblzma",
        "name": "liblzma (XZ Utils)",
        "vendor": "Tukaani Project / XZ Utils",
        "category": "compression",
        "tokens": ("lzma_alone_decoder", "lzma_auto_decoder", "lzma_code", "lzma_stream_decoder", "tukaani.org/xz", "liblzma.dll"),
        "min_hits": 2,
    },
    {
        "id": "zlib",
        "name": "zlib Compression Library",
        "vendor": "Mark Adler / Jean-loup Gailly",
        "category": "compression",
        "tokens": ("zlib.net", "inflateinit", "deflateinit", "zlib1.dll", "uncompress2"),
        "min_hits": 2,
    },
    {
        "id": "openssl",
        "name": "OpenSSL Crypto/TLS",
        "vendor": "OpenSSL Software Foundation",
        "category": "crypto",
        "tokens": ("openssl.org", "ssl_ctx_new", "evp_cipher_ctx", "libcrypto", "libssl"),
        "min_hits": 2,
    },
    {
        "id": "sqlite3",
        "name": "SQLite3 Database Engine",
        "vendor": "SQLite Consortium",
        "category": "database",
        "tokens": ("sqlite.org", "sqlite3_open", "sqlite3_prepare", "sqlite3_exec"),
        "min_hits": 2,
    },
    {
        "id": "zstd",
        "name": "Zstandard (zstd)",
        "vendor": "Meta / Facebook",
        "category": "compression",
        "tokens": ("zstd_decompress", "zstd_compress", "zstd_createdctx", "libzstd"),
        "min_hits": 2,
    },
    {
        "id": "libcurl",
        "name": "libcurl HTTP Library",
        "vendor": "curl project",
        "category": "network",
        "tokens": ("curl_easy_init", "curl_easy_perform", "curl.se", "libcurl.dll"),
        "min_hits": 2,
    },
]


def _host_matches(host: str, domain_list: Tuple[str, ...]) -> bool:
    h = (host or "").lower().strip(".")
    return any(h == d or h.endswith(f".{d}") for d in domain_list)


def defang_indicator(value: str) -> str:
    """Defang URL, domain, or IP for safe sharing in DFIR reports and tickets."""
    v = (value or "").strip()
    if not v:
        return v
    if v.lower().startswith("https://"):
        rest = v[8:]
        host_part, sep, path_part = rest.partition("/")
        return f"hxxps://{host_part.replace('.', '[.]')}{sep}{path_part}"
    if v.lower().startswith("http://"):
        rest = v[7:]
        host_part, sep, path_part = rest.partition("/")
        return f"hxxp://{host_part.replace('.', '[.]')}{sep}{path_part}"
    if ":" in v and v.count(".") == 3:
        ip_p, port_p = v.split(":", 1)
        return f"{ip_p.replace('.', '[.]')}:{port_p}"
    return v.replace(".", "[.]")


def is_noise_xml_url(url: str) -> bool:
    low = (url or "").lower()
    return any(sub in low for sub in _XML_SCHEMA_SUBSTRS)


def is_pseudo_version_ip(ip_str: str, has_port: bool = False) -> bool:
    """Filter version-string pseudo-IPs like 1.47.0.0 or 1.0.0.0 when no explicit port is attached."""
    clean = (ip_str or "").strip()
    try:
        ipaddress.IPv4Address(clean)
    except ValueError:
        return True
    if has_port:
        return False
    if clean in _FAKE_EXACT_IPS:
        return True
    parts = [int(x) for x in clean.split(".")]
    # Classic SemVer/AssemblyVersion encoded as IPv4 (e.g. 1.47.0.0, 2.1.0.0, 10.0.0.0)
    if parts[2] == 0 and parts[3] == 0 and parts[0] <= 20:
        return True
    # Common library/file versions ending in .0 with tiny major/minor (e.g. 1.2.3.0)
    if parts[3] == 0 and parts[0] <= 9 and parts[1] <= 30 and parts[2] <= 30:
        return True
    return False


def is_sensitive_path(path: str) -> bool:
    """Return True only for genuine OS/persistence/credential paths, not benign launcher JSONs or URL fragments."""
    p = (path or "").strip()
    if not p or len(p) < 4:
        return False
    low = p.lower()
    if "://" in low or low.startswith(("design/", "http", "www.")):
        return False
    # Strip URL-encoded fragment artifacts like "20client.exe"
    if re.match(r"^20[a-z]", low):
        return False
    base = re.split(r"[/\\]", low)[-1]
    if base in _BENIGN_CONFIG_FILENAMES and not _OS_SENSITIVE_PATTERNS.search(p):
        return False
    return bool(_OS_SENSITIVE_PATTERNS.search(p))


def classify_url(url: str) -> Dict[str, Any]:
    """Classify a single URL into semantic DFIR category and risk tier."""
    # Strip trailing ASN.1/DER certificate length markers like "0", "0:", "0@", "07", "0L"
    raw = re.sub(r"(\.(?:crl|crt|cer))0[A-Za-z0-9:@]?$", r"\1", (url or "").strip().rstrip(".,;'\")"), flags=re.IGNORECASE)
    raw = re.sub(r"(\.(?:com|net|org|edu|gov))0[0-9A-Za-z]?$", r"\1", raw, flags=re.IGNORECASE)
    low = raw.lower()
    if is_noise_xml_url(raw):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": "",
            "category": "xml_schema_noise",
            "risk_tier": "noise",
            "reason": "Standard XML/schema/CRL namespace",
            "is_noise": True,
        }

    try:
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
        host = (parsed.hostname or "").lower()
        port = parsed.port
        path = (parsed.path or "") + (f"?{parsed.query}" if parsed.query else "")
    except ValueError:
        host, port, path = "", None, ""

    is_ip = False
    is_local = False
    if host:
        try:
            ip_obj = ipaddress.ip_address(host)
            is_ip = True
            # Note: Python 3.11 marks RFC 5737 TEST-NET (198.51.100.x, 203.0.113.x) as is_private=True!
            is_local = ip_obj.is_loopback or ip_obj.is_unspecified
        except ValueError:
            is_local = host in ("localhost",)

    # Detect truncated host fragments (no dot and not localhost/IP)
    if not host or (not is_ip and not is_local and "." not in host):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host or raw[:24],
            "category": "truncated_fragment",
            "risk_tier": "low",
            "reason": "Truncated or malformed URL fragment from string table",
            "is_noise": False,
        }

    if is_local:
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host,
            "category": "localhost_ipc",
            "risk_tier": "low",
            "reason": "Loopback / local IPC endpoint",
            "is_noise": False,
        }

    # Check suspicious raw IP / non-standard port / payload URL / suspicious TLD
    if is_ip:
        rfc1918 = (
            ip_obj in ipaddress.ip_network("10.0.0.0/8")
            or ip_obj in ipaddress.ip_network("172.16.0.0/12")
            or ip_obj in ipaddress.ip_network("192.168.0.0/16")
        )
        if rfc1918 and not (port and port in _SUSPICIOUS_PORTS):
            return {
                "url": raw,
                "defanged": defang_indicator(raw),
                "domain": f"{host}:{port}" if port else host,
                "category": "private_lan",
                "risk_tier": "medium",
                "reason": f"RFC1918 internal IP URL{f' on port {port}' if port else ''}",
                "is_noise": False,
            }
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": f"{host}:{port}" if port else host,
            "category": "c2_suspicious",
            "risk_tier": "high",
            "reason": f"Direct public IP URL{f' on port {port}' if port else ''}",
            "is_noise": False,
        }
    if any(host.endswith(tld) for tld in _SUSPICIOUS_TLDS) or _host_matches(host, _SUSPICIOUS_DDNS):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host,
            "category": "c2_suspicious",
            "risk_tier": "high",
            "reason": "High-risk TLD or dynamic DNS host",
            "is_noise": False,
        }
    if port and port in _SUSPICIOUS_PORTS:
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": f"{host}:{port}",
            "category": "c2_suspicious",
            "risk_tier": "high",
            "reason": f"Non-standard port {port}",
            "is_noise": False,
        }
    if any(hint in path.lower() for hint in _SUSPICIOUS_PATH_HINTS):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host,
            "category": "c2_suspicious",
            "risk_tier": "high",
            "reason": "Executable/payload/C2 path indicator",
            "is_noise": False,
        }

    # High-risk API/exfil paths on normally benign social/chat hosts (e.g. Discord webhooks, Telegram bot API)
    _WEBHOOK_EXFIL_HINTS = (
        "/api/webhooks/",
        "/api/v6/webhooks/",
        "/api/v7/webhooks/",
        "/api/v8/webhooks/",
        "/api/v9/webhooks/",
        "/api/v10/webhooks/",
        "/bot",
        "/sendmessage",
    )
    if _host_matches(host, _SOCIAL_DOMAINS) and any(h in path.lower() for h in _WEBHOOK_EXFIL_HINTS):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host,
            "category": "c2_suspicious",
            "risk_tier": "high",
            "reason": "Webhook / Bot API exfiltration sink",
            "is_noise": False,
        }

    # Long high-entropy label (classic DGA / WannaCry-style kill-switch canary domain)
    first_lbl = host.removeprefix("www.").split(".", 1)[0]
    if len(first_lbl) >= 18 and first_lbl.isalnum():
        from math import log2
        from collections import Counter

        _c = Counter(first_lbl)
        _ent = -sum((v / len(first_lbl)) * log2(v / len(first_lbl)) for v in _c.values())
        if _ent >= 3.35:
            return {
                "url": raw,
                "defanged": defang_indicator(raw),
                "domain": host,
                "category": "c2_suspicious",
                "risk_tier": "high",
                "reason": f"Long high-entropy label (H={_ent:.2f}) / potential DGA or kill-switch domain",
                "is_noise": False,
            }

    if _host_matches(host, _DOCS_OSS_DOMAINS):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host,
            "category": "docs_oss",
            "risk_tier": "low",
            "reason": "Known OSS / documentation / vendor reference",
            "is_noise": False,
        }
    if _host_matches(host, _SOCIAL_DOMAINS):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host,
            "category": "social_community",
            "risk_tier": "low",
            "reason": "Social / community / media link",
            "is_noise": False,
        }
    if _host_matches(host, _REPO_DOMAINS):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host,
            "category": "repo_release",
            "risk_tier": "medium",
            "reason": "Source repo / release / package host (verify owner/repo)",
            "is_noise": False,
        }
    if _host_matches(host, _CDN_DOWNLOAD_PATTERNS) or any(tok in host for tok in ("dl-", "cdn.", "cdn-", "storage.", "s3.")):
        return {
            "url": raw,
            "defanged": defang_indicator(raw),
            "domain": host,
            "category": "download_cdn",
            "risk_tier": "medium",
            "reason": "CDN / serverless / cloud download endpoint",
            "is_noise": False,
        }
    return {
        "url": raw,
        "defanged": defang_indicator(raw),
        "domain": host,
        "category": "external_api",
        "risk_tier": "medium",
        "reason": "External HTTP/HTTPS endpoint",
        "is_noise": False,
    }


def classify_ip_ioc(ip_val: str) -> Dict[str, Any]:
    """Classify an IP or IP:port string for Artifact Flow."""
    v = (ip_val or "").strip()
    if ":" in v and v.count(".") == 3:
        ip_part, port_str = v.split(":", 1)
        has_port = True
        try:
            port = int(port_str)
        except ValueError:
            port = None
    else:
        ip_part, port, has_port = v, None, False

    try:
        ip_obj = ipaddress.ip_address(ip_part)
    except ValueError:
        return {"value": v, "defanged": defang_indicator(v), "category": "invalid", "risk_tier": "noise", "is_noise": True, "reason": "Malformed IP"}

    if ip_obj.is_loopback or ip_obj.is_unspecified:
        return {"value": v, "defanged": defang_indicator(v), "category": "localhost_ipc", "risk_tier": "low", "is_noise": False, "reason": "Loopback / local IPC"}
    if is_pseudo_version_ip(ip_part, has_port=has_port):
        return {"value": v, "defanged": defang_indicator(v), "category": "version_noise", "risk_tier": "noise", "is_noise": True, "reason": "Likely software version string, not a routable IP"}
    rfc1918 = (
        ip_obj in ipaddress.ip_network("10.0.0.0/8")
        or ip_obj in ipaddress.ip_network("172.16.0.0/12")
        or ip_obj in ipaddress.ip_network("192.168.0.0/16")
        or ip_obj in ipaddress.ip_network("100.64.0.0/10")
        or ip_obj in ipaddress.ip_network("169.254.0.0/16")
    )
    if rfc1918:
        return {"value": v, "defanged": defang_indicator(v), "category": "private_lan", "risk_tier": "medium", "is_noise": False, "reason": "Private / CGNAT / link-local IP"}
    # Multicast / broadcast / reserved / RFC 5737 documentation ranges are not routable C2
    _NON_ROUTABLE = (
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("198.18.0.0/15"),
        ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("240.0.0.0/4"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("2001:db8::/32"),
        ipaddress.ip_network("ff00::/8"),
    )
    if any(ip_obj in net for net in _NON_ROUTABLE if ip_obj.version == net.version):
        return {"value": v, "defanged": defang_indicator(v), "category": "reserved_ip", "risk_tier": "low", "is_noise": True, "reason": "Reserved / documentation / multicast IP range"}
    reason = f"Embedded public IP{f' on port {port}' if port else ''}"
    tier = "high" if (port in _SUSPICIOUS_PORTS or (port is not None and port not in (80, 443))) else "medium"
    return {
        "value": v,
        "defanged": defang_indicator(v),
        "category": "c2_suspicious" if tier == "high" else "external_ip",
        "risk_tier": tier,
        "is_noise": False,
        "reason": reason,
    }


def group_urls_by_domain(url_items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Aggregate classified URL entries by domain so DAG shows clean grouped nodes instead of duplicates."""
    tier_rank = {"high": 3, "medium": 2, "low": 1, "noise": 0}
    groups: Dict[str, Dict[str, Any]] = {}
    for item in url_items:
        if item.get("is_noise") or item.get("category") in ("xml_schema_noise", "truncated_fragment"):
            continue
        dom = str(item.get("domain") or "").strip().lower()
        if not dom:
            continue
        existing = groups.get(dom)
        if not existing:
            groups[dom] = {
                "domain": dom,
                "defanged_domain": defang_indicator(dom),
                "category": item.get("category", "external_api"),
                "risk_tier": item.get("risk_tier", "medium"),
                "reason": item.get("reason", ""),
                "count": 1,
                "urls": [item.get("url", "")],
                "defanged_urls": [item.get("defanged", "")],
            }
        else:
            existing["count"] += 1
            if item.get("url") and item["url"] not in existing["urls"]:
                existing["urls"].append(item["url"])
                existing["defanged_urls"].append(item.get("defanged", ""))
            if tier_rank.get(item.get("risk_tier", "low"), 0) > tier_rank.get(existing["risk_tier"], 0):
                existing["risk_tier"] = item["risk_tier"]
                existing["category"] = item["category"]
                existing["reason"] = item["reason"]
    return sorted(
        groups.values(),
        key=lambda g: (-tier_rank.get(g["risk_tier"], 0), -g["count"], g["domain"]),
    )


def match_known_good_library(
    filename: str = "",
    strings_list: Optional[List[str]] = None,
    urls: Optional[List[str]] = None,
    exports: Optional[List[str]] = None,
) -> Optional[Dict[str, Any]]:
    """Detect common known-good open-source libraries to avoid flagging MinGW/CRT stubs as malware."""
    parts = [filename.lower()]
    if strings_list:
        parts.extend(s.lower() for s in strings_list[:400])
    if urls:
        parts.extend(u.lower() for u in urls[:40])
    if exports:
        parts.extend(e.lower() for e in exports[:120])
    blob = "\n".join(parts)

    best: Optional[Dict[str, Any]] = None
    best_hits = 0
    for lib in _KNOWN_GOOD_LIBS:
        matched = [t for t in lib["tokens"] if t in blob]
        if len(matched) >= lib["min_hits"] and len(matched) > best_hits:
            best_hits = len(matched)
            best = {
                "id": lib["id"],
                "name": lib["name"],
                "vendor": lib["vendor"],
                "category": lib["category"],
                "matched_tokens": matched[:6],
            }
    return best
