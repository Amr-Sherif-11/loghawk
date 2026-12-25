#!/usr/bin/env python3
"""
loghawk - web server access log attack analyzer.

Parses Apache/Nginx access logs (combined or common format, plain or .gz,
plus JSON-lines from Caddy/Traefik-style loggers) and flags web-attack
probes: SQL injection, path traversal, XSS, command injection, file
inclusion, Log4Shell/JNDI, Shellshock, sensitive-file probing, brute force
and directory enumeration.

Standard library only. Built for analysing logs on servers you own or are
authorized to defend.

Author: Amr Sherif
License: MIT
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import unquote_plus, urlsplit

__version__ = "1.0.0"

LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<request>[^"]*)"'
    r'\s+(?P<status>\d{3})\s+(?P<size>\d+|-)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)
REQUEST_RE = re.compile(r'^(?P<method>[A-Z]+)\s+(?P<target>\S+)(?:\s+HTTP/(?P<proto>\d\.\d))?$')
TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"

# (rule id, severity 0-50, description, compiled pattern)
PATH_RULES = [
    ("sqli", 40, "SQL injection probe",
     re.compile(r"(union[\s/+]+select|'[\s/+]*or[\s/+]*'?\d|information_schema|"
                r"sleep\(\s*\d+\s*\)|benchmark\(\s*\d+|xp_cmdshell|waitfor[\s/+]+delay)", re.I)),
    ("traversal", 35, "Path traversal / local file read",
     re.compile(r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|/proc/self/environ|"
                r"boot\.ini|win\.ini|%00)", re.I)),
    ("xss", 25, "Cross-site scripting probe",
     re.compile(r"(<script|%3cscript|onerror\s*=|javascript:|<svg|<img\s+src)", re.I)),
    ("cmdi", 35, "Command injection probe",
     re.compile(r"([;|`]\s*(cat|wget|curl|nc|bash|sh|id|whoami)\b|\$\(|\|\|\s*\w)", re.I)),
    ("file-inclusion", 30, "Remote/local file inclusion probe",
     re.compile(r"(=\s*(?:https?|ftp)://|=php://|=file://|=data:)", re.I)),
    ("log4shell", 45, "Log4Shell (JNDI) probe",
     re.compile(r"\$\{jndi:", re.I)),
    ("shellshock", 45, "Shellshock probe",
     re.compile(r"\(\)\s*\{\s*:\s*;\s*\}")),
    ("sensitive-path", 20, "Sensitive file or admin path probe",
     re.compile(r"^/+(?:\.env|\.git/|\.svn/|\.aws/|\.htpasswd|\.htaccess|wp-config\.php|"
                r"wp-login\.php|xmlrpc\.php|phpmyadmin|config\.php|db\.sql|backup|"
                r"\.DS_Store|web\.config|server-status|actuator/env)", re.I)),
]

UA_RULES = [
    ("scanner", 30, "Known attack tool in user-agent",
     re.compile(r"(sqlmap|nikto|nuclei|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wpscan|"
                r"acunetix|nessus|openvas|ffuf|feroxbuster|hydra|metasploit|havij|whatweb)", re.I)),
]

BRUTE_STATUS = (401, 403)
BRUTE_METHODS = ("POST", "GET")


class Event:
    __slots__ = ("ip", "ts", "method", "target", "status", "ua", "hits")

    def __init__(self, ip, ts, method, target, status, ua, hits):
        self.ip = ip
        self.ts = ts
        self.method = method
        self.target = target
        self.status = status
        self.ua = ua
        self.hits = hits  # list of (rule_id, severity, description)


def parse_combined(line):
    """Parse one Apache/Nginx combined or common log line. Returns dict or None."""
    m = LINE_RE.match(line)
    if not m:
        return None
    request = m.group("request")
    rm = REQUEST_RE.match(request)
    if rm:
        method, target = rm.group("method"), rm.group("target")
    else:
        method, target = "-", request or "-"
    try:
        ts = datetime.strptime(m.group("time"), TIME_FMT)
    except ValueError:
        ts = None
    return {
        "ip": m.group("ip"),
        "ts": ts,
        "method": method,
        "target": target,
        "status": int(m.group("status")),
        "ua": m.group("ua") or "",
    }


def parse_json_line(line):
    """Parse one JSON log line (Caddy/Traefik/nginx-json style)."""
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    ip = obj.get("remote_ip") or obj.get("remote_addr") or obj.get("client_ip") or obj.get("ip")
    if not ip:
        return None
    method = obj.get("method") or "-"
    target = obj.get("uri") or obj.get("request_uri") or obj.get("path") or "-"
    if obj.get("request") and isinstance(obj["request"], dict):
        method = obj["request"].get("method", method)
        target = obj["request"].get("uri", target)
    status = obj.get("status") or obj.get("status_code") or 0
    ua = obj.get("user_agent") or ""
    if isinstance(ua, dict):
        ua = ua.get("original", "")
    if obj.get("request") and isinstance(obj["request"], dict) and not ua:
        headers = obj["request"].get("headers") or {}
        ua_val = headers.get("User-Agent") or headers.get("user-agent") or ""
        ua = ua_val[0] if isinstance(ua_val, list) and ua_val else (ua_val or "")
    ts_raw = obj.get("ts") or obj.get("time") or obj.get("timestamp")
    ts = None
    if isinstance(ts_raw, (int, float)):
        try:
            ts = datetime.fromtimestamp(ts_raw).astimezone()
        except (OverflowError, OSError, ValueError):
            ts = None
    return {
        "ip": str(ip),
        "ts": ts,
        "method": str(method).upper(),
        "target": str(target),
        "status": int(status) if str(status).isdigit() else 0,
        "ua": str(ua),
    }


def decode(target):
    try:
        return unquote_plus(target)
    except (UnicodeDecodeError, ValueError):
        return target


def inspect(ev):
    """Return the list of rule hits for one parsed event."""
    hits = []
    decoded = decode(ev["target"])
    for rule_id, severity, desc, pattern in PATH_RULES:
        if pattern.search(decoded):
            hits.append((rule_id, severity, desc))
    for rule_id, severity, desc, pattern in UA_RULES:
        if ev["ua"] and pattern.search(ev["ua"]):
            hits.append((rule_id, severity, desc))
    return hits


def iter_lines(paths):
    """Yield (source, line) for each file; '-' reads stdin; .gz is decompressed."""
    for path in paths:
        if path == "-":
            for line in sys.stdin:
                yield "<stdin>", line
            continue
        opener = gzip.open if path.endswith(".gz") else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    yield path, line
        except OSError as exc:
            print(f"loghawk: cannot read {path}: {exc}", file=sys.stderr)


def analyze(paths, fmt="auto", brute_threshold=8, enum_threshold=25):
    parsed = 0
    skipped = 0
    sources = defaultdict(lambda: {"requests": 0, "status": Counter(), "paths": set(),
                                   "events": [], "first": None, "last": None})
    brute = defaultdict(int)
    not_found = Counter()
    all_hits = Counter()

    for source, raw in iter_lines(paths):
        line = raw.strip()
        if not line:
            continue
        if fmt == "json" or (fmt == "auto" and line.startswith("{")):
            ev = parse_json_line(line)
        else:
            ev = parse_combined(line)
        if ev is None:
            skipped += 1
            continue
        parsed += 1
        ip = ev["ip"]
        s = sources[ip]
        s["requests"] += 1
        s["status"][ev["status"]] += 1
        s["paths"].add(ev["target"])
        if ev["ts"] is not None:
            if s["first"] is None or ev["ts"] < s["first"]:
                s["first"] = ev["ts"]
            if s["last"] is None or ev["ts"] > s["last"]:
                s["last"] = ev["ts"]

        for rule_id, severity, desc in inspect(ev):
            s["events"].append({"ts": ev["ts"], "rule": rule_id, "desc": desc,
                                "target": ev["target"], "status": ev["status"],
                                "ua": ev["ua"], "sev": severity})
            all_hits[rule_id] += 1

        if ev["status"] == 404:
            not_found[ip] += 1
        if ev["status"] in BRUTE_STATUS and ev["method"] in BRUTE_METHODS:
            path_only = urlsplit(ev["target"]).path or "/"
            brute[(ip, path_only)] += 1

    # Behavioural rules: brute force and enumeration bursts.
    for (ip, path), count in brute.items():
        if count >= brute_threshold:
            sources[ip]["events"].append({"ts": None, "rule": "brute-force", "sev": 30,
                                          "desc": f"Brute force: {count} auth failures on {path}",
                                          "target": path, "status": None, "ua": ""})
            all_hits["brute-force"] += 1
    for ip, count in not_found.items():
        if count >= enum_threshold:
            sources[ip]["events"].append({"ts": None, "rule": "enumeration", "sev": 20,
                                          "desc": f"Directory enumeration: {count} x 404",
                                          "target": "-", "status": 404, "ua": ""})
            all_hits["enumeration"] += 1

    ranked = []
    for ip, s in sources.items():
        if not s["events"]:
            continue
        score = min(100, sum(e["sev"] for e in s["events"]))
        ranked.append({
            "ip": ip,
            "score": score,
            "requests": s["requests"],
            "events": len(s["events"]),
            "categories": sorted({e["rule"] for e in s["events"]}),
            "paths_hit": sorted({e["target"] for e in s["events"]})[:10],
            "first_seen": s["first"].isoformat() if s["first"] else None,
            "last_seen": s["last"].isoformat() if s["last"] else None,
        })
    ranked.sort(key=lambda r: (r["score"], r["events"]), reverse=True)

    firsts = [s["first"] for s in sources.values() if s["first"]]
    lasts = [s["last"] for s in sources.values() if s["last"]]
    return {
        "tool": "loghawk",
        "version": __version__,
        "lines": {"parsed": parsed, "skipped": skipped},
        "window": {
            "start": min(firsts).isoformat() if firsts else None,
            "end": max(lasts).isoformat() if lasts else None,
        },
        "summary": {
            "attack_events": sum(all_hits.values()),
            "sources": len(ranked),
            "by_rule": dict(sorted(all_hits.items(), key=lambda kv: kv[1], reverse=True)),
        },
        "sources": ranked,
        "events": [
            {
                "ip": ip,
                "time": e["ts"].isoformat() if e["ts"] else None,
                "rule": e["rule"],
                "description": e["desc"],
                "target": e["target"],
                "status": e["status"],
                "user_agent": e["ua"],
            }
            for ip, s in sources.items()
            for e in s["events"]
        ],
    }


def render(result, top, details):
    lines = result["lines"]
    window = result["window"]
    summary = result["summary"]
    out = []
    out.append(f"loghawk {__version__} - {lines['parsed']:,} lines parsed"
               + (f", {lines['skipped']} unparsed" if lines["skipped"] else ""))
    if window["start"]:
        out.append(f"window: {window['start']} .. {window['end']}")
    out.append("")
    if not summary["attack_events"]:
        out.append("No attack patterns found in this log.")
        return "\n".join(out)

    out.append(f"{summary['attack_events']} suspicious events from {summary['sources']} source(s)")
    out.append("")
    width = max((len(k) for k in summary["by_rule"]), default=10)
    out.append(f"{'CATEGORY':<{width}}  EVENTS")
    for rule, count in summary["by_rule"].items():
        out.append(f"{rule:<{width}}  {count:>6}")
    out.append("")
    out.append(f"{'SCORE':>5}  {'SOURCE IP':<16} {'EVENTS':>6} {'REQS':>6}  CATEGORIES")
    for src in result["sources"][:top]:
        out.append(f"{src['score']:>5}  {src['ip']:<16} {src['events']:>6} "
                   f"{src['requests']:>6}  {', '.join(src['categories'])}")
    if details:
        out.append("")
        out.append("EVENT DETAIL")
        for ev in result["events"][:200]:
            out.append(f"  {ev['time'] or '-':<25} {ev['ip']:<15} {ev['rule']:<15} "
                       f"{ev['target'][:70]}  [{ev['status'] if ev['status'] is not None else '-'}]")
        if len(result["events"]) > 200:
            out.append(f"  ... {len(result['events']) - 200} more (use --json for all)")
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="loghawk",
        description="Analyse web server access logs for attack probes.",
    )
    parser.add_argument("logs", nargs="*", default=["-"],
                        help="log files to read ('-' for stdin; .gz supported)")
    parser.add_argument("--format", choices=["auto", "combined", "json"], default="auto",
                        help="log format (default: auto-detect JSON lines)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--top", type=int, default=10, help="rows in the source table (default 10)")
    parser.add_argument("--details", action="store_true", help="print matched events")
    parser.add_argument("--min-score", type=int, default=0,
                        help="only report sources at or above this risk score")
    parser.add_argument("--brute-threshold", type=int, default=8,
                        help="auth failures on one path before it counts as brute force (default 8)")
    parser.add_argument("--enum-threshold", type=int, default=25,
                        help="404 responses before it counts as enumeration (default 25)")
    parser.add_argument("--version", action="version", version=f"loghawk {__version__}")
    args = parser.parse_args(argv)

    result = analyze(args.logs, args.format, args.brute_threshold, args.enum_threshold)
    if args.min_score:
        result["sources"] = [s for s in result["sources"] if s["score"] >= args.min_score]
        result["summary"]["sources"] = len(result["sources"])

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render(result, args.top, args.details))
    return 0


if __name__ == "__main__":
    sys.exit(main())
