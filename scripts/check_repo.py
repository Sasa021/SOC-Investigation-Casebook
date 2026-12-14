#!/usr/bin/env python3
"""Consistency checks for the SOC Investigation Casebook.

Standard library only. Run from anywhere:  python3 scripts/check_repo.py
Exits with status 1 if any check fails.
"""
import csv
import ipaddress
import math
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE_FILES = ["investigation.md", "incident-report.md", "detection-query.kql", "evidence.csv"]
TEMPLATE_HEADINGS = [
    "## Executive assessment",
    "## Alert question",
    "## Evidence integrity and scope",
    "## Timeline",
    "## Analysis",
    "## MITRE ATT&CK mapping",
    "## Response recommendations",
    "## Risk rationale",
    "## Analyst conclusion",
]
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
failures = []


def fail(msg):
    failures.append(msg)
    print("FAIL: " + msg)


def ok(msg):
    print("ok:   " + msg)


def case_dirs():
    return sorted(p for p in ROOT.iterdir() if p.is_dir() and re.match(r"case-\d\d-", p.name))


def check_links():
    pattern = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
    count = 0
    for md in ROOT.rglob("*.md"):
        text = md.read_text(encoding="utf-8")
        text = re.sub(r"```.*?```", "", text, flags=re.S)
        for target in pattern.findall(text):
            if re.match(r"^(https?:|mailto:|#)", target):
                continue
            path = target.split("#")[0]
            count += 1
            if not (md.parent / path).exists():
                fail(f"{md.relative_to(ROOT)} links to missing file {target}")
    ok(f"checked {count} relative links")


def check_structure():
    for case in case_dirs():
        for name in CORE_FILES:
            if not (case / name).exists():
                fail(f"{case.name} is missing {name}")
        inv = case / "investigation.md"
        if inv.exists():
            text = inv.read_text(encoding="utf-8")
            for heading in TEMPLATE_HEADINGS:
                if heading not in text:
                    fail(f"{case.name}/investigation.md is missing heading '{heading}'")
            if "Simulated lab data" not in text and "synthetic" not in text.lower():
                fail(f"{case.name}/investigation.md does not label its data as simulated")
        if case.name != "case-01-brute-force":
            rep = case / "incident-report.md"
            if rep.exists() and "Simulated lab data" not in rep.read_text(encoding="utf-8"):
                fail(f"{case.name}/incident-report.md does not label its data as simulated")
    ok(f"checked structure of {len(case_dirs())} cases")


def check_csv():
    for path in ROOT.rglob("*.csv"):
        with path.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.reader(fh))
        width = len(rows[0])
        for i, row in enumerate(rows[1:], start=2):
            if len(row) != width:
                fail(f"{path.relative_to(ROOT)} line {i} has {len(row)} fields, expected {width}")
    ok("checked CSV files parse with consistent columns")


def check_ips():
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    for path in list(ROOT.rglob("*.md")) + list(ROOT.rglob("*.csv")) + list(ROOT.rglob("*.kql")) + list(ROOT.rglob("*.txt")):
        for ip in ip_re.findall(path.read_text(encoding="utf-8")):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not any(addr in net for net in DOC_NETS):
                fail(f"{path.relative_to(ROOT)} contains {ip}, which is not in a documentation range")
    ok("checked IP addresses are documentation ranges")


def check_kql():
    pairs = {"(": ")", "[": "]", "{": "}"}
    for path in ROOT.rglob("*.kql"):
        text = path.read_text(encoding="utf-8")
        code = "\n".join(re.sub(r"//.*$", "", line) for line in text.splitlines())
        code = re.sub(r'@?"(?:[^"\\]|\\.)*"', '""', code)
        stack = []
        for ch in code:
            if ch in pairs:
                stack.append(pairs[ch])
            elif ch in pairs.values():
                if not stack or stack.pop() != ch:
                    fail(f"{path.relative_to(ROOT)} has unbalanced brackets")
                    break
        else:
            if stack:
                fail(f"{path.relative_to(ROOT)} has unclosed brackets")
        if "\t" in text:
            fail(f"{path.relative_to(ROOT)} contains tab characters")
    ok("checked KQL bracket balance")


def read_rows(rel):
    with (ROOT / rel).open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def ts(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def haversine_km(lat1, lon1, lat2, lon2):
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def check_evidence_claims():
    # Case 01: at least five failures then a success from the same address within 30 minutes.
    rows = read_rows("case-01-brute-force/evidence.csv")
    fails = [r for r in rows if r["ResultType"] != "0"]
    first_ok = next(r for r in rows if r["ResultType"] == "0")
    gap = (ts(first_ok["TimeGenerated"]) - ts(fails[-1]["TimeGenerated"])).total_seconds()
    if len(fails) != 8 or first_ok["IPAddress"] != fails[-1]["IPAddress"] or not 0 < gap <= 1800:
        fail("case 01 evidence does not show eight failures then a success from the same address")
    elif int(gap) != 78:
        fail("case 01 narrative says 1 minute 18 seconds but evidence shows %d seconds" % gap)
    # Case 02: authentication failures and exactly one click.
    mail = read_rows("case-02-phishing/evidence.csv")
    clicks = read_rows("case-02-phishing/url-clicks.csv")
    if len(mail) != 4 or any(m["SPF"] != "fail" or m["DMARC"] != "fail" for m in mail):
        fail("case 02 evidence should show four messages failing SPF and DMARC")
    if len(clicks) != 1 or clicks[0]["NetworkMessageId"] not in {m["NetworkMessageId"] for m in mail}:
        fail("case 02 click record should match exactly one delivered message")
    # Case 03: Office parent starts PowerShell, then a scheduled task, then the task runs 30 minutes later.
    proc = read_rows("case-03-suspicious-powershell/evidence.csv")
    office = [r for r in proc if r["InitiatingProcessFileName"].lower() == "winword.exe" and r["FileName"].lower() == "powershell.exe"]
    task = [r for r in proc if r["FileName"].lower() == "schtasks.exe"]
    rerun = [r for r in proc if r["InitiatingProcessFileName"].lower() == "svchost.exe"]
    if not (office and task and rerun):
        fail("case 03 evidence is missing the Office child, the scheduled task or the task rerun")
    else:
        delta = (ts(rerun[0]["TimeGenerated"]) - ts(task[0]["TimeGenerated"])).total_seconds()
        if abs(delta - 1800) > 10:
            fail("case 03 task rerun is %d seconds after creation, expected about 1800" % delta)
    # Case 04: implied speed above 900 km per hour between consecutive sign ins in different places.
    rows = read_rows("case-04-impossible-travel/evidence.csv")
    flagged = 0
    for prev, cur in zip(rows, rows[1:]):
        km = haversine_km(float(prev["Latitude"]), float(prev["Longitude"]), float(cur["Latitude"]), float(cur["Longitude"]))
        hours = max((ts(cur["TimeGenerated"]) - ts(prev["TimeGenerated"])).total_seconds() / 60, 1) / 60
        if km >= 500 and km / hours > 900:
            flagged += 1
    if flagged != 2:
        fail("case 04 evidence should raise two impossible travel pairs, found %d" % flagged)
    if len({r["DeviceId"] for r in rows}) != 1:
        fail("case 04 evidence should use a single device")
    ok("checked that the evidence supports each case headline")


def check_prose_dashes():
    """Prose in new files should avoid hyphens and dashes. Case 01 and the template predate this rule."""
    skip = {"case-01-brute-force", "templates"}
    word_hyphen = re.compile(r"[A-Za-z]-[A-Za-z]")
    for path in ROOT.rglob("*.md"):
        rel = path.relative_to(ROOT)
        if rel.parts[0] in skip or rel.name == "certification-alignment.md":
            continue
        in_code = False
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip().startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            clean = re.sub(r"`[^`]*`", "", line).replace("mosa-m-159919264", "")
            clean = re.sub(r"\]\([^)]*\)", "]", clean)
            if "\u2013" in clean or "\u2014" in clean or word_hyphen.search(clean):
                fail(f"{rel} line {n} contains a dash in prose")
    ok("checked prose for dashes")


def main():
    check_links()
    check_structure()
    check_csv()
    check_ips()
    check_kql()
    check_evidence_claims()
    check_prose_dashes()
    if failures:
        print(f"\n{len(failures)} check(s) failed")
        sys.exit(1)
    print("\nAll checks passed")


if __name__ == "__main__":
    main()
