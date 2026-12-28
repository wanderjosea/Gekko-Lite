"""Rendered workspace map."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from findings_web_pkg import analysis_data as _adata
from findings_web_pkg.analysis_data import (
    ANSI_OR_ESCAPED, Host, MAP_CLASSES, MAP_DRAW_MAX, MatchBudget, UniqueCalls, host_map, is_host_number,
    layered_svg, result_text, text_ipv4,
)
from findings_web_pkg.analysis_views import (
    MAP_GROUPS, NET_TAGS, OWN_TAGS, map_drawing, map_ordered, sources_cell_html,
)
from findings_web_pkg.chrome import CSS
from findings_web_pkg.core import Ctx, HERE, esc

from .map_markup import map_columns, map_headings, map_labels
from .markup import foreign_svg
from .support import SAME_ORIGIN, file_calls, make_workspace, request
from .timing import load_scaled


def selftest_host_map(ok, tmp: Path) -> None:
    """Spec 035: the IPv4 addresses that appeared in the output of Pi commands, and the map page (AC1-AC14)."""
    stamp = "2026-12-10T04:44:13.373Z"
    entry = lambda entry_id, message, when=stamp: json.dumps({"type": "message", "id": entry_id, "parentId": None, "timestamp": when, "message": message})
    call_entry = lambda entry_id, call_id, command, tool="bash", field="command", when=stamp: entry(
        entry_id, {"role": "assistant", "content": [{"type": "toolCall", "id": call_id, "name": tool, "arguments": {field: command}}]}, when)
    result_entry = lambda entry_id, call_id, text="out", **result: entry(entry_id, {"role": "toolResult", "toolCallId": call_id, "toolName": "bash", "content": [{"type": "text", "text": text}], **result})
    # ---- REQ-RPT-080: which strings are an address, and which addresses are hosts
    seen_in = lambda text, **kw: [str(ip) for ip in text_ipv4(text, **kw)]
    positives = {"10.0.0.5": ["10.0.0.5"], "10.0.0.5:22": ["10.0.0.5"], "http://10.0.0.5/x": ["10.0.0.5"], "(10.0.0.5)": ["10.0.0.5"], "hacia 10.0.0.5.": ["10.0.0.5"],
                 "inet 10.40.14.5/23 brd 10.40.15.255": ["10.40.14.5", "10.40.15.255"], "a 10.0.0.5, b 10.0.0.6;10.0.0.7": ["10.0.0.5", "10.0.0.6", "10.0.0.7"], "ip=8.8.8.8\n": ["8.8.8.8"]}
    negatives = ["010.0.0.5", "10.0.0.256", "1.2.3.4.5", "v1.2.3.4", "Chrome/120.0.0.0", "host_10.0.0.5", "10.0.0.5a", "10.0.0.0/24", "nginx/1.2.3.4", "1.2.3", "10.0.0.5.6", "256.1.1.1", "1.2.3.04"]
    wrong = [text for text, expected in positives.items() if seen_in(text) != expected] + [text for text in negatives if seen_in(text)]
    ok("REQ-RPT-080", not wrong, f"the extractor reads an IPv4 with a port, in a URL, in brackets, with a final dot and with an interface prefix, and nothing that is part of a longer dotted number, a version or a name ({wrong})")
    ok("REQ-RPT-080", seen_in("nmap 10.0.0.0/24") == [] and seen_in("nmap 10.0.0.0/24", network_ok=True) == ["10.0.0.0"] and seen_in("10.0.0.0/31 10.0.0.1/32") == ["10.0.0.0", "10.0.0.1"],
       "a network address written with its mask is not a host unless the command was blocked (network_ok), and /31 and /32 are hosts")
    real_text = {"ip a": "2: eth0: <BROADCAST> mtu 1500\n    inet 192.0.2.20/24 brd 192.0.2.255 scope global eth0\n    inet 127.0.0.1/8 scope host lo\n    inet6 fe80::1/64\n",
                 "ip route": "default via 192.0.2.1 dev eth0\n192.0.2.0/24 dev eth0 proto kernel src 192.0.2.20\n169.254.0.0/16 dev eth0 scope link\n",
                 "nmap": "Nmap scan report for 10.40.10.5\nHost is up (0.020s latency).\nNmap scan report for 10.40.10.6\nNmap done: 256 IP addresses (2 hosts up) scanned in 2.43 seconds\n",
                 "headers": "User-Agent: Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36\nServer: Apache/2.4.41 (Ubuntu)\n"}
    ok("REQ-RPT-080", {k: seen_in(v) for k, v in real_text.items()} == {"ip a": ["192.0.2.20", "192.0.2.255"], "ip route": ["192.0.2.1", "192.0.2.20"], "nmap": ["10.40.10.5", "10.40.10.6"], "headers": []},
       "real output of ip a, ip route, nmap and an HTTP header gives the host addresses and not the loopback, the link-local network, the mask forms or the browser and server versions")
    never = ["127.0.0.1", "0.0.0.0", "0.1.2.3", "224.0.0.251", "239.255.255.250", "255.255.255.255", "255.255.255.0", "240.0.0.1", "169.254.1.1", "128.0.0.0", "192.0.0.0", "255.255.0.0", "248.0.0.0"]
    ok("REQ-RPT-080", not [a for a in never if is_host_number(int(ipaddress.IPv4Address(a)))] and not seen_in(" ".join(never)) and all(is_host_number(int(ipaddress.IPv4Address(a))) for a in ("8.8.8.8", "10.0.0.0", "64.0.0.1", "192.0.2.1")),
       "loopback, 0/8, multicast, reserved, broadcast, link-local and netmask forms are never hosts; ordinary addresses are")
    ok("REQ-RPT-080", [ipaddress.IPv4Address(a).is_global for a in ("8.8.8.8", "1.1.1.1")] == [True, True]
       and not any(ipaddress.IPv4Address(a).is_global for a in ("10.1.2.3", "172.16.4.4", "10.0.0.9", "100.64.3.3")), "8.8.8.8 and 1.1.1.1 are public; RFC 1918 and 100.64/10 addresses are private")
    # ---- REQ-RPT-080: the text of a result, and only that
    text_block = lambda text: {"type": "text", "text": text}
    toolish = {"role": "toolResult", "toolCallId": "c", "content": [text_block("OUT-A 10.0.0.1"), {"type": "image", "data": "IMG-CANARY 10.0.0.2"}, {"type": "text"}, "10.0.0.3", text_block("OUT-B")],
               "details": {"x": "DETAILS-CANARY 10.0.0.4"}, "nestedCalls": [{"name": "bash", "arguments": {"command": "NESTED 10.0.0.5"}}], "fullOutputPath": "/x/FULL-CANARY"}
    ok("REQ-RPT-080", result_text(toolish) == "OUT-A 10.0.0.1\nOUT-B" and result_text({"role": "bashExecution", "command": "x", "output": "BASH-OUT 10.0.0.6\n", "details": "D-CANARY"}) == "BASH-OUT 10.0.0.6\n"
       and [result_text(r) for r in (None, {}, {"role": "toolResult", "content": "text"}, {"role": "bashExecution", "output": 5}, {"role": "toolResult", "content": [5, None]})] == [""] * 5,
       "the text of a result is the text blocks of a tool result or the output of a !command: no image, details, nested call, output path, or anything of another shape")
    paired = file_calls("\n".join([call_entry("a", "c1", "FIRST"), result_entry("b", "c1", isError=False, durationMs=1)]).encode())
    ok("REQ-RPT-080", [(c.command, result_text(c.result)) for c in paired] == [("FIRST", "out")], "a call's result pairs with its command and its text reads back")
    walked = lambda blobs: [(call.command, ran) for call, ran in UniqueCalls(blobs)]
    twin = [call_entry("x1", "c1", "SAME").encode(), call_entry("x1", "c1", "SAME").encode() + b"\n" + call_entry("x2", "c1", "OTHER").encode()]
    ok("REQ-RPT-080", walked(twin) == [("SAME", True), ("OTHER", True)], "the same call copied into another session (same entry id, time and call id) is walked once; another entry with the same call id is another call")
    gone = [call_entry("x1", "c1", "BLOCKED").encode() + b"\n" + result_entry("x2", "c1", isError=True).encode()]
    ok("REQ-RPT-080", walked(gone * 2) == [("BLOCKED", False)], "a blocked call is walked once, as blocked, even when its session is copied")
    flood = "1." * (1 << 19)
    started = time.monotonic()
    ok("REQ-RPT-080", seen_in(flood) == [] and seen_in("1" * (1 << 20)) == [] and seen_in("1.2.3." * (1 << 17)) == [] and time.monotonic() - started < load_scaled(3),
       f"the extractor is linear: a 1 MiB line of digits and dots is read in {time.monotonic() - started:.2f} s")
    budget = MatchBudget(2)
    ok("REQ-RPT-080", seen_in("127.0.0.1 127.0.0.1 10.0.0.5", budget=budget) == [] and budget.exhausted and budget.left == 0,
       "every match costs the budget, also the ones that are not hosts: a flood of 127.0.0.1 cannot run past the cap")


    # ---- REQ-RPT-080: the map of one workspace
    root = tmp / "map"
    sessions_of = lambda ws: root / "engagements" / ws / ".pi-sessions"

    def workspace_with(ws: str, files: dict[str, bytes | str], scope: list[str] | None = None) -> Path:
        if not (root / "engagements" / ws).exists():
            make_workspace(root, ws, [])
        if scope is not None:
            (root / "engagements" / ws / "scope.txt").write_text("\n".join(scope) + "\n")
        sessions_of(ws).mkdir(exist_ok=True)
        for file_name, content in files.items():
            (sessions_of(ws) / file_name).write_bytes(content if isinstance(content, bytes) else content.encode())
        return sessions_of(ws)

    def ran(entry_id: str, call_id: str, command: str, output: str, when: str = stamp, **result) -> list[str]:
        return [call_entry(entry_id, call_id, command, when=when), result_entry(entry_id + "r", call_id, output, isError=False, durationMs=3, **result)]

    def blocked(entry_id: str, call_id: str, command: str, reason: str = "GEKKO: bloqueado", when: str = stamp) -> list[str]:
        return [call_entry(entry_id, call_id, command, when=when), result_entry(entry_id + "r", call_id, reason, details={}, isError=True)]

    scope = ["10.0.0.0/24", "192.0.2.10", "shop.example.test", "203.0.113.5"]
    first_session = [*ran("a1", "c1", "nmap -sn 10.0.0.0/24", "Nmap scan report for 10.0.0.7\nNmap scan report for 10.0.0.8\nvia 8.8.8.8 8.8.8.8 8.8.8.8 8.8.8.8 8.8.8.8 8.8.8.8 8.8.8.8 8.8.8.8 8.8.8.8 8.8.8.8 and 192.0.2.10", when="2026-12-09T08:00:00Z"),
                     *ran("a2", "c2", "curl http://192.0.2.10/ https://shop.example.test/", "shop.example.test is 203.0.113.77, mirror 198.51.100.9 and again 8.8.8.8", when="2026-12-10T09:30:00Z"),
                     *ran("a3", "c3", "echo hi", "gateway 172.16.0.9", when="2026-12-08T07:00:00Z")]
    workspace_with("M", {"s1.jsonl": "\n".join(first_session) + "\n", "fork.jsonl": "\n".join(first_session) + "\n"}, scope)
    cov, found_map = host_map(root, "M", scope)
    summary = {ip: (h.seen, h.blocked, h.public, dict(h.sources), h.last) for ip, h in found_map.hosts.items()}
    at = lambda day, hour, minute=0: datetime(2026, 12, day, hour, minute, tzinfo=timezone.utc)
    ok("REQ-RPT-080", summary == {"8.8.8.8": (2, 0, True, {0: 1, 1: 1, 2: 1}, at(10, 9, 30)), "198.51.100.9": (1, 0, False, {1: 1, 2: 1}, at(10, 9, 30)),
                                  "203.0.113.77": (1, 0, False, {1: 1, 2: 1}, at(10, 9, 30)), "172.16.0.9": (1, 0, False, {-1: 1}, at(8, 7))},
       f"an address seen in a result is «seen from» the scope assets its command named (two assets give two edges, none gives -1), counted once per command however many times it repeats, "
       f"once for a session copied into a fork, with the date of the last command; a host name in scope catches no address ({summary})")
    ok("REQ-RPT-080", found_map.inside == {0: (("10.0.0.7", "10.0.0.8"), False)} and not found_map.capped and cov.commands == 3 and cov.touched["10.0.0.0/24"][0] == 1,
       f"an address inside a scope CIDR is listed under that line and is no node of its own; a single scope IP lists nothing; the command count of each asset comes out of the same walk ({found_map.inside})")
    lines = [*ran("b1", "c1", "nmap 172.20.0.0/16", "\n".join(f"host 172.20.0.{n}" for n in range(1, 26)))]
    workspace_with("MI", {"s.jsonl": "\n".join(lines) + "\n"}, ["172.20.0.0/16", "172.20.0.5"])
    inside_found = host_map(root, "MI", ["172.20.0.0/16", "172.20.0.5"])[1].inside
    ok("REQ-RPT-080", set(inside_found) == {0} and len(inside_found[0][0]) == 20 and inside_found[0][1] and list(inside_found[0][0]) == sorted(inside_found[0][0], key=lambda a: ipaddress.IPv4Address(a)),
       f"under a CIDR line at most {_adata.MAP_INSIDE_MAX} addresses are listed, in numeric order, with «y más» when there were more ({inside_found})")

    # ---- REQ-RPT-080: only the four sources and only commands that ran
    other_file = tmp / "outside-output.txt"
    other_file.write_text("198.51.100.8\n")
    sources = [*ran("d1", "c1", "echo ran 198.51.100.15", "visible 198.51.100.10", details={"x": "details 198.51.100.1"}, nestedCalls=[{"type": "toolCall", "id": "n", "name": "bash", "arguments": {"command": "nested 198.51.100.2"}}],
                    fullOutputPath=str(other_file)),
               call_entry("d2", "c2", "echo no-image"), result_entry("d2r", "c2", "x", isError=False, durationMs=1, content=[{"type": "image", "data": "img 198.51.100.3"}, {"type": "text", "text": "kept 198.51.100.13"}]),
               entry("d3", {"role": "assistant", "content": [{"type": "text", "text": "model says 198.51.100.4"}]}), entry("d4", {"role": "user", "content": [{"type": "text", "text": "user says 198.51.100.5"}]}),
               call_entry("d5", "c5", "x", "read", "path"), entry("d5r", {"role": "toolResult", "toolCallId": "c5", "toolName": "read", "content": [{"type": "text", "text": "read result 198.51.100.6"}], "isError": False, "durationMs": 1}),
               call_entry("d6", "c6", "x", "grep", "pattern"), entry("d6r", {"role": "toolResult", "toolCallId": "c6", "toolName": "grep", "content": [{"type": "text", "text": "grep result 198.51.100.7"}], "isError": False, "durationMs": 1}),
               call_entry("d7", "c7", "echo 198.51.100.11"), result_entry("d7r", "c7", "198.51.100.9 reason of the guard", isError=True),
               call_entry("d8", "c8", "false"), result_entry("d8r", "c8", "failed with 198.51.100.12", isError=True, durationMs=4),
               entry("d9", {"role": "bashExecution", "command": "echo operator", "output": "operator 198.51.100.14\n", "exitCode": 0}),
               json.dumps({"type": "session", "version": 3, "id": "s", "cwd": "/w", "parentSession": str(other_file)})]
    workspace_with("MS", {"s.jsonl": "\n".join(sources) + "\n"}, [])
    listed = host_map(root, "MS", [])[1].hosts
    seen_keys, tried_keys = sorted(k for k, h in listed.items() if h.seen), sorted(k for k, h in listed.items() if h.blocked)
    ok("REQ-RPT-080", seen_keys == ["198.51.100.10", "198.51.100.12", "198.51.100.13", "198.51.100.14"] and tried_keys == ["198.51.100.11"] and len(listed) == 5,
       f"only the text of what a command printed counts, also when it failed or was typed with !: not details, nested calls, images, the output file, model or user text, read or grep, "
       f"the result of a blocked call, nor the command line of one that ran; the command of a blocked call is an attempt ({seen_keys}, {tried_keys})")

    # ---- REQ-RPT-080: blocked attempts, and the budgets
    flood = [*ran("f1", "c1", "echo flood", "\n".join(f"x 9.{a}.{b}.1" for a in range(1, 4) for b in range(1, 201)))]
    attempts = [*blocked("g1", "c2", "curl -s http://8.8.8.8/ http://10.0.0.5/"), *blocked("g2", "c3", "nmap 9.9.9.0/24 8.8.8.8"), *ran("g3", "c4", "echo again", "8.8.8.8 seen")]
    workspace_with("MB", {"s.jsonl": "\n".join(flood + attempts) + "\n"}, ["10.0.0.0/24"])
    saved = (_adata.MAP_SCAN_MAX, _adata.MAP_SEEN_MAX, _adata.MAP_BLOCKED_MAX, _adata.MAP_EDGES_MAX, _adata.MAP_PAIRS_MAX, _adata.MAP_TEXT_MAX)
    cov, tried = host_map(root, "MB", ["10.0.0.0/24"])
    ok("REQ-RPT-080", tried.hosts["8.8.8.8"].blocked == 2 and tried.hosts["8.8.8.8"].seen == 1 and tried.hosts["9.9.9.0"].blocked == 1 and tried.hosts["9.9.9.0"].seen == 0
       and "10.0.0.5" not in tried.hosts and tried.capped and len([h for h in tried.hosts.values() if h.seen]) == _adata.MAP_SEEN_MAX,
       f"a command the guard blocked that names an address outside scope makes an attempt (one per command, also when it was seen in outputs; a network address with its mask counts as its first address), "
       f"and 600 invented addresses in outputs fill their own budget of {_adata.MAP_SEEN_MAX} without hiding the attempts ({ {k: (h.seen, h.blocked) for k, h in tried.hosts.items() if h.blocked} }, capped={tried.capped})")
    try:
        _adata.MAP_SCAN_MAX = 3
        cov, tried = host_map(root, "MB", ["10.0.0.0/24"])
        outputs_only = [k for k, h in tried.hosts.items() if h.seen]
        ok("REQ-RPT-080", tried.capped and len(outputs_only) == 3 and tried.hosts["8.8.8.8"].blocked == 2 and tried.hosts["8.8.8.8"].seen == 1 and cov.commands == 4 and not cov.partial,
           f"past the match budget the outputs stop being mined and the page says so, the blocked commands have their own budget, and the command count of each asset is untouched ({cov.commands})")
        _adata.MAP_SCAN_MAX = saved[0]
        _adata.MAP_TEXT_MAX = 60
        cov, tried = host_map(root, "MB", ["10.0.0.0/24"])
        ok("REQ-RPT-080", tried.capped and 0 < len([h for h in tried.hosts.values() if h.seen]) <= 6 and tried.hosts["8.8.8.8"].blocked == 2 and tried.hosts["8.8.8.8"].seen == 1 and cov.commands == 4 and not cov.partial,
           f"past the budget of result text only the start of the text is read (here 60 characters), the rest is not scanned, and the map says so: scanning time is bounded by characters, not only by matches")
        _adata.MAP_TEXT_MAX = saved[5]
        _adata.MAP_SEEN_MAX = 2
        tried = host_map(root, "MB", ["10.0.0.0/24"])[1]
        ok("REQ-RPT-080", tried.capped and len(tried.hosts) == 3, f"past the cap of distinct addresses nothing new is tracked from outputs and the attempts still are ({sorted(tried.hosts)})")
        _adata.MAP_SEEN_MAX, _adata.MAP_BLOCKED_MAX = saved[1], 0
        tried = host_map(root, "MB", ["10.0.0.0/24"])[1]
        ok("REQ-RPT-080", tried.capped and tried.hosts["8.8.8.8"].blocked == 2 and "9.9.9.0" not in tried.hosts, "past the cap of attempted addresses a new one is not tracked and the map says so")
        _adata.MAP_BLOCKED_MAX = saved[2]
        many_sources = ran("h1", "c1", "nmap " + " ".join(f"10.1.0.{n}" for n in range(1, 31)), "found 8.8.8.8 and 1.1.1.1 and 9.9.9.9")
        workspace_with("ME", {"s.jsonl": "\n".join(many_sources) + "\n"}, [f"10.1.0.{n}" for n in range(1, 31)])
        _adata.MAP_EDGES_MAX = 4
        tried = host_map(root, "ME", [f"10.1.0.{n}" for n in range(1, 31)])[1]
        ok("REQ-RPT-080", tried.capped and sum(len(h.sources) for h in tried.hosts.values()) <= 4 and len(tried.hosts) == 3, "past the cap of distinct (asset, address) edges no new edge is kept and the map says so; the addresses stay")
        _adata.MAP_EDGES_MAX, _adata.MAP_PAIRS_MAX = saved[3], 10
        tried = host_map(root, "ME", [f"10.1.0.{n}" for n in range(1, 31)])[1]
        ok("REQ-RPT-080", tried.capped and len(tried.hosts) == 3 and sum(len(h.sources) for h in tried.hosts.values()) == 0,
           "a command that names many assets and an output with many addresses spend a pair budget, not unbounded time: past it no edge is added")
    finally:
        _adata.MAP_SCAN_MAX, _adata.MAP_SEEN_MAX, _adata.MAP_BLOCKED_MAX, _adata.MAP_EDGES_MAX, _adata.MAP_PAIRS_MAX, _adata.MAP_TEXT_MAX = saved

    # ---- REQ-RPT-080: only typed data comes out
    typed = host_map(root, "M", scope)[1]
    ok("REQ-RPT-080", all(str(ipaddress.IPv4Address(k)) == k and type(h.seen) is int and type(h.blocked) is int and type(h.public) is bool and (h.last is None or isinstance(h.last, datetime))
                         and all(type(a) is int and type(n) is int for a, n in h.sources.items()) for k, h in typed.hosts.items())
       and all(type(i) is int and all(str(ipaddress.IPv4Address(a)) == a for a in found) and type(more) is bool for i, (found, more) in typed.inside.items()) and type(typed.capped) is bool,
       "the map holds only canonical IPv4 strings, integers, booleans and datetimes: no text of a session")


    # ---- REQ-RPT-081: the drawing
    import random
    drawn_columns = [("Alcance", [("10.0.0.0/24", "st-other"), ("192.0.2.10", "st-triaged"), ("sin activo nombrado", "st-hypothesis")]),
                     ("Fuera del alcance", [("8.8.8.8 · pública", "sev-high"), ("<script>alert(1)</script>" + "x" * 60, "st-refuted"), ("172.16.0.9 · privada", "st-hypothesis")])]
    drawn_edges = [(0, 0, 0), (0, 0, 2), (0, 1, 0), (0, 2, 1)]
    figure = layered_svg(drawn_columns, drawn_edges, "Mapa <de> prueba")
    tags = set(re.findall(r"</?([A-Za-z][A-Za-z0-9]*)", figure))
    attributes = set(re.findall(r'\s([a-zA-Z-]+)=', figure))
    classes = {c for group in re.findall(r'class="([^"]*)"', figure) for c in group.split()}
    shuffled = []
    for seed in range(5):
        again = drawn_edges * 2
        random.Random(seed).shuffle(again)
        shuffled.append(layered_svg(drawn_columns, again, "Mapa <de> prueba"))
    ok("REQ-RPT-081", tags == {"svg", "title", "g", "rect", "path", "text"} and attributes <= {"viewBox", "width", "height", "role", "aria-labelledby", "id", "class", "fill", "stroke", "stroke-opacity", "d", "x", "y", "rx", "font-size", "font-weight"}
       and classes <= MAP_CLASSES and not re.search(r"style|\son\w+=|href|xmlns|http|<use|<image|<foreignObject|<script|javascript", figure, re.I),
       f"the drawing uses only svg, title, g, rect, path and text, with presentation attributes and the fixed classes: no style, event, href, xmlns, http, use, image, foreignObject or script ({sorted(tags)}, {sorted(attributes)}, {sorted(classes)})")
    ok("REQ-RPT-081", all(s == figure for s in shuffled), "the same nodes with the edges shuffled and repeated give the same bytes")
    ok("REQ-RPT-081", "&lt;script&gt;alert(1)" in figure and "<script" not in figure and "…" in figure and "x" * 40 not in figure and "<title" in figure and "Mapa &lt;de&gt; prueba" in figure,
       "a label is escaped and cut at 64 characters (the table keeps it whole), and the title is escaped")
    try:
        layered_svg([("A", [("x", "evil")])], [], "t")
        refused_class = False
    except ValueError:
        refused_class = True
    ok("REQ-RPT-081", refused_class and not re.search(r'(?<![\w-])(?:x|y|width|height|viewBox)="[^"]*\.', figure) and 'viewBox="0 0 696 120"' in figure,
       "a class outside the fixed list makes the drawing fail, and the geometry is integers (a column of 168 px, a 64 px gap and a column as wide as its 64-character label, three rows)")

    # ---- spec 050: a group heading in layered_svg, and map_drawing by groups
    headed = [("A", [("a1", "st-other")]), ("B", [("Grupo <uno>",), ("b1", "st-hypothesis"), ("Grupo dos" + "y" * 80,), ("b2", "sev-high")])]
    headed_svg = layered_svg(headed, [(0, 0, 1), (0, 0, 3)], "t")
    ok("REQ-RPT-081", set(re.findall(r"</?([A-Za-z][A-Za-z0-9]*)", headed_svg)) == tags and set(re.findall(r'\s([a-zA-Z-]+)=', headed_svg)) <= attributes and "href" not in headed_svg
       and map_headings(headed_svg) == (["A", "B"], ["Grupo &lt;uno&gt;", "Grupo dos" + "y" * 54 + "…"]) and headed_svg.count("<rect ") == 3 and 'viewBox="0 0 696 148"' in headed_svg
       and headed_svg == layered_svg(headed, [(0, 0, 3), (0, 0, 1), (0, 0, 1)], "t"),
       "spec 050: a node (text,) is a group heading: a row of bold text with no box, escaped and cut like a label, with the elements and attributes the drawing already had, and the same bytes with the edges shuffled")
    ok("REQ-RPT-081", set(MAP_GROUPS) == (set(NET_TAGS) - OWN_TAGS - {"Target Network (scope)"}) | {""} and len(MAP_GROUPS) == len(set(MAP_GROUPS)) and MAP_GROUPS[0] == "",
       "spec 050: every tag an address outside the scope can get is a group of the drawing, once, and the untagged ones come first: a new tag cannot vanish from the drawing")
    seen_host = lambda blocked=0, sources=None: Host(1, blocked, None, False, sources or {})
    unit_tags = {"9.9.9.9": "Public (out of scope)", "10.0.0.10": "Target Network (out of scope)", "10.0.0.9": "Target Network (out of scope)", "172.17.0.1": "Toolbox Gateway", "203.0.113.1": "KB Reference",
                 "10.30.9.9": "Internal Network (out of scope)", "172.17.0.77": "Toolbox Network"}
    unit_hosts = {"9.9.9.9": seen_host(2, {0: 1}), "10.0.0.10": seen_host(0, {-1: 1}), "10.0.0.9": seen_host(0, {0: 1, 1: 1}), "172.17.0.1": seen_host(0, {1: 1}), "203.0.113.1": seen_host(),
                  "10.30.9.9": seen_host(), "172.17.0.77": seen_host()}
    unit_svg, unit_assets, unit_drawn = map_drawing(["a.test", "b.test", "c.test"], [2, 1, 0], list(unit_hosts.items()), unit_tags, "Fuera del alcance")
    unit_columns = map_columns(unit_svg)
    ok("REQ-RPT-081", unit_columns == {"Operator side": [("", "172.17.0.1 — Toolbox Gateway")], "Scope": [("", "a.test"), ("", "b.test"), ("", "c.test")],
                                       "Fuera del alcance": [("Target Network (out of scope)", "10.0.0.9"), ("Target Network (out of scope)", "10.0.0.10"), ("Toolbox Network", "172.17.0.77"),
                                                             ("Internal Network (out of scope)", "10.30.9.9"), ("Public (out of scope)", "9.9.9.9 · blocked ×2"), ("KB Reference", "203.0.113.1")]}
       and (unit_assets, unit_drawn) == (3, 7) and len(re.findall(r'<path d="M[^"]*"/>', unit_svg)) == 4 and "sin activo nombrado" not in unit_svg,
       f"spec 050 (AC3, AC4, AC5): map_drawing groups the addresses outside by tag, in the fixed order and by number, labels them by their address alone, and draws one curve per named asset: none for source -1 ({unit_columns})")
    many_hosts = {**{f"172.17.1.{n}": seen_host() for n in range(1, 41)}, **{f"7.7.7.{n}": seen_host(1 if n == 40 else 0) for n in range(1, 41)}, "172.17.2.9": seen_host(3)}
    many_tags = {ip: "Toolbox" if ip.startswith("172.") else "Unclassified (out of scope)" for ip in many_hosts}
    many_svg, _, many_drawn = map_drawing(["a.test"], [0], map_ordered(many_hosts), many_tags, "Fuera del alcance")
    many_columns = map_columns(many_svg)
    ok("REQ-RPT-081", len(many_columns["Operator side"]) == len(many_columns["Fuera del alcance"]) == MAP_DRAW_MAX and many_drawn == 2 * MAP_DRAW_MAX and many_svg.count("<rect ") == 2 * MAP_DRAW_MAX + 1
       and map_headings(many_svg)[1] == ["Unclassified (out of scope)"] and ("Unclassified (out of scope)", "7.7.7.40 · blocked ×1") in many_columns["Fuera del alcance"]
       and ("", "172.17.2.9 — Toolbox · blocked ×3") in many_columns["Operator side"],
       "spec 050 (AC8): at most MAP_DRAW_MAX boxes per column, a group heading not counted, and the addresses with attempts are the ones kept (the table's order)")
    shot_tags = {**{ip: tag for ip, tag in (("172.17.0.1", "Toolbox Gateway"), ("172.17.0.3", "Toolbox"), ("172.17.255.255", "Toolbox Broadcast"), ("10.40.16.1", "VPN Gateway"), ("2.17.0.1", "Public (out of scope)"), ("172.17.0.0", "Toolbox Network"))},
                 **{ip: "Target Network (out of scope)" for ip in ("10.40.17.255", "10.40.8.0", "10.40.16.0", "10.40.110.0", "10.13.37.0", "10.13.38.0", "10.42.0.0", "10.42.147.145")},
                 **{ip: "Internal Network (out of scope)" for ip in ("172.18.0.1", "172.19.0.1", "172.20.0.1", "172.21.0.1", "192.0.2.1", "10.30.1.9", "10.30.122.1")}}
    shot_svg = map_drawing(["10.42.248.191", "10.40.17.217"], [1, 2], [(ip, seen_host(1 if ip == "172.17.0.1" else 0, {-1: 1})) for ip in shot_tags], shot_tags, "Fuera del alcance")[0]
    shot_width = int(re.search(r'viewBox="0 0 (\d+) ', shot_svg)[1])
    ok("REQ-RPT-081", shot_width <= 1100 and "<path" not in shot_svg and len(map_labels(shot_svg)) == 2 + 4 + 17 and len(map_headings(shot_svg)[1]) == 4,
       f"spec 050 (AC11): the map of the operator's screenshot (2 assets, 4 own addresses, 17 outside in 4 tags, all seen from a shell) fits in 1 100 px and has no curve ({shot_width} px)")

    # ---- REQ-RPT-081: the page
    ctx = Ctx(root, 4993, True)

    outside_dir = tmp / "map-outside"
    outside_dir.mkdir()
    (outside_dir / "x.jsonl").write_text("\n".join(ran("o1", "c1", "echo outside", "OUTSIDE 198.51.100.77")) + "\n")
    page_scope = ["10.0.0.0/24", "192.0.2.10", "shop.example.test", "203.0.113.5"]
    page_session = [*first_session, *blocked("p1", "k1", "curl -s http://8.8.4.4/", when="2026-12-10T10:00:00Z"),
                    *ran("p2", "k2", "echo MARK-CMD-CANARY", "MARK-OUT-CANARY evil.example /home/x/secreto 5.5.5.5", when="<script>alert(1)</script>"),
                    json.dumps({"type": "session", "version": 3, "id": "s", "cwd": "/w", "parentSession": str(outside_dir / "x.jsonl")}),
                    *ran("p3", "k3", "echo x", "see file", fullOutputPath=str(outside_dir / "x.jsonl"))]
    folder = workspace_with("MP", {"s1.jsonl": "\n".join(page_session) + "\n"}, page_scope)
    os.mkfifo(folder / "x.jsonl")
    (folder / "dir.jsonl").mkdir()
    (folder / "dir.jsonl" / "inner.jsonl").write_text("\n".join(ran("q1", "c1", "echo dir", "DIR 198.51.100.78")) + "\n")
    (folder / "link.jsonl").symlink_to(outside_dir / "x.jsonl")
    make_workspace(root, "MQ", [])
    (root / "engagements" / "MQ" / ".pi-sessions").symlink_to(outside_dir)
    (root / "engagements" / "MQ" / "scope.txt").write_text("10.0.0.5\n")
    workspace_with("MOTHER", {"b.jsonl": "\n".join(ran("z1", "c1", "echo b", "B-ONLY 203.0.113.50")) + "\n"}, ["10.0.0.5"])
    page_before = {str(f.relative_to(root / "engagements" / "MP")): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted((root / "engagements" / "MP").rglob("*")) if f.is_file() and not f.is_symlink() and f.name != "x.jsonl"}
    started = time.monotonic()
    answer = request(ctx, "/w/MP/mapa", extra=SAME_ORIGIN)
    page_text, took = answer[2], time.monotonic() - started
    ok("REQ-RPT-081", answer[0] == 200 and took < load_scaled(3) and "En alcance 4 · Fuera del alcance 6 · Operator side 0 · Intentos no ejecutados 1" in page_text and "<h1>Mapa</h1>" in page_text,
       f"GET /w/<ws>/mapa answers 200 with «En alcance N · Fuera del alcance V · Operator side T · Intentos no ejecutados K» ({took:.2f} s)")
    addresses = ["8.8.8.8", "8.8.4.4", "198.51.100.9", "203.0.113.77", "172.16.0.9", "5.5.5.5"]
    row_of = lambda ip: re.search(rf'<tr><th scope="row"><code>{re.escape(ip)}</code>(.*?)</tr>', page_text, re.S)
    rows = {ip: (re.sub(r"<[^>]+>", " ", row_of(ip)[1]).split() if row_of(ip) else None) for ip in addresses}
    ok("REQ-RPT-081", all(rows.values()) and "Intento no ejecutado" in " ".join(rows["8.8.4.4"]) and "Visto, fuera del alcance" in " ".join(rows["8.8.8.8"]) and "Unclassified" in " ".join(rows["8.8.8.8"])
       and "pública" not in " ".join(rows["8.8.8.8"]) and "privada" not in " ".join(rows["172.16.0.9"]) and "blocked ×1" in " ".join(rows["8.8.4.4"]) and "2 salidas" in " ".join(rows["8.8.8.8"]) and "1 intento no ejecutado" in " ".join(rows["8.8.4.4"]) and "2026-12-10 09:30 UTC" in " ".join(rows["8.8.8.8"])
       and "10.0.0.0/24, 192.0.2.10, shop.example.test" in " ".join(rows["8.8.8.8"]) and "sin activo nombrado" in " ".join(rows["172.16.0.9"]),
       f"each address outside the scope is a row with its canonical form in <code> and its tag (spec 039, no «pública»/«privada»), its state, «visto desde», counts and date ({rows['8.8.8.8']})")
    order = [page_text.find(f"<code>{ip}</code> — ") for ip in ("8.8.4.4", "8.8.8.8", "5.5.5.5", "172.16.0.9", "198.51.100.9", "203.0.113.77")]
    ok("REQ-RPT-081", all(i > 0 for i in order) and order == sorted(order), f"rows come attempts first, then public by commands seen, then private ({order})")
    ok("REQ-RPT-081", all(page_text.count(f"<code>{ip}</code>") == 1 for ip in addresses) and "Esta página no cambia el alcance" in page_text and "la opción e del lanzador" in page_text
       and "confirmar cada host agregado" in page_text and "re-autorización escrita" in page_text and "puede ser de un tercero" in page_text,
       "each address outside the scope is written once in <code> and the fixed text says how to add it by hand, that the guard asks to confirm and that a client engagement needs written re-authorization")
    legend = re.search(r'<p class="panel-hint cov-legend">([^<]*)</p>', page_text)
    ok("REQ-RPT-081", legend is not None and all(p in legend[1] for p in ("no prueba que exista", "ni que esté autorizada", "nadie comprobó que se pueda alcanzar", "tus propias direcciones", "el modelo puede escribir estos archivos"))
       and not re.search(r"accesible|alcanzable", page_text, re.I), "the fixed legend says what an address does not prove and the page never says «accesible» or «alcanzable»")
    for canary in ("alert(1)", "&lt;script", "OUTSIDE", "198.51.100.77", "198.51.100.78", "203.0.113.50", "B-ONLY", "see file"):
        ok("REQ-RPT-081", canary not in page_text, f"{canary} from a session never reaches the HTML, raw or escaped")
    hostile_row = row_of("5.5.5.5")[0] if row_of("5.5.5.5") else ""
    ok("REQ-RPT-081", all(page_text.count(canary) == 1 and canary in hostile_row for canary in ("MARK-CMD-CANARY", "MARK-OUT-CANARY evil.example /home/x/secreto 5.5.5.5")),
       "spec 039: the command and the output line of a session reach the page only as the «Línea» of the address they printed, once")
    ok("REQ-RPT-081", "5.5.5.5" in page_text and "<script" not in page_text and 'class="notice"' not in page_text, "the one address of the hostile output is a row; the page has no script and, with readable sessions, no notice")
    svg_nodes = re.findall(r"<text x=\"\d+\" y=\"\d+\" font-size=\"12\" fill=\"currentColor\">([^<]*)</text>", page_text)
    figure_html = re.search(r"<svg viewBox.*?</svg>", page_text, re.S)[0]
    svg_paths = re.findall(r'<path d="M[^"]*"/>', figure_html)
    asset_cells = re.findall(r'<th scope="row">([^<]+)</th><td><span class="state', page_text)
    expected_edges = sum(1 for h in host_map(root, "MP", page_scope)[1].hosts.values() for source in h.sources if source >= 0)
    ok("REQ-RPT-081", len(svg_nodes) == 4 + 6 and all(any(label.split(" · ")[0] == ip for label in svg_nodes) for ip in addresses) and set(page_scope) <= set(asset_cells) and len(svg_paths) == expected_edges > 0
       and foreign_svg(page_text).count("<svg ") == 2 and "sin activo nombrado" not in figure_html and "172.16.0.9" in svg_nodes and "sin activo nombrado" in " ".join(rows["172.16.0.9"]),
       f"spec 050 (AC5): every node and edge of the drawing is in the tables: four assets and six addresses, one curve per (named asset, address) pair and none from «sin activo nombrado», which only the table says ({len(svg_nodes)} nodes, {len(svg_paths)} paths, {expected_edges} pairs)")
    ok("REQ-RPT-081", list(map_columns(figure_html)) == ["Alcance", "Fuera del alcance"] and map_headings(figure_html)[1] == ["Unclassified (out of scope)"],
       "spec 050 (AC1): with no address of the operator's side the column «Operator side» is not drawn")
    ok("REQ-RPT-081", page_text.count("<caption") == 2 and page_text.count('<th scope="col">') >= 8 and 'class="cov-table"' in page_text and re.search(r"<section[^>]*aria-label=\"Mapa\"", page_text) is not None,
       "the tables have a caption and column headers, and the drawing sits in its own labelled section")
    inside_cell = re.search(r'<th scope="row">10\.0\.0\.0/24</th>.*?</tr>', page_text, re.S)
    ok("REQ-RPT-081", inside_cell is not None and "<code>10.0.0.7</code> — Target Network (scope), <code>10.0.0.8</code> — Target Network (scope)" in inside_cell[0] and "y más" not in inside_cell[0],
       "under a CIDR line the table lists the addresses seen inside, each in <code> with its tag")

    ok("REQ-RPT-081", {str(f.relative_to(root / "engagements" / "MP")): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted((root / "engagements" / "MP").rglob("*")) if f.is_file() and not f.is_symlink() and f.name != "x.jsonl"} == page_before
       and request(ctx, "/w/MP/mapa", method="POST", extra=SAME_ORIGIN)[0] == 405 and set(re.findall(r'<form[^>]*action="([^"]*)"', page_text)) <= {"/barra", "/tema", "/idioma", "/actualizar"},
       "the page never writes: every file of the workspace (scope.txt and the sessions included) keeps its sha256, POST is 405 and there is no form but the bar, theme and update ones")
    ok("REQ-RPT-081", "198.51.100.77" not in request(ctx, "/w/MQ/mapa", extra=SAME_ORIGIN)[2] and "Sin sesiones de Pi" in request(ctx, "/w/MQ/mapa", extra=SAME_ORIGIN)[2]
       and "B-ONLY" not in page_text and "203.0.113.50" not in page_text and "203.0.113.50" in "".join(str(h) for h in host_map(root, "MOTHER", ["10.0.0.5"])[1].hosts),
       "a .pi-sessions that is a symlink is not followed (no sessions), a FIFO, a directory, a symlink and the paths inside a session are never opened, and the sessions of another workspace do not show")
    make_workspace(root, "MN", [])
    ok("REQ-RPT-081", request(ctx, "/w/MN/mapa", extra=SAME_ORIGIN)[0] == 200 and not (root / "engagements" / "MN" / ".pi-sessions").exists() and "Sin sesiones de Pi" in request(ctx, "/w/MN/mapa", extra=SAME_ORIGIN)[2]
       and "Ninguna dirección fuera del alcance apareció en las salidas." in request(ctx, "/w/MN/mapa", extra=SAME_ORIGIN)[2] and foreign_svg(request(ctx, "/w/MN/mapa", extra=SAME_ORIGIN)[2]).count("<svg ") == 1,
       "a workspace with no .pi-sessions gets the sessions notice, the empty message and no drawing, and the directory is not created")
    workspace_with("ML", {"s.jsonl": "\n".join(ran("l1", "c1", "echo", "nothing here")) + "\n"}, page_scope)
    ok("REQ-RPT-081", "Ninguna dirección fuera del alcance apareció en las salidas." in request(ctx, "/w/ML/mapa", extra=SAME_ORIGIN)[2] and "Sin sesiones" not in request(ctx, "/w/ML/mapa", extra=SAME_ORIGIN)[2]
       and "ningún comando reconocible" not in request(ctx, "/w/ML/mapa", extra=SAME_ORIGIN)[2], "with sessions that print no address outside the scope the empty message appears, with no notice")

    # ---- REQ-RPT-081: what the drawing leaves out, and the caps
    forty = [f"10.0.1.{n}" for n in range(1, 41)]
    workspace_with("MD", {"s.jsonl": "\n".join(line for n in range(1, 41) for line in ran(f"m{n}", f"c{n}", f"curl http://10.0.1.{n}/", f"found 7.7.{n}.9")) + "\n"}, forty)
    drawn = request(ctx, "/w/MD/mapa", extra=SAME_ORIGIN)
    ok("REQ-RPT-081", drawn[0] == 200 and re.search(r"<svg viewBox.*?</svg>", drawn[2], re.S)[0].count("<rect ") == 60 and "El dibujo muestra 30 de 40 activos y 30 de 40 direcciones; la tabla las tiene todas." in drawn[2]
       and drawn[2].count("<code>7.7.") == 40 and "Conteo parcial" not in drawn[2],
       "with 40 assets and 40 addresses the drawing keeps 30 boxes per column and says so, and the tables keep all 40 of each")
    saved = _adata.MAP_SEEN_MAX
    try:
        _adata.MAP_SEEN_MAX = 5
        capped_page = request(ctx, "/w/MD/mapa", extra=SAME_ORIGIN)
        ok("REQ-RPT-081", capped_page[0] == 200 and "Conteo parcial: hay más texto o más direcciones" in capped_page[2] and capped_page[2].count("<code>7.7.") == 5,
           "past a cap the page answers 200, says «Conteo parcial» and the drawing and tables hold what was tracked")
    finally:
        _adata.MAP_SEEN_MAX = saved
    code = ("import sys; sys.path.insert(0, %r); import findings_web as w, hashlib, re; from pathlib import Path; ctx = w.Ctx(Path(%r), 4994, True); "
            "r = w.respond('GET', '/w/MD/mapa', '', {'Host': '127.0.0.1:4994', 'Sec-Fetch-Site': 'same-origin'}, ctx, b'')[2].decode(); "
            "print(hashlib.sha256(re.search(r'<svg viewBox.*?</svg>', r, re.S)[0].encode()).hexdigest())") % (str(HERE), str(root))
    digests = {seed: subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONHASHSEED": seed}, capture_output=True, text=True, timeout=60).stdout.strip() for seed in ("1", "2", "3")}
    ok("REQ-RPT-081", len(set(digests.values())) == 1 and all(len(d) == 64 for d in digests.values()), f"the page gives the same drawing in three processes with different PYTHONHASHSEED ({digests})")

    # ---- REQ-RPT-080 / REQ-RPT-081: the third adversarial review (2026-12-10; one row per finding F1-F12 in specs/035-hosts-vistos-mapa/tasks.md)
    # F1: inside or outside the scope is decided with the guard's reading of scope.txt (the table of cases is in selftest_session_commands)
    probe_session = [*ran("h1", "c1", "nmap -sn 192.0.2.10", "Nmap scan report for 198.51.100.9\nHost is up.\n"), *blocked("h2", "c2", "curl http://198.51.100.9/")]
    guard_pages = {"US": ("192.0.2.10\n\x1f198.51.100.0/24\n", 2, 1), "FS": ("192.0.2.10\x1c198.51.100.0/24\n", 1, 1), "LS": ("192.0.2.10\u2028198.51.100.0/24\n", 1, 1),
                   "DOT": ("192.0.2.10\n198.51.100.9.\n", 2, 1), "SP": ("192.0.2.10 198.51.100.0/24\n", 1, 1), "BOM": ("\ufeff198.51.100.0/24\n192.0.2.10\n", 2, 0),
                   "ZERO": ("192.0.2.10\n198.051.100.0/24\n", 2, 0), "CRLF": ("192.0.2.10\r\n198.51.100.0/24 # red\r\n", 2, 0), "SLASH33": ("192.0.2.10\n198.51.100.9/33\n", 2, 1)}
    wrong_pages = []
    for label, (scope_text, assets_n, outside_n) in guard_pages.items():
        workspace_with(f"GP{label}", {"s.jsonl": "\n".join(probe_session) + "\n"}, [])
        (root / "engagements" / f"GP{label}" / "scope.txt").write_text(scope_text)
        guard_map = request(ctx, f"/w/GP{label}/mapa", extra=SAME_ORIGIN)[2]
        expected = f"En alcance {assets_n} · Fuera del alcance {outside_n} · Operator side 0 · Intentos no ejecutados {outside_n}"
        if expected not in guard_map or (f'<th scope="row"><code>198.51.100.9</code> — ' in guard_map) != bool(outside_n):
            wrong_pages.append((label, re.search(r'class="top-meta">([^<]*)', guard_map)[1]))
    ok("REQ-RPT-081", not wrong_pages, f"an address is outside the scope exactly when the guard would not admit it: a line cut by \\x1c, a control character, a final dot, a space or /33 catches nothing; a BOM, leading zeros and CRLF still do ({wrong_pages})")
    ok("REQ-RPT-081", "el guard no la aplica" in request(ctx, "/w/GPDOT/mapa", extra=SAME_ORIGIN)[2] and "Dentro del alcance" in request(ctx, "/w/GPDOT/mapa", extra=SAME_ORIGIN)[2] and "el guard no la aplica" not in request(ctx, "/w/GPBOM/mapa", extra=SAME_ORIGIN)[2]
       and "sólo IPv4 o CIDR IPv4" in request(ctx, "/w/GPBOM/mapa", extra=SAME_ORIGIN)[2], "the line the guard ignores is marked in «Dentro del alcance» and the legend says how inside and outside are decided")

    # F4: an output that does not fit the text budget is cut at its last whitespace, never inside an address
    cut_output = "pre 198.51.100.123 post"
    workspace_with("CUT", {"s.jsonl": "\n".join(ran("c1", "k1", "echo", cut_output)) + "\n"}, [])
    saved_text = _adata.MAP_TEXT_MAX
    try:
        cuts = {}
        for limit in (len("pre 198.51.100.1"), len("pre 198.51.100.123"), len(cut_output)):
            _adata.MAP_TEXT_MAX = limit
            cuts[limit] = (sorted(host_map(root, "CUT", [])[1].hosts), host_map(root, "CUT", [])[1].capped)
    finally:
        _adata.MAP_TEXT_MAX = saved_text
    ok("REQ-RPT-080", cuts == {16: ([], True), 18: ([], True), 23: (["198.51.100.123"], False)},
       f"an output cut by the text budget never leaves 198.51.100.1 out of 198.51.100.123: the unfinished last word is dropped and the map says it is partial ({cuts})")

    # F5: a shell screenshot (session_send) repeats earlier output: counted once per (shell, address), no edge
    send = lambda entry_id, call_id, text, shell: entry(entry_id, {"role": "assistant", "content": [{"type": "toolCall", "id": call_id, "name": "session_send", "arguments": {"name": shell, "input": text}}]})
    screen = "$ nmap -sn 192.0.2.10\nNmap scan report for 198.51.100.50\n$"
    sends = [line for k in range(1, 6) for line in (send(f"s{k}", f"c{k}", f"curl http://192.0.2.1{k}/", "recon"), result_entry(f"s{k}r", f"c{k}", screen, isError=False, durationMs=900))]
    sends += [send("s9", "c9", "ls", "other"), result_entry("s9r", "c9", screen, isError=False, durationMs=900), *ran("s10", "c10", "nmap 192.0.2.10", "again 198.51.100.51"), *ran("s11", "c11", "nmap 192.0.2.10", "again 198.51.100.51")]
    send_scope = ["192.0.2.10"] + [f"192.0.2.1{k}" for k in range(1, 6)]
    workspace_with("SEND", {"s.jsonl": "\n".join(sends) + "\n"}, send_scope)
    screens = host_map(root, "SEND", send_scope)[1].hosts
    send_page = request(ctx, "/w/SEND/mapa", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-080", (screens["198.51.100.50"].seen, screens["198.51.100.50"].sources) == (2, {}) and (screens["198.51.100.51"].seen, len(screens["198.51.100.51"].sources)) == (2, 1)
       and "visto en 2 salidas" in send_page and "una captura de pantalla que repite lo anterior" in send_page,
       f"five session_send results that repeat one screen count once per shell (two shells: 2) and give no edge; a command that really ran twice counts twice ({screens['198.51.100.50']})")

    # F6: separators that stuck to an address: colours, OSC, a literal backslash-n, %2F
    forms = {"colour": "\x1b[1;31m198.51.100.7\x1b[0m", "osc": "\x1b]0;title\x07198.51.100.8\x1b]8;;http://x\x1b\\", "cursor": "\x1b[2K198.51.100.14", "pct2f": "http://h%2F198.51.100.9", "pct3a": "x%3a198.51.100.10",
             "pct40": "u%40198.51.100.11", "literal": "a\\n198.51.100.12\\tb\\r198.51.100.13"}
    workspace_with("ANSI", {"s.jsonl": "\n".join(line for k, (label, text) in enumerate(forms.items()) for line in ran(f"n{k}", f"k{k}", "echo", text)) + "\n"}, [])
    ansi_seen = sorted(host_map(root, "ANSI", [])[1].hosts, key=lambda a: ipaddress.IPv4Address(a))
    ok("REQ-RPT-080", ansi_seen == [f"198.51.100.{n}" for n in (7, 8, 9, 10, 11, 12, 13, 14)],
       f"an address right after a colour or OSC sequence, %2F, %3A, %40 or a literal backslash-n/t/r is read ({ansi_seen})")
    workspace_with("ANSB", {"s.jsonl": "\n".join(blocked("n1", "k1", "curl http://x%2F198.51.100.15/")) + "\n"}, [])
    ok("REQ-RPT-080", "198.51.100.15" in host_map(root, "ANSB", [])[1].hosts, "a blocked command that spells an address after %2F is an attempt")
    ok("REQ-RPT-080", seen_in("Chrome/120.0.0.0 \x1b[1m1.2.3.4.5\x1b[0m v1.2.3.4") == [] and seen_in(ANSI_OR_ESCAPED.sub(" ", "x" * 8 + "\x1b[" * 1000)) == [], "the separators add no address to what was never one")

    # F7: no cell or row grows with the scope lines
    long_name = "h" + "a" * 300 + ".test"
    many_scope = [f"10.20.0.{n}" for n in range(1, 8)] + [long_name]
    workspace_with("BIG", {"s.jsonl": "\n".join(ran("z1", "k1", "nmap " + " ".join(many_scope), "found 198.51.100.60")) + "\n"}, many_scope)
    big_page = request(ctx, "/w/BIG/mapa", extra=SAME_ORIGIN)[2]
    big_grafo = request(ctx, "/w/BIG/grafo", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-081", "y 3 más" in big_page and big_page.count("10.20.0.5,") == 0 and "a" * 200 not in big_page and "a" * 200 not in big_grafo and "…" in big_page,
       "a «Visto desde» cell holds at most five scope lines and says how many more, and a scope line is cut to 120 characters in every table that lists it")
    hostile_cell = sources_cell_html(Host(1, 0, None, False, {0: 1, -1: 1}), ['<script>x</script>"&'])
    ok("REQ-RPT-081", hostile_cell == "&lt;script&gt;x&lt;/script&gt;&quot;&amp;, sin activo nombrado" and sources_cell_html(Host(1, 0, None, False, {}), []) == "—",
       "the «Visto desde» cell escapes a hostile scope line by itself (the function, not the caller) and an empty one is a dash")

    # F9 / F10: texts that say what the file says, and a notice for attempts that did not fit
    aborted = [call_entry("x1", "k1", "nmap 198.51.100.77"), result_entry("x1r", "k1", "Operation aborted", isError=True, details={})]
    workspace_with("ABT", {"s.jsonl": "\n".join(aborted) + "\n"}, [])
    abort_page = request(ctx, "/w/ABT/mapa", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-081", "Intento no ejecutado" in abort_page and "Intentos no ejecutados 1" in abort_page and "el guard bloque" not in abort_page and "bloqueo del guard, aborto o argumentos inválidos" in abort_page
       and "Intento bloqueado" not in abort_page, "an aborted call is an «Intento no ejecutado», and the page says Pi did not run it (guard block, abort or invalid arguments) instead of claiming the guard blocked it")
    flood_attempts = [line for k in range(1, 6) for line in blocked(f"q{k}", f"k{k}", f"curl http://198.51.100.{k}/", when=f"2026-12-10T10:0{k}:00Z")]
    workspace_with("ATT", {"s.jsonl": "\n".join(flood_attempts) + "\n"}, [])
    saved_blocked = _adata.MAP_BLOCKED_MAX
    try:
        _adata.MAP_BLOCKED_MAX = 3
        attempts_page = request(ctx, "/w/ATT/mapa", extra=SAME_ORIGIN)[2]
        attempts_found = host_map(root, "ATT", [])[1]
    finally:
        _adata.MAP_BLOCKED_MAX = saved_blocked
    ok("REQ-RPT-080", attempts_found.attempts_capped and sorted(attempts_found.hosts) == ["198.51.100.3", "198.51.100.4", "198.51.100.5"] and "Hay más de 3 direcciones distintas en comandos que Pi no ejecutó" in attempts_page
       and "Intentos no ejecutados ≥ 3" in attempts_page and not host_map(root, "ABT", [])[1].attempts_capped,
       "more distinct addresses in commands Pi did not run than the cap: the newest are kept and a notice of their own says the older attempts are missing; inside the cap there is none")
    saved_seen = _adata.MAP_SEEN_MAX
    try:
        _adata.MAP_SEEN_MAX = 5
        capped_counts = request(ctx, "/w/MD/mapa", extra=SAME_ORIGIN)[2]
    finally:
        _adata.MAP_SEEN_MAX = saved_seen
    ok("REQ-RPT-081", "Fuera del alcance ≥ 5 ·" in capped_counts, "past a cap the counters of the header are «≥», not a plain number")

    # F11: the Arabic letter mark and the tag characters are shown as U+FFFD
    ok("REQ-RPT-007", esc("a\u061cb\U000e0041c\U000e007fd") == "a\ufffdb\ufffdc\ufffdd" and esc("á b") == "á b", "U+061C and U+E0000-E007F are replaced like the other invisible formatting characters; accents stay")

    # F12 (M8): «pública» comes out of the product, not of the test
    workspace_with("PUB", {"s.jsonl": "\n".join(ran("u1", "k1", "echo", "8.8.8.8 100.64.3.3 10.1.2.3 172.16.4.4 10.0.0.9 198.18.0.5 203.0.113.7")) + "\n"}, [])
    pub_hosts = host_map(root, "PUB", [])[1].hosts
    pub_page = request(ctx, "/w/PUB/mapa", extra=SAME_ORIGIN)[2]
    ok("REQ-RPT-080", {ip: h.public for ip, h in pub_hosts.items()} == {"8.8.8.8": True, "100.64.3.3": False, "10.1.2.3": False, "172.16.4.4": False, "10.0.0.9": False, "198.18.0.5": False, "203.0.113.7": False}
       and pub_page.count('<g class="sev-high">') == 0 and pub_page.count("</code> — Unclassified (out of scope)</th>") == 7,
       "only globally routable addresses are public (shared 100.64/10, benchmarking and documentation ranges are not), for the row order; with no network record no node is orange: "
       "the colour follows the tag (operator decision O4); every row is tagged, none says «pública» (spec 039)")

    # F12 (M9): any <form> of the pages, with or without an action, is one of the bar's
    form_tags = lambda text: re.findall(r"<form\b[^>]*>", text)
    bar_forms = lambda text: all(re.search(r'\saction="(/barra|/tema|/idioma|/actualizar)"', tag) for tag in form_tags(text))
    ok("REQ-RPT-077", all(form_tags(t) and bar_forms(t) for t in (request(ctx, "/w/MP/mapa", extra=SAME_ORIGIN)[2], request(ctx, "/w/MP/matriz", extra=SAME_ORIGIN)[2])) and not bar_forms('<form method="post"><button>x</button></form>')
       and not bar_forms('<form action="/w/MP/agregar">') and bar_forms('<form action="/tema" method="post">'),
       "no <form> on «Mapa» or «Matriz» but the bar's (barra, tema, actualizar), also one written without an action; the check itself refuses a form with none")

    # ---- REQ-RPT-081: the bar, the headers and the style
    bars = {path: request(ctx, path, extra=SAME_ORIGIN)[2] for path in ("/w/MP/", "/w/MP/reporte", "/w/MP/galeria", "/w/MP/mapa")}
    ok("REQ-RPT-081", all('href="/w/MP/mapa"' in b and "/cobertura" not in b for b in bars.values())
       and 'href="/w/MP/mapa" aria-current="page"' in bars["/w/MP/mapa"] and 'href="/w/MP/" aria-current="page"' not in bars["/w/MP/mapa"] and "aria-current=\"page\"><span class=\"ni\"" in bars["/w/MP/mapa"]
       and all('href="/w/MP/mapa" aria-current' not in b for path, b in bars.items() if path != "/w/MP/mapa"),
       "every page of the workspace links «Mapa» and none links the retired «Cobertura»; on /mapa it is the current section and «Hallazgos» is not")
    map_headers, matrix_headers = request(ctx, "/w/MP/mapa", extra=SAME_ORIGIN)[1], request(ctx, "/w/MP/matriz", extra=SAME_ORIGIN)[1]
    ok("REQ-RPT-081", map_headers == matrix_headers and "script-src" not in map_headers["content-security-policy"], "the map has the base CSP without script-src and the same headers as «Matriz»")
    ok("REQ-RPT-054", ".map-box{overflow-x:auto}" in CSS,
       "the map box scrolls sideways")
