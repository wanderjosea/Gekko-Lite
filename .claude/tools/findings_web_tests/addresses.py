"""Address labels and network record presentation."""
from __future__ import annotations

import html
import ipaddress
import json
import re
import time
from functools import partial
from pathlib import Path

from findings_web_pkg.analysis_data import EVIDENCE_COMMAND_MAX, EVIDENCE_LINE_MAX, host_map, reads_only_kb
from findings_web_pkg.analysis_views import NET_TAGS, OWN_TAGS, address_tag, parse_net_record, tag_label
from findings_web_pkg.core import Ctx

from .map_markup import map_columns, map_headings, map_labels
from .support import SAME_ORIGIN, make_workspace, request
from .timing import load_scaled


def selftest_address_tags(ok, tmp: Path) -> None:
    """Spec 039 block 1: the line that printed each address, the KB rule and the tags of «Mapa» and «Grafo», with no network record (AC1, AC3-AC6, AC8, AC9)."""
    root = tmp / "tags"
    ctx = Ctx(root, 4996, True)
    stamp = "2026-12-11T04:00:00Z"
    entry = lambda entry_id, message, when=stamp: json.dumps({"type": "message", "id": entry_id, "parentId": None, "timestamp": when, "message": message})

    def ran(n: str, command: str, output: str, tool: str = "bash", when: str = stamp) -> list[str]:
        field = "input" if tool == "session_send" else "command"
        arguments = {field: command, **({"name": "recon"} if tool == "session_send" else {})}
        return [entry(f"e{n}", {"role": "assistant", "content": [{"type": "toolCall", "id": f"k{n}", "name": tool, "arguments": arguments}]}, when),
                entry(f"e{n}r", {"role": "toolResult", "toolCallId": f"k{n}", "toolName": tool, "content": [{"type": "text", "text": output}], "isError": False, "durationMs": 3}, when)]

    def blocked(n: str, command: str) -> list[str]:
        return [entry(f"e{n}", {"role": "assistant", "content": [{"type": "toolCall", "id": f"k{n}", "name": "bash", "arguments": {"command": command}}]}),
                entry(f"e{n}r", {"role": "toolResult", "toolCallId": f"k{n}", "toolName": "bash", "content": [{"type": "text", "text": "GEKKO: bloqueado"}], "isError": True})]

    def workspace(ws: str, scope: list[str], files: dict[str, list[str]], rows: list | None = None) -> None:
        folder = make_workspace(root, ws, rows or [])
        (folder / "scope.txt").write_text("\n".join(scope) + "\n")
        (folder / ".pi-sessions").mkdir()
        for name, lines in files.items():
            (folder / ".pi-sessions" / name).write_text("\n".join(lines) + "\n")

    request = partial(_address_page, ctx)

    row_of = lambda page_text, ip: re.search(rf'<tr><th scope="row"><code>{re.escape(ip)}</code>(.*?)</tr>', page_text, re.S)
    head_of = lambda page_text, ip: html.unescape(re.sub(r"<[^>]+>", "", re.search(rf'<tr><th scope="row">(<code>{re.escape(ip)}</code>[^<]*)</th>', page_text)[1]))
    kb = f"{root}/kb"

    # ---- REQ-RPT-085: the closed list and the pure tag
    ok("REQ-RPT-085", NET_TAGS == ("Target Network (scope)", "VPN", "VPN Gateway", "Toolbox", "Toolbox Gateway", "Toolbox Broadcast", "Operator Host", "Operator Gateway", "Operator Broadcast",
                                   "KB Reference", "Target Network (out of scope)", "Toolbox Network", "Operator Network", "Internal Network (out of scope)", "Public (out of scope)",
                                   "Unclassified (out of scope)"), "the tags are a constant: the closed list of spec 039 §4.1, in its order of precedence")
    ok("REQ-RPT-085", [address_tag(True, True), address_tag(True, False), address_tag(False, True), address_tag(False, False)]
       == ["Target Network (scope)", "Target Network (scope)", "KB Reference", "Unclassified (out of scope)"],
       "precedence: inside the scope wins over the KB rule; with no network record anything else outside the scope is «Unclassified (out of scope)»")
    try:
        tag_label("198.51.100.1", "Attacker", 0)
        refused = False
    except ValueError:
        refused = True
    ok("REQ-RPT-085", refused and tag_label("198.51.100.1", "KB Reference", 0) == "198.51.100.1 — KB Reference" and tag_label("198.51.100.1", "Unclassified (out of scope)", 3)
       == "198.51.100.1 — Unclassified (out of scope) · blocked ×3", "a label is «<ip> — <Tag>» (« · blocked ×N» with attempts) and a tag outside the list is a program error")

    # ---- REQ-RPT-085: rule C, a command that only reads the repo's kb/
    cwd = root / "engagements" / "T"
    yes = [f"grep -rn Struts {kb}/", f"cd {root} && grep -rn Struts kb/techniques/", f"cat {kb}/techniques/a.md {kb}/b.md", f"grep -rni --include=*.md 'struts 2' {kb}/techniques"]
    no = ["grep -rn Struts kb/", f"grep -rn Struts {kb}/ {cwd}/notes.md", f"cat {kb}/../engagements/T/notes.md", f"grep -rn Struts {kb}/ | head", f"sh -c 'cat notes' {kb}/x",
          f"cat notes.md {kb}/x", f"grep -r x . {kb}/", f"/tmp/cat {kb}/x", f"grep -rn Struts {kb}/; cat notes.md", f"cat $HOME/x {kb}/x", f"cat {kb}/x > /tmp/y", f"cat < notes.md {kb}/x",
          f"grep -rn Struts {kb}/\ncat notes.md", f"grep -rn Struts {kb}/ `cat x`", f"grep --exclude-from=/etc/x Struts {kb}/", f"cd /tmp && grep -rn Struts {kb}/ .", f"grep Struts", f"cat {root}/kbx/a",
          f"grep -rn 'unterminated {kb}/", f"rg --pre sh x {kb}/a"]
    wrong = [c for c in yes if not reads_only_kb(c, root, cwd)] + [c for c in no if reads_only_kb(c, root, cwd)]
    ok("REQ-RPT-085", not wrong, f"rule C: only a reader (grep, cat…) whose every path resolves under <root>/kb/, with no shell syntax, is a KB read; a relative kb/ outside a «cd <root> &&», "
       f"a second file, ../, a pipe, sh -c, a variable, a redirection, a second line or another program is not ({wrong})")

    # ---- the run of spec 039 §1, in documentation and invented private ranges, with no network record (AC3, and AC2 without record)
    scope = ["192.0.2.178", "198.51.100.0/24"]
    run = [*ran("1", f"grep -rn Struts {kb}/techniques/", "kb/techniques/struts.md:12: afecta a Struts ≤ 203.0.113.61 (versión)"),
           *ran("2", "ip a", "2: eth0: <BROADCAST>\n    inet 172.17.0.2/16 brd 172.17.255.255 scope global eth0\n3: tun0: <POINTOPOINT>\n    inet 10.9.9.9/24 scope global tun0\n"),
           *ran("3", "ip route", "default via 10.9.9.1 dev tun0\n172.17.0.0/16 dev eth0 src 172.17.0.2\ndefault via 172.17.0.1 dev eth0\n"),
           *ran("4", "cat notes.md", "la caja estaba en 10.9.10.17 antes del reinicio"),
           *ran("5", "nxc ssh 192.0.2.178 --log", "Accepted publickey for user from 10.9.8.27 port 50022"),
           *ran("6", "dig @192.0.2.178 intranet.example", "intranet.example. 300 IN A 10.55.0.1\nsweep 198.51.100.20"),
           *ran("7", f"grep -rn 192.0.2.178 {kb}/", "kb/notes.md: ejemplo 203.0.113.62 junto a 192.0.2.178"),
           *ran("8", f"grep -rn Struts {kb}/", "otra vez 203.0.113.63"), *ran("9", "echo 203.0.113.63", "203.0.113.63"),
           *ran("10", f"grep -rn Struts {kb}/", "y 203.0.113.64"), *blocked("11", "curl http://203.0.113.64/"),
           *ran("12", f"cat {kb}/a.md", "pantalla 203.0.113.65"), *ran("13", f"cat {kb}/a.md", "pantalla 203.0.113.65", tool="session_send")]
    workspace("T", scope, {"s.jsonl": run}, [{"id": "F-1", "title": "x", "severity": "high", "status": "triaged", "target": "192.0.2.178"}])
    found = host_map(root, "T", scope)[1].hosts
    tags = {ip: address_tag(False, host.kb_only) for ip, host in found.items()}
    expected = {"203.0.113.61": "KB Reference", "203.0.113.62": "KB Reference", "203.0.113.63": "Unclassified (out of scope)", "203.0.113.64": "Unclassified (out of scope)",
                "203.0.113.65": "Unclassified (out of scope)", **{ip: "Unclassified (out of scope)" for ip in ("172.17.0.2", "172.17.255.255", "10.9.9.9", "10.9.9.1", "172.17.0.1", "10.9.10.17", "10.9.8.27", "10.55.0.1")}}
    ok("REQ-RPT-085", tags == expected, f"with no network record an address read only from kb/ is «KB Reference» and every other one outside the scope is «Unclassified (out of scope)»; "
       f"one also printed by another command, also named by a blocked command or also on a shell screen loses «KB Reference» ({ {ip: t for ip, t in tags.items() if t != expected.get(ip)} })")
    mapa = request("/w/T/mapa")
    heads = {ip: head_of(mapa, ip) for ip in expected}
    ok("REQ-RPT-085", heads == {ip: f"{ip} — {tag}" + (" · blocked ×1" if ip == "203.0.113.64" else "") for ip, tag in expected.items()},
       f"each row of «Mapa» heads with «<ip> — <Tag>», « · blocked ×N» with attempts ({heads})")
    unhinted = re.sub(r'<p class="panel-hint[^"]*">[^<]*</p>|<details class="literal cov-legend">.*?</details>', "", mapa, flags=re.S)  # the legend names every tag
    ok("REQ-RPT-085", not re.search(r"— (VPN|Toolbox|Operator|Internal Network|Public|Target Network \(out)", unhinted) and "Gateway" not in unhinted and "Broadcast" not in unhinted
       and 'aria-label="Operator side"' not in mapa,
       "the output decides nothing (AC3): «inet 10.9.9.9/24 … tun0», «default via 10.9.9.1» and the eth0 lines of ip a and ip route give no VPN, Toolbox, Gateway or Broadcast tag")
    labels, groups = map_labels(re.search(r"<svg viewBox.*?</svg>", mapa, re.S)[0]), map_headings(re.search(r"<svg viewBox.*?</svg>", mapa, re.S)[0])[1]
    ok("REQ-RPT-085", groups == ["Unclassified (out of scope)", "KB Reference"] and {"203.0.113.61", "10.9.9.9", "203.0.113.64 · blocked ×1"} <= set(labels) and not any(" — " in label for label in labels),
       f"spec 050: the drawing writes each tag whole, not cut, once, as the heading of its group, and each address under it as «<ip>» or «<ip> · blocked ×N» ({groups}, {labels[:4]})")
    inside = re.search(r'<th scope="row">198\.51\.100\.0/24</th>.*?</tr>', mapa, re.S)
    ok("REQ-RPT-085", inside is not None and "<code>198.51.100.20</code> — Target Network (scope)" in inside[0], "an address seen inside a scope CIDR line is «Target Network (scope)» in «Dentro del alcance»")
    ok("REQ-RPT-085", "sin registro de red para estas direcciones" in mapa and "KB Reference" in mapa.split('class="panel-hint cov-legend">', 1)[1].split("</details>", 1)[0],
       "with Unclassified rows the page says there is no network record for them, and the legend says what each tag of the page means")

    # ---- AC1: the command and the line where the address was last seen
    ok("REQ-RPT-081", "nxc ssh 192.0.2.178 --log" in row_of(mapa, "10.9.8.27")[1] and "Accepted publickey for user from 10.9.8.27 port 50022" in row_of(mapa, "10.9.8.27")[1]
       and "cat notes.md" in row_of(mapa, "10.9.10.17")[1] and "afecta a Struts ≤ 203.0.113.61 (versión)" in row_of(mapa, "203.0.113.61")[1],
       "each row shows the command and the line of output where the address was seen")
    hostile_line = "A" * 500_000 + " <script>alert(1)</script> \x1b[31m‮​⁦ 198.51.100.200 \x1b[0m&amp; " + "B" * 500_000
    late = "2026-12-11T05:00:00Z"
    hostile = [*ran("1", "echo old", "antes 198.51.100.200 viejo"), *ran("2", "printf '%s' \"$(cat <<'EOF'\n" + "<b>" * 2000 + "\nEOF\n)\"", hostile_line, when=late),
               *ran("3", "echo older", "198.51.100.200 más viejo", when="2026-12-10T00:00:00Z")]
    workspace("H", ["192.0.2.1"], {"s.jsonl": hostile})
    started = time.monotonic()
    hostile_page = request("/w/H/mapa")
    took = time.monotonic() - started
    cells = re.findall(r"<td>(.*?)</td>", row_of(hostile_page, "198.51.100.200")[1], re.S)
    evidence = [c for c in cells if "198.51.100.200" in c]
    command_part, line_part = (re.search(r"<code>(.*?)</code>(.*)", evidence[0], re.S).groups() if evidence else ("", ""))
    shown_line = html.unescape(re.sub(r"<[^>]+>", "", line_part)).strip(" ·")
    ok("REQ-RPT-081", evidence and len(html.unescape(command_part)) <= 80 and 0 < len(shown_line) <= 100 and "198.51.100.200" in shown_line and "&lt;script&gt;" in line_part and "<script" not in hostile_page
       and "\x1b" not in hostile_page and not re.search("[‮​⁦]", hostile_page) and "�" in shown_line and "&amp;amp;" in line_part and "viejo" not in hostile_page and took < load_scaled(3),
       f"the line is the newest sighting, cut to 100 characters around the address on a 1 MiB line, with ANSI dropped, bidi and zero-width as U+FFFD, and escaped; the command is cut to 80 "
       f"({shown_line!r}, {took:.2f} s)")
    found_hosts = host_map(root, "H", ["192.0.2.1"])[1].hosts
    ok("REQ-RPT-080", all(type(h.evidence) is tuple and len(h.evidence) == 2 and all(type(part) is str for part in h.evidence) and len(h.evidence[0]) <= EVIDENCE_COMMAND_MAX
                          and len(h.evidence[1]) <= EVIDENCE_LINE_MAX and type(h.kb_only) is bool for h in found_hosts.values()),
       "of a session only the evidence pair leaves as text: the command cut to 80 and the line cut to 100 characters")

    # ---- AC8: «Grafo» gives each address the same tag as «Mapa»
    grafo = request("/w/T/grafo")
    graph_labels = re.findall(r'<text x="\d+" y="\d+" font-size="12" fill="currentColor">([^<]*)</text>', re.search(r"<svg viewBox.*?</svg>", grafo, re.S)[0])
    graph_tags = {label.split(" — ")[0]: label.split(" — ")[1].split(" · ")[0] for label in graph_labels if " — " in label}
    activos = re.findall(r"<code>([\d.]+)</code> — ([^<,]+?)(?:,|</td>| y )", grafo)
    ok("REQ-RPT-085", graph_tags and all(expected[ip] == tag for ip, tag in graph_tags.items()) and {"10.55.0.1", "203.0.113.62"} <= set(graph_tags)
       and activos and all(expected[ip] == tag.strip() for ip, tag in activos) and all(tag in NET_TAGS for tag in graph_tags.values()),
       f"«Grafo» gives each address of its drawing and of «Vistas desde aquí» the tag «Mapa» gives it ({graph_tags}, {activos})")

    # ---- REQ-RPT-081: with scope.txt not read whole no tag says «out of scope»
    workspace("U", ["192.0.2.178"], {"s.jsonl": run})
    (root / "engagements" / "U" / "scope.txt").unlink()
    (root / "engagements" / "U" / "scope.txt").symlink_to(root / "engagements" / "T" / "scope.txt")
    unread = {page: request(f"/w/U/{page}") for page in ("mapa", "grafo")}
    ok("REQ-RPT-081", "(out of scope)" not in re.sub(r'<p class="panel-hint[^"]*">[^<]*</p>|<details class="literal cov-legend">.*?</details>', "", unread["mapa"], flags=re.S) and "Sin línea de alcance leída" in unread["mapa"] and "<code>203.0.113.61</code> — KB Reference" in unread["mapa"] and "(out of scope)" not in unread["grafo"],
       "with scope.txt unreadable no address is tagged «(out of scope)» on «Mapa» or «Grafo»; «KB Reference» says nothing about the scope and stays")
    unread_figure = re.search(r"<svg viewBox.*?</svg>", unread["mapa"], re.S)[0]
    ok("REQ-RPT-081", "Fuera del alcance" not in unread_figure and map_headings(unread_figure) == (["Alcance", "Sin línea de alcance leída"], ["KB Reference"])
       and not any(" — " in label for label in map_labels(unread_figure)) and "203.0.113.61" in map_labels(unread_figure),
       f"spec 050: with scope.txt not read whole the drawing never says «Fuera del alcance»: its column is «Sin línea de alcance leída», the untagged addresses sit under it and only «KB Reference» heads a group ({map_headings(unread_figure)})")

    # ---- AC9: the worst case of «Mapa» with the evidence column
    worst = [line for n in range(500) for line in ran(str(n), "&" * 2000 + f" {n}", "&" * 10_000 + f" {('198.51.100', '203.0.113')[n // 250]}.{n % 250 + 1} " + "&" * 10_000)]
    workspace("W", ["192.0.2.1"], {"a.jsonl": worst[:500], "b.jsonl": worst[500:]})
    started = time.monotonic()
    worst_page = request("/w/W/mapa")
    took = time.monotonic() - started
    ok("REQ-RPT-081", worst_page.count("</code> — Unclassified (out of scope)</th>") == 500 and len(worst_page.encode()) < 1 << 20 and took < load_scaled(3),
       f"500 addresses, each with a command and a line of «&» that escape five times: {len(worst_page.encode())} bytes (under 1 MiB) in {took:.2f} s")



def selftest_network_record(ok, tmp: Path) -> None:
    """Spec 039 block 2: the network record the launcher and the guard write, the record that applies to each address, rows 2-3 and 5-8 and «Operator side» (AC2-AC5, AC8)."""
    root = tmp / "netrec"
    ctx = Ctx(root, 4997, True)
    entry = lambda entry_id, message, when: json.dumps({"type": "message", "id": entry_id, "parentId": None, "timestamp": when, "message": message})

    def ran(n: str, command: str, output: str, when: str = "2026-12-11T04:00:00Z") -> list[str]:
        return [entry(f"e{n}", {"role": "assistant", "content": [{"type": "toolCall", "id": f"k{n}", "name": "bash", "arguments": {"command": command}}]}, when),
                entry(f"e{n}r", {"role": "toolResult", "toolCallId": f"k{n}", "toolName": "bash", "content": [{"type": "text", "text": output}], "isError": False, "durationMs": 3}, when)]

    def blocked(n: str, command: str, when: str = "2026-12-11T04:00:00Z") -> list[str]:
        return [entry(f"e{n}", {"role": "assistant", "content": [{"type": "toolCall", "id": f"k{n}", "name": "bash", "arguments": {"command": command}}]}, when),
                entry(f"e{n}r", {"role": "toolResult", "toolCallId": f"k{n}", "toolName": "bash", "content": [{"type": "text", "text": "GEKKO: bloqueado"}], "isError": True}, when)]

    def workspace(ws: str, scope: list[str], lines: list[str], records: list[str] | str | None = None) -> None:
        folder = make_workspace(root, ws, [{"id": "F-1", "title": "x", "severity": "high", "status": "triaged", "target": scope[0]}])
        (folder / "scope.txt").write_text("\n".join(scope) + "\n")
        (folder / ".pi-sessions").mkdir()
        (folder / ".pi-sessions" / "s.jsonl").write_text("\n".join(lines) + "\n")
        if records is not None:
            (root / ".gekko-state").mkdir(exist_ok=True)
            (root / ".gekko-state" / f"net.{ws}.jsonl").write_text(records if isinstance(records, str) else "\n".join(records) + "\n")

    request = partial(_address_page, ctx)

    def record(t: str, mode: str, addrs: list, routes: list) -> str:
        return json.dumps({"t": t, "mode": mode, "addrs": [{"dev": d, "ip": i, "prefix": p, "brd": b} for d, i, p, b in addrs],
                           "routes": [{"dst": d, "prefix": p, "via": v, "dev": dev} for d, p, v, dev in routes]})

    heads = lambda page_text: {code: html.unescape(rest) for code, rest in re.findall(r'<tr><th scope="row"><code>([\d.]+)</code>([^<]*)</th>', page_text)}
    section = lambda page_text, label: (m[0] if (m := re.search(rf'<section class="panel cov-out" aria-label="{label}">.*?</section>', page_text, re.S)) else "")
    n = lambda ip: int(ipaddress.IPv4Address(ip))
    kb = f"{root}/kb"

    # ---- the reader: every field validated, a line that is not all valid decides nothing
    good = record("2026-12-11T03:00:00Z", "toolbox", [("tun0", "10.9.9.9", 22, None)], [("0.0.0.0", 0, "172.17.0.1", "eth0")])
    parsed = parse_net_record(good)
    ok("REQ-WS-016", parsed is not None and parsed.mode == "toolbox" and parsed.addrs == (("tun0", n("10.9.9.9"), 22, None),) and parsed.routes == ((0, 0, n("172.17.0.1"), "eth0"),),
       "a valid record line parses to its mode, addresses and routes")
    bad_lines = {"not json": "x", "a list": "[]", "deep nesting": "[" * 5000, "mode root": good.replace('"toolbox"', '"root"'), "t without zone": good.replace("03:00:00Z", "03:00:00"),
                 "prefix true": good.replace('"prefix": 22', '"prefix": true'), "prefix 33": good.replace('"prefix": 22', '"prefix": 33'), "ip with a leading zero": good.replace("10.9.9.9", "10.09.9.9"),
                 "ip 999": good.replace("10.9.9.9", "999.9.9.9"), "ip as a number": good.replace('"10.9.9.9"', "168364297"), "dev with markup": good.replace('"tun0"', '"<script>"'),
                 "dev of 16 chars": good.replace('"tun0"', '"tun0123456789abc"'), "via garbage": good.replace('"172.17.0.1"', '"evil"'), "brd garbage": good.replace('"brd": null', '"brd": "x"'),
                 "65 addresses": record("2026-12-11T03:00:00Z", "os", [("eth0", f"10.0.0.{i}", 24, None) for i in range(65)], []),
                 "257 routes": record("2026-12-11T03:00:00Z", "os", [], [(f"10.0.{i // 256}.{i % 256}", 32, None, "eth0") for i in range(257)])}
    accepted = [label for label, line in bad_lines.items() if parse_net_record(line) is not None]
    ok("REQ-WS-016", not accepted, f"a record line with any invalid field or over the writer's caps is skipped whole, never half-read ({accepted})")

    # ---- AC2: the run of spec 039 §1 (documentation and invented private ranges) with a record written by hand
    scope = ["192.0.2.178", "198.51.100.0/24"]
    run = [*ran("1", f"grep -rn Struts {kb}/techniques/", "kb/techniques/struts.md:12: afecta a Struts ≤ 203.0.113.61 (versión)"),
           *ran("2", "ip a", "2: eth0: <BROADCAST>\n    inet 172.17.0.2/16 brd 172.17.255.255 scope global eth0\n3: tun0: <POINTOPOINT>\n    inet 10.9.9.9/22 scope global tun0\n"),
           *ran("3", "ip route", "default via 172.17.0.1 dev eth0\n192.0.2.0/24 via 10.9.9.1 dev tun0\n"),
           *ran("4", "cat notes.md", "la caja estaba en 10.9.10.17 antes del reinicio"),
           *ran("5", "nxc ssh 192.0.2.178 --log", "Accepted publickey for user from 10.9.8.27 port 50022"),
           *ran("6", "dig @192.0.2.178 intranet.example", "intranet.example. 300 IN A 10.55.0.1\nsweep 198.51.100.20"),
           *ran("7", "nmap -sn 172.17.0.0/24", "Nmap scan report for 172.17.0.5"), *ran("8", "echo 203.0.113.63 10.200.1.1 127.0.0.53", "203.0.113.63 10.200.1.1 127.0.0.53"),
           *blocked("9", "curl http://203.0.113.64/")]
    toolbox_record = record("2026-12-11T03:00:00Z", "toolbox", [("eth0", "172.17.0.2", 16, "172.17.255.255"), ("tun0", "10.9.9.9", 22, None)],
                            [("0.0.0.0", 0, "172.17.0.1", "eth0"), ("10.9.8.0", 22, None, "tun0"), ("192.0.2.0", 24, "10.9.9.1", "tun0"), ("198.51.100.0", 24, "10.9.9.1", "tun0"),
                             ("172.17.0.0", 16, None, "eth0"), ("10.200.0.0", 16, "172.17.0.1", "eth0")])
    workspace("R", scope, run, [toolbox_record])
    expected = {"203.0.113.61": "KB Reference", "10.9.9.9": "VPN", "10.9.9.1": "VPN Gateway", "172.17.0.2": "Toolbox", "172.17.0.1": "Toolbox Gateway", "172.17.255.255": "Toolbox Broadcast",
                "10.9.10.17": "Target Network (out of scope)", "10.9.8.27": "Target Network (out of scope)", "172.17.0.5": "Toolbox Network", "10.55.0.1": "Internal Network (out of scope)",
                "203.0.113.63": "Public (out of scope)", "203.0.113.64": "Public (out of scope)", "10.200.1.1": "Unclassified (out of scope)"}
    mapa = request("/w/R/mapa")
    got = {ip: rest.removeprefix(" — ").split(" · ")[0] for ip, rest in heads(mapa).items()}
    ok("REQ-WS-016", got == expected, f"with a record each address of the §1 run gets the tag of its row of §4.1, in its precedence (AC2): {({ip: t for ip, t in got.items() if expected.get(ip) != t})} missing {set(expected) - set(got)}")
    own = section(mapa, "Operator side")
    own_rows = set(heads(own))
    ok("REQ-WS-016", own_rows == {ip for ip, tag in expected.items() if tag in OWN_TAGS} and "En alcance 2 · Fuera del alcance 8 · Operator side 5 · Intentos no ejecutados 1" in mapa
       and not set(heads(section(mapa, "Fuera del alcance"))) & own_rows,
       "rows 2 and 3 are the group «Operator side», apart from «Fuera del alcance», and the subtitle counts them apart (AC2)")
    vpn_row = re.search(r'<tr><th scope="row"><code>10\.9\.9\.9</code>.*?</tr>', own, re.S)
    ok("REQ-WS-016", vpn_row is not None and "ip a" in vpn_row[0] and "inet 10.9.9.9/22 scope global tun0" in vpn_row[0] and "sin activo nombrado" in vpn_row[0]
       and "igual a una dirección del registro" in mapa and "172.17.0.1 es también el docker0" in own,
       "«Operator side» hides nothing: its rows keep the line and the sources, and the page says the tag means «equal to an address of the record», with the private-range clash (AC4)")
    ok("REQ-WS-016", address_tag(True, False, n("10.9.9.9"), parse_net_record(toolbox_record)) == "Target Network (scope)"
       and address_tag(False, True, n("10.9.9.9"), parse_net_record(toolbox_record)) == "VPN" and address_tag(False, True, n("10.55.0.1"), parse_net_record(toolbox_record)) == "KB Reference",
       "an address also on a scope line is «Target Network (scope)» (row 1 first, AC4); rows 2-3 rank above «KB Reference» and «KB Reference» above rows 5-8")
    figure = re.search(r"<svg viewBox.*?</svg>", mapa, re.S)[0]
    node = lambda ip: (m[1] if (m := re.search(rf'<g class="([\w-]+)">(?:(?!</g>).)*?>{re.escape(ip)}(?: [—·] |<)', figure, re.S)) else None)
    ok("REQ-WS-016", figure.count('<g class="sev-high">') == 1 and node("203.0.113.63") == "sev-high" and node("10.55.0.1") == "st-hypothesis" and node("10.9.9.9") == "st-other"
       and node("203.0.113.64") == "st-refuted", f"the colour follows the tag: orange only for «Public (out of scope)», «Operator side» and «KB Reference» grey (operator decision O4) ({node('203.0.113.63')})")
    ok("REQ-WS-016", "sin registro de red para estas direcciones" not in mapa, "with a record that applies, no row says «sin registro de red» (10.200.1.1 has one: it does not place it)")
    # ---- spec 050: the drawing by groups, on a workspace with a network record
    drawn_r = map_columns(figure)
    own_drawn, out_drawn = drawn_r.get("Operator side", []), drawn_r.get("Fuera del alcance", [])
    ok("REQ-RPT-081", list(drawn_r) == ["Operator side", "Alcance", "Fuera del alcance"] and [label for _, label in drawn_r["Alcance"]] == scope,
       f"spec 050 (AC1): with addresses of the operator's side and outside ones the drawing has three columns, «Operator side», «Alcance» and «Fuera del alcance» ({list(drawn_r)})")
    ok("REQ-RPT-081", {label for _, label in own_drawn} == {f"{ip} — {expected[ip]}" for ip in own_rows} and all(group == "" for group, _ in own_drawn)
       and not {label.split(" · ")[0] for _, label in out_drawn} & own_rows,
       f"spec 050 (AC2): the column «Operator side» holds the rows of the table «Operator side», each «<ip> — <Tag>» whole, and none of them is drawn outside ({own_drawn})")
    ok("REQ-RPT-081", map_headings(figure)[1] == ["Target Network (out of scope)", "Toolbox Network", "Internal Network (out of scope)", "Public (out of scope)", "Unclassified (out of scope)", "KB Reference"]
       and [label for group, label in out_drawn if group == "Target Network (out of scope)"] == ["10.9.8.27", "10.9.10.17"]
       and [label for group, label in out_drawn if group == "Public (out of scope)"] == ["203.0.113.63", "203.0.113.64 · blocked ×1"],
       f"spec 050 (AC3, AC4): each tag present heads one group, nearest first, and under it each address is «<ip>» or «<ip> · blocked ×N», by number ({map_headings(figure)[1]})")
    pairs_r = sum(1 for host in host_map(root, "R", scope)[1].hosts.values() for source in host.sources if source >= 0)
    ok("REQ-RPT-081", {label.split(" · ")[0]: group for group, label in out_drawn} == {ip: tag for ip, tag in expected.items() if tag not in OWN_TAGS}
       and len(re.findall(r'<path d="M[^"]*"/>', figure)) == pairs_r > 0 and "sin activo nombrado" not in figure and "(out of scope)" not in " ".join(label for _, label in out_drawn),
       f"spec 050 (AC5, AC6): each address drawn outside sits under the tag its row has, and the curves are the (named asset, address) pairs of «Visto desde» ({pairs_r})")
    os_record = record("2026-12-11T03:00:00Z", "os", [("wlp2s0", "10.0.1.40", 24, "10.0.1.255"), ("tun0", "10.9.9.9", 22, None)],
                       [("0.0.0.0", 0, "10.0.1.1", "wlp2s0"), ("10.0.1.0", 24, None, "wlp2s0"), ("10.9.8.0", 22, None, "tun0")])
    os_tags = {ip: address_tag(False, False, n(ip), parse_net_record(os_record)) for ip in ("10.0.1.40", "10.0.1.1", "10.0.1.255", "10.0.1.77", "10.9.9.9")}
    ok("REQ-WS-016", os_tags == {"10.0.1.40": "Operator Host", "10.0.1.1": "Operator Gateway", "10.0.1.255": "Operator Broadcast", "10.0.1.77": "Operator Network", "10.9.9.9": "VPN"},
       f"in mode os rows 3 and 6 are Operator Host, Operator Gateway, Operator Broadcast and Operator Network (operator decision O3) ({os_tags})")
    bare = parse_net_record(record("2026-12-11T03:00:00Z", "toolbox", [("tun0", "10.9.9.9", 22, None)], []))
    ok("REQ-WS-016", address_tag(False, False, n("10.9.9.50"), bare) == "Internal Network (out of scope)",
       "the subnet of a tunnel interface is not «Toolbox Network»: only a route through the tunnel gives row 5, and with none a private address is row 7")
    pub = record("2026-12-11T03:00:00Z", "toolbox", [("eth0", "172.17.0.2", 16, None)], [("0.0.0.0", 0, "172.17.0.1", "eth0")])
    pub_tags = {ip: address_tag(False, False, n(ip), parse_net_record(pub)) for ip in ("8.8.8.8", "203.0.113.7", "198.18.0.5", "100.64.3.3", "10.1.2.3", "172.16.4.4", "10.0.0.9", "169.254.1.1", "224.0.0.1", "0.0.0.0")}
    ok("REQ-WS-016", pub_tags == {"8.8.8.8": "Public (out of scope)", "203.0.113.7": "Public (out of scope)", "198.18.0.5": "Public (out of scope)", **{ip: "Internal Network (out of scope)" for ip in ("100.64.3.3", "10.1.2.3", "172.16.4.4", "10.0.0.9")},
                         **{ip: "Unclassified (out of scope)" for ip in ("169.254.1.1", "224.0.0.1", "0.0.0.0")}},
       f"private is RFC 1918 plus 100.64/10; documentation and benchmarking ranges are «Public»; loopback, link-local, multicast and 0/8 are never «Public» ({pub_tags})")

    # ---- AC3 with a record: what the output prints decides nothing
    other = record("2026-12-11T03:00:00Z", "toolbox", [("eth0", "172.18.0.2", 16, None), ("tun0", "10.77.0.5", 24, None)], [("0.0.0.0", 0, "172.18.0.1", "eth0"), ("10.77.0.0", 24, None, "tun0")])
    workspace("O", scope, run, [other])
    got_other = {ip: rest.removeprefix(" — ").split(" · ")[0] for ip, rest in heads(request("/w/O/mapa")).items()}
    ok("REQ-WS-016", got_other["10.9.9.9"] == got_other["10.9.9.1"] == got_other["172.17.0.2"] == got_other["172.17.0.1"] == "Internal Network (out of scope)" and got_other["172.17.255.255"] == "Internal Network (out of scope)"
       and not any(t in OWN_TAGS for t in got_other.values()), f"«inet 10.9.9.9/22 … tun0» and «default via 172.17.0.1» in the output, with a record that lists other addresses, give no VPN or Toolbox tag (AC3) ({got_other})")

    # ---- AC5: the record that applies is the newest written at or before the last sighting
    timed = [*ran("1", "echo a", "10.50.0.1", "2026-12-11T04:00:00Z"), *ran("2", "echo b", "10.60.0.1", "2026-12-11T04:00:00Z"), *ran("3", "echo c", "10.60.0.254", "2026-12-11T06:00:00Z"),
             *ran("4", "echo d", "10.70.0.1", "2026-12-11T02:00:00Z")]
    rec_a = record("2026-12-11T03:00:00Z", "toolbox", [("tun0", "10.50.0.1", 24, None)], [("0.0.0.0", 0, "172.17.0.1", "eth0")])
    rec_b = record("2026-12-11T05:00:00Z", "toolbox", [("tun0", "10.60.0.1", 24, None)], [("10.99.0.0", 16, "10.60.0.254", "tun0"), ("10.70.0.0", 24, None, "tun0")])
    workspace("A5", scope, timed, [rec_b, rec_a])
    timed_page = request("/w/A5/mapa")
    got_timed = {ip: rest.removeprefix(" — ").split(" · ")[0] for ip, rest in heads(timed_page).items()}
    ok("REQ-WS-016", got_timed == {"10.50.0.1": "VPN", "10.60.0.1": "Internal Network (out of scope)", "10.60.0.254": "VPN Gateway", "10.70.0.1": "Unclassified (out of scope)"}
       and "sin registro de red para estas direcciones" in timed_page,
       f"each address takes the newest record written at or before its last sighting, whatever the file order; one seen before any record is «Unclassified» and the page says so (AC5) ({got_timed})")
    workspace("L", scope, run, [record("2026-12-11T05:00:00Z", "toolbox", [("tun0", "10.9.9.9", 22, None)], [])])
    late = {ip: rest.removeprefix(" — ").split(" · ")[0] for ip, rest in heads(request("/w/L/mapa")).items()}
    ok("REQ-WS-016", late["10.9.9.9"] == "Unclassified (out of scope)" and set(late.values()) <= {"Unclassified (out of scope)", "KB Reference"},
       "a record written after every sighting applies to none: «Unclassified» or «KB Reference», never rows 2, 3, 5, 6 or 7 (AC5)")

    # ---- a hostile or huge record: no crash, no VPN for an arbitrary address, bounded time
    claim = lambda t: record(t, "toolbox", [("tun0", "10.9.9.9", 22, None)], [])
    hostile = ["x" * 100, "[" * 5000, claim("2026-12-11T03:00:00").replace("tun0", "<script>alert(1)</script>"), claim("2026-12-11T03:00:00Z").replace('"prefix": 22', '"prefix": true'),
               claim("2026-12-11T03:00:00Z").replace('"mode": "toolbox"', '"mode": "os", "mode": "root"'), claim("2026-12-11T03:00:00Z")[:-1] + ', "x": "' + "A" * 20_000 + '"}',
               record("2026-12-11T03:00:00Z", "toolbox", [("tun0", f"10.9.{i // 256}.{i % 256}", 32, None) for i in range(1000)], []), "\x00\xff﻿", '{"t": 1e999}']
    workspace("X", scope, run, "\n".join(hostile) + "\n")
    started = time.monotonic()
    hostile_page = request("/w/X/mapa")
    took = time.monotonic() - started
    hx = {ip: rest.removeprefix(" — ").split(" · ")[0] for ip, rest in heads(hostile_page).items()}
    ok("REQ-WS-016", hostile_page.lower().startswith("<!doctype") and hx.get("10.9.9.9") == "Unclassified (out of scope)" and "<script>alert" not in hostile_page
       and 'aria-label="Operator side"' not in hostile_page and took < load_scaled(3),
       f"a record of garbage, deep nesting, markup, a bool prefix, a duplicated mode, a 20 kB line and 1000 addresses gives no tag of the record ({hx.get('10.9.9.9')}, {took:.2f} s)")
    ok("REQ-WS-016", hx.get("10.9.9.9") == "Unclassified (out of scope)", "the hostile record grants 10.9.9.9 nothing")
    (root / ".gekko-state" / "net.X.jsonl").write_text(("y" * 1000 + "\n") * 3000 + claim("2026-12-11T03:00:00Z") + "\n")
    started = time.monotonic()
    big = {ip: rest.removeprefix(" — ").split(" · ")[0] for ip, rest in heads(request("/w/X/mapa")).items()}
    ok("REQ-WS-016", big.get("10.9.9.9") == "VPN" and time.monotonic() - started < load_scaled(3), "a 3 MB record is read from its last 256 KiB only, and its last valid line applies")
    (root / ".gekko-state" / "net.X.jsonl").unlink()
    (root / ".gekko-state" / "elsewhere.jsonl").write_text(claim("2026-12-11T03:00:00Z") + "\n")
    (root / ".gekko-state" / "net.X.jsonl").symlink_to(root / ".gekko-state" / "elsewhere.jsonl")
    linked = {ip: rest.removeprefix(" — ").split(" · ")[0] for ip, rest in heads(request("/w/X/mapa")).items()}
    ok("REQ-WS-016", linked.get("10.9.9.9") == "Unclassified (out of scope)", "a record path that is a symbolic link is not followed")
    (root / ".gekko-state" / "net.X.jsonl").unlink()
    (root / ".gekko-state" / "net.X.jsonl").mkdir()
    ok("REQ-WS-016", "Unclassified (out of scope)" in request("/w/X/mapa"), "a record path that is a directory is no record, and the page still answers")

    # ---- AC8 and O1 with a record: «Grafo» agrees with «Mapa»; with scope.txt not read whole only «KB Reference» shows
    grafo = request("/w/R/grafo")
    graph_labels = re.findall(r'<text x="\d+" y="\d+" font-size="12" fill="currentColor">([^<]*)</text>', re.search(r"<svg viewBox.*?</svg>", grafo, re.S)[0])
    graph_tags = {label.split(" — ")[0]: label.split(" — ")[1].split(" · ")[0] for label in graph_labels if " — " in label}
    ok("REQ-WS-016", graph_tags and all(expected[ip] == tag for ip, tag in graph_tags.items()) and len(graph_tags) == 2,
       f"«Grafo» gives each address the tag «Mapa» gives it, with the record ({graph_tags})")
    workspace("U", scope, run, [toolbox_record])
    (root / "engagements" / "U" / "scope.txt").unlink()
    (root / "engagements" / "U" / "scope.txt").symlink_to(root / "engagements" / "R" / "scope.txt")
    unread = request("/w/U/mapa")
    shown = {rest.removeprefix(" — ").split(" · ")[0] for rest in heads(unread).values()} - {""}
    ok("REQ-WS-016", shown == {"KB Reference"} and 'aria-label="Operator side"' not in unread, f"with scope.txt not read whole only «KB Reference» is shown, record or not (operator decision O1) ({shown})")


def _address_page(ctx, path: str) -> str:
    status, _, text = request(ctx, path, extra=SAME_ORIGIN)
    return text if status == 200 else f"HTTP {status}"
