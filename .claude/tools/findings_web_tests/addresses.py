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
from findings_web_pkg.analysis_views import NET_TAGS, OWN_TAGS, address_tag, tag_label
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
    ok("REQ-RPT-085", NET_TAGS == ("Target Network (scope)", "KB Reference", "Unclassified (out of scope)") and OWN_TAGS == frozenset(),
       "the tags are a constant: the rows of spec 039 §4.1 that need no network record, in their order of precedence (Gekko-Lite keeps no record)")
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
           *ran("6", "dig @192.0.2.178 intranet.example", "intranet.example. 300 IN A 192.168.55.1\nsweep 198.51.100.20"),
           *ran("7", f"grep -rn 192.0.2.178 {kb}/", "kb/notes.md: ejemplo 203.0.113.62 junto a 192.0.2.178"),
           *ran("8", f"grep -rn Struts {kb}/", "otra vez 203.0.113.63"), *ran("9", "echo 203.0.113.63", "203.0.113.63"),
           *ran("10", f"grep -rn Struts {kb}/", "y 203.0.113.64"), *blocked("11", "curl http://203.0.113.64/"),
           *ran("12", f"cat {kb}/a.md", "pantalla 203.0.113.65"), *ran("13", f"cat {kb}/a.md", "pantalla 203.0.113.65", tool="session_send")]
    workspace("T", scope, {"s.jsonl": run}, [{"id": "F-1", "title": "x", "severity": "high", "status": "triaged", "target": "192.0.2.178"}])
    found = host_map(root, "T", scope)[1].hosts
    tags = {ip: address_tag(False, host.kb_only) for ip, host in found.items()}
    expected = {"203.0.113.61": "KB Reference", "203.0.113.62": "KB Reference", "203.0.113.63": "Unclassified (out of scope)", "203.0.113.64": "Unclassified (out of scope)",
                "203.0.113.65": "Unclassified (out of scope)", **{ip: "Unclassified (out of scope)" for ip in ("172.17.0.2", "172.17.255.255", "10.9.9.9", "10.9.9.1", "172.17.0.1", "10.9.10.17", "10.9.8.27", "192.168.55.1")}}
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
    ok("REQ-RPT-085", "no guarda registro de red" in mapa and "KB Reference" in mapa.split('class="panel-hint cov-legend">', 1)[1].split("</details>", 1)[0],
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
    ok("REQ-RPT-085", graph_tags and all(expected[ip] == tag for ip, tag in graph_tags.items()) and {"192.168.55.1", "203.0.113.62"} <= set(graph_tags)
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
    """Gekko-Lite keeps no network record (spec 039 block 2 is not shipped): a planted <root>/.gekko-state/net.<ws>.jsonl is never read, so it
    grants no address a tag of the operator's side and the page has no «Operator side» section."""
    root = tmp / "netrec"
    ctx = Ctx(root, 4997, True)
    entry = lambda entry_id, message, when: json.dumps({"type": "message", "id": entry_id, "parentId": None, "timestamp": when, "message": message})

    def ran(n: str, command: str, output: str, when: str = "2026-12-11T04:00:00Z") -> list[str]:
        return [entry(f"e{n}", {"role": "assistant", "content": [{"type": "toolCall", "id": f"k{n}", "name": "bash", "arguments": {"command": command}}]}, when),
                entry(f"e{n}r", {"role": "toolResult", "toolCallId": f"k{n}", "toolName": "bash", "content": [{"type": "text", "text": output}], "isError": False, "durationMs": 3}, when)]

    folder = make_workspace(root, "R", [{"id": "F-1", "title": "x", "severity": "high", "status": "triaged", "target": "192.0.2.178"}])
    (folder / "scope.txt").write_text("192.0.2.178\n")
    (folder / ".pi-sessions").mkdir()
    (folder / ".pi-sessions" / "s.jsonl").write_text("\n".join([*ran("1", "ip a", "3: tun0: <POINTOPOINT>\n    inet 10.9.9.9/22 scope global tun0\n"),
                                                                 *ran("2", "echo 203.0.113.63", "203.0.113.63")]) + "\n")
    (root / ".gekko-state").mkdir(exist_ok=True)
    (root / ".gekko-state" / "net.R.jsonl").write_text(json.dumps({"t": "2026-12-11T03:00:00Z", "mode": "toolbox", "addrs": [{"dev": "tun0", "ip": "10.9.9.9", "prefix": 22, "brd": None}],
                                                                  "routes": [{"dst": "0.0.0.0", "prefix": 0, "via": "172.17.0.1", "dev": "eth0"}]}) + "\n")
    mapa = _address_page(ctx, "/w/R/mapa")
    heads = {code: html.unescape(rest) for code, rest in re.findall(r'<tr><th scope="row"><code>([\d.]+)</code>([^<]*)</th>', mapa)}
    ok("REQ-RPT-085", heads.get("10.9.9.9", "").startswith(" — Unclassified (out of scope)") and heads.get("203.0.113.63", "").startswith(" — Unclassified (out of scope)")
       and 'aria-label="Operator side"' not in mapa and "Operator side" not in mapa and "no guarda registro de red" in mapa,
       f"a planted network record is never read: every address outside the scope stays «Unclassified (out of scope)» and there is no «Operator side» ({heads})")


def _address_page(ctx, path: str) -> str:
    status, _, text = request(ctx, path, extra=SAME_ORIGIN)
    return text if status == 200 else f"HTTP {status}"
