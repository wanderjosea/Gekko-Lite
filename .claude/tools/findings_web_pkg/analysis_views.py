"""Analysis pages and SVG renderers: host map, exploration graph and technique matrix."""
from __future__ import annotations
import bisect, hashlib, ipaddress, json, os, re, stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from findings_pkg.io_safe import _blank
from findings_pkg.ledger import SEVERITIES, STATUSES, TECHNIQUE_MAX, TECHNIQUE_RE
from findings_web_pkg import core as _core
from findings_web_pkg import analysis_data as _adata
from findings_web_pkg.core import (
    Ctx, HERE, Response, SEV_CLASS, SEV_LABEL, STATUS_CLASS, STATUS_LABEL, _class_of, clip, dash, esc, ico, present, sev_pill, status_pill, text,
)
from findings_web_pkg.chrome import (
    derived_cell, fixed, page,
)
from findings_web_pkg.i18n import T
from findings_web_pkg.analysis_data import (
    COVERAGE_LEGEND, COVERAGE_STATES, Chains, GUARD_IGNORES, Host, MAP_DRAW_MAX, broken_lines_notice, chains,
    coverage, guard_note, host_map, layered_svg, ledger_gap, map_notices, outside_label, parse_session_time,
    read_incomplete, scope_assets, scope_labels, scope_notices, session_notices, shown_asset, state_label,
    target_host,
)


MAP_STATES = (("Visto, fuera del alcance", "st-needs-validation"), ("Intento no ejecutado", "st-refuted"))


MAP_LEGEND = ("Direcciones que aparecieron en la salida de comandos de Pi de este workspace, o en comandos que Pi no ejecutó. Que aparezca no prueba que exista, "
              "que sea del cliente ni que esté autorizada, y nadie comprobó que se pueda alcanzar. Puede incluir tus propias direcciones, "
              "y el modelo puede escribir estos archivos.")


MAP_HELP = (
    ("Visto desde", "el activo del alcance que nombraba el comando. Lo que imprime una shell (session_send) es una captura de pantalla que repite lo anterior: "
                    "cuenta una vez por shell y dirección y no se atribuye a un activo."),
    ("Intento no ejecutado", "Pi no ejecutó un comando que la nombraba (bloqueo del guard, aborto o argumentos inválidos; el registro no distingue cuál)."),
    ("Dentro o fuera del alcance", "como lo decide el guard con scope.txt: sólo IPv4 o CIDR IPv4; una línea que el guard ignora no cuenta."),
    ("Línea", "el comando y la línea de salida donde se vio por última vez, recortados. Es contenido del objetivo."),
    ("Tags", "de una lista fija, decididos con el alcance y el registro de red que dejó el arnés (el último antes de verla), nunca con lo que imprimió una shell:"),
    ("Target Network (scope)", "cae en una línea del alcance."),
    ("VPN · Toolbox · Operator", "igual a una dirección del registro, o a su Gateway o Broadcast (grupo Operator side)."),
    ("KB Reference", "sólo la imprimieron lecturas de kb/ del repo: texto del repo, no un host."),
    ("Target Network (out of scope)", "el registro la enruta por el túnel (tun, tap, wg): está en la red a la que llega tu VPN, no dice de quién es."),
    ("Toolbox Network · Operator Network", "cae en la subred de una interfaz que no es túnel."),
    ("Internal Network", "privada y sólo la ruta por defecto llega a ella: desde aquí no se alcanza, es el candidato a pivote."),
    ("Public", "no es privada ni especial."),
    ("Unclassified", "no hay registro de ese momento o el registro no la ubica."),
)


MAP_SOURCES_MAX = 5  # scope lines named in one «Visto desde» cell


MAP_ADD_TEXT = ("Esta página no cambia el alcance. La dirección de cada fila es la línea exacta para scope.txt. Para agregarla, escríbela tú en scope.txt (la opción e del lanzador); "
                "con Pi abierto, el guard te pedirá confirmar cada host agregado. En un engagement de cliente, una dirección fuera de la lista autorizada necesita antes "
                "una re-autorización escrita. Una dirección pública impresa por el objetivo puede ser de un tercero.")


MAP_UNREAD_TEXT = ("scope.txt no se leyó entero: no se sabe si estas direcciones están en el alcance (una línea sin leer puede nombrarlas). "
                   "Esta página no ofrece agregarlas; corrige la lectura de scope.txt primero.")


MAP_NO_NAMED = "sin activo nombrado"


MAP_OWN_TEXT = ("Cada una es igual a una dirección del registro de red que dejó el arnés (lanzador o guard) en el momento en que se vio: su interfaz, su gateway o su broadcast. "
                "Igual a, no «es tuya»: los rangos privados chocan (172.17.0.1 es también el docker0 de muchos objetivos). No se esconde ni se resta de nada: "
                "el recorte y las fuentes siguen aquí.")


MAP_NO_RECORD_TEXT = ("Unclassified: sin registro de red para estas direcciones. Lo deja el lanzador de Pi; sin él la página no sabe cuáles son tuyas (toolbox, VPN) "
                      "y cuáles del objetivo. La línea de cada fila dice qué las imprimió.")


NET_TAGS = ("Target Network (scope)", "VPN", "VPN Gateway", "Toolbox", "Toolbox Gateway", "Toolbox Broadcast", "Operator Host", "Operator Gateway", "Operator Broadcast",
            "KB Reference", "Target Network (out of scope)", "Toolbox Network", "Operator Network", "Internal Network (out of scope)", "Public (out of scope)", "Unclassified (out of scope)")


OWN_TAGS = frozenset({"VPN", "VPN Gateway", "Toolbox", "Toolbox Gateway", "Toolbox Broadcast", "Operator Host", "Operator Gateway", "Operator Broadcast"})  # rows 2 and 3: «Operator side»


NET_RECORD_TAIL = 256 * 1024  # bytes read from the end of the file


NET_RECORD_LINE_MAX = 16 * 1024  # a longer line is skipped


NET_RECORD_ADDRS_MAX, NET_RECORD_ROUTES_MAX = 64, 256  # the writer's caps (gekko-workspace.ts); a line over them is skipped


NET_DEV = re.compile(r"[A-Za-z0-9_.-]{1,15}\Z")


TUNNEL_DEVS = ("tun", "tap", "wg")  # an interface whose name starts so is a tunnel (row 2 and row 5)


PRIVATE_NETS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))


UNROUTABLE_NETS = tuple(ipaddress.IPv4Network(n) for n in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"))  # never «Public»


@dataclass(frozen=True)
class NetRecord:
    t: datetime
    mode: str  # "os" or "toolbox": names rows 3 and 6 Operator… or Toolbox…
    addrs: tuple[tuple[str, int, int, int | None], ...]  # (dev, address, prefix, broadcast)
    routes: tuple[tuple[int, int, int | None, str], ...]  # (destination, prefix, gateway, dev)


def record_ipv4(value: object) -> int | None:
    """A dotted IPv4 string as a number; anything else (a number, a bool, leading zeros, spaces) is None."""
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
        return None
    try:
        return int(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def record_prefix(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= 32 else None


def parse_net_record(line: str) -> NetRecord | None:
    """One line of the record, or None when any field fails: a record that is not all valid decides nothing."""
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("mode") not in ("os", "toolbox") or not isinstance(data.get("addrs"), list) or not isinstance(data.get("routes"), list):
        return None
    moment = parse_session_time(data.get("t")) if isinstance(data.get("t"), str) else None
    if moment is None or len(data["addrs"]) > NET_RECORD_ADDRS_MAX or len(data["routes"]) > NET_RECORD_ROUTES_MAX:
        return None
    addrs, routes = [], []
    for a in data["addrs"]:
        if not isinstance(a, dict) or not isinstance(a.get("dev"), str) or not NET_DEV.match(a["dev"]):
            return None
        ip, prefix, brd = record_ipv4(a.get("ip")), record_prefix(a.get("prefix")), record_ipv4(a.get("brd"))
        if ip is None or prefix is None or (a.get("brd") is not None and brd is None):
            return None
        addrs.append((a["dev"], ip, prefix, brd))
    for r in data["routes"]:
        if not isinstance(r, dict) or not isinstance(r.get("dev"), str) or not NET_DEV.match(r["dev"]):
            return None
        dst, prefix, via = record_ipv4(r.get("dst")), record_prefix(r.get("prefix")), record_ipv4(r.get("via"))
        if dst is None or prefix is None or (r.get("via") is not None and via is None):
            return None
        routes.append((dst, prefix, via, r["dev"]))
    return NetRecord(moment, data["mode"], tuple(addrs), tuple(routes))


def read_net_records(root: Path, name: str) -> list[NetRecord]:
    """The valid lines of <root>/.gekko-state/net.<name>.jsonl, oldest first: the last NET_RECORD_TAIL bytes, no link followed, a regular file only. Unreadable → []."""
    try:
        state = os.open(root / ".gekko-state", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return []
    try:
        fd = os.open(f"net.{name}.jsonl", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=state)
    except OSError:
        return []
    finally:
        os.close(state)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return []
        start = max(0, info.st_size - NET_RECORD_TAIL)
        data = os.pread(fd, NET_RECORD_TAIL, start)
    except OSError:
        return []
    finally:
        os.close(fd)
    lines = data.split(b"\n")
    if start > 0:
        lines = lines[1:]  # the first line is cut
    records = [r for raw in lines if 0 < len(raw) <= NET_RECORD_LINE_MAX and (r := parse_net_record(raw.decode("utf-8", errors="replace")))]
    return sorted(records, key=lambda r: r.t)


def record_at(records: list[NetRecord], moment: datetime | None) -> NetRecord | None:
    """The record that applies to an address last seen at `moment`: the newest one written at or before it (AC5)."""
    if moment is None:
        return None
    place = bisect.bisect_right([r.t for r in records], moment)
    return records[place - 1] if place else None


def in_net(number: int, net: int, prefix: int) -> bool:
    return prefix == 0 or (number ^ net) >> (32 - prefix) == 0


def record_tag(number: int, record: NetRecord) -> tuple[str, str]:
    """(row 2-3 tag or "", row 5-8 tag) of an address outside the scope for one record. Only equality with, or containment in, what the record lists; never the output."""
    host = "Operator" if record.mode == "os" else "Toolbox"
    tunnel = lambda dev: dev.startswith(TUNNEL_DEVS)
    own = ("VPN" if any(tunnel(dev) and ip == number for dev, ip, _, _ in record.addrs)
           else "VPN Gateway" if any(tunnel(dev) and via == number for _, _, via, dev in record.routes)
           else ("Operator Host" if record.mode == "os" else "Toolbox") if any(not tunnel(dev) and ip == number for dev, ip, _, _ in record.addrs)
           else f"{host} Gateway" if any(not tunnel(dev) and via == number for _, _, via, dev in record.routes)
           else f"{host} Broadcast" if any(not tunnel(dev) and brd == number for dev, _, _, brd in record.addrs)
           else "")
    routed = [(prefix, dev) for dst, prefix, _, dev in record.routes if prefix > 0 and in_net(number, dst, prefix)]
    best = max(routed, default=None)
    private = any(ipaddress.IPv4Address(number) in net for net in PRIVATE_NETS)
    if best and tunnel(best[1]):
        rest = "Target Network (out of scope)"
    elif any(not tunnel(dev) and prefix < 32 and in_net(number, ip, prefix) for dev, ip, prefix, _ in record.addrs):
        rest = f"{host} Network"
    elif best is None and private:
        rest = "Internal Network (out of scope)"
    elif best is None and not any(ipaddress.IPv4Address(number) in net for net in UNROUTABLE_NETS):
        rest = "Public (out of scope)"
    else:
        rest = "Unclassified (out of scope)"
    return own, rest


def address_tag(in_scope: bool, kb_only: bool, number: int | None = None, record: NetRecord | None = None) -> str:
    """The tag of an address (spec 039 §4.1) from facts on the operator's side, never from what a shell printed: the scope, rule C and the network record that applies when it was
    last seen. With no record rows 2, 3 and 5-8 never apply and anything outside the scope that rule C does not catch is «Unclassified (out of scope)» (AC5)."""
    if in_scope:
        return "Target Network (scope)"
    own, rest = record_tag(number, record) if record is not None and number is not None else ("", "Unclassified (out of scope)")
    return own or ("KB Reference" if kb_only else rest)


def tag_label(ip: str, tag: str, blocked: int = 0) -> str:
    """«<ip> — <Tag>», with « · blocked ×N» when Pi did not run N commands that named it; no tag ("") leaves only the address."""
    if tag and tag not in NET_TAGS:
        raise ValueError("tag outside NET_TAGS")
    return ip + (f" — {tag}" if tag else "") + (f" · blocked ×{blocked}" if blocked else "")


def host_tag(ip: str, host: Host, scope_whole: bool = True, records: list[NetRecord] | None = None) -> str:
    """The tag «Mapa» and «Grafo» show for an address outside the scope, with the record of when it was last seen. When scope.txt was not read whole only «KB Reference»
    is shown (operator decision O1): every other tag would say the address is outside the scope, or rank below a scope line nobody read (REQ-RPT-081)."""
    tag = address_tag(False, host.kb_only, int(ipaddress.IPv4Address(ip)), record_at(records or [], host.last))
    return tag if scope_whole or tag == "KB Reference" else ""


def map_node(ip: str, host: Host, scope_whole: bool = True, records: list[NetRecord] | None = None) -> tuple[str, str]:
    """The (label, class) of an address in a drawing. The colour follows the tag (operator decision O4): orange only for «Public (out of scope)»."""
    tag = host_tag(ip, host, scope_whole, records)
    return tag_label(ip, tag, host.blocked), tag_class(tag, host.blocked)


def tag_class(tag: str, blocked: int) -> str:
    return "st-refuted" if blocked else "st-other" if tag == "KB Reference" or tag in OWN_TAGS else "sev-high" if tag == "Public (out of scope)" else "st-hypothesis"


def map_ordered(hosts: dict[str, Host]) -> list[tuple[str, Host]]:
    """Attempts first, then public by commands seen, then private: the order of the map's table and drawing."""
    return sorted(hosts.items(), key=lambda item: (0 if item[1].blocked else 1 if item[1].public else 2, -(item[1].seen + item[1].blocked), int(ipaddress.IPv4Address(item[0]))))


# Spec 050: the groups of the drawing's last column, nearest first; "" (no tag: scope.txt not read whole) goes first and has no heading.
MAP_GROUPS = ("", "Target Network (out of scope)", "Toolbox Network", "Operator Network", "Internal Network (out of scope)", "Public (out of scope)", "Unclassified (out of scope)", "KB Reference")


def map_drawing(assets: list[str], states: list[int], ordered: list[tuple[str, Host]], tags: dict[str, str], out_title: str) -> tuple[str, int, int]:
    """The SVG of «Mapa» (spec 050) and how many assets and addresses it drew: «Operator side» (only if any), «Alcance» and `out_title`, at most MAP_DRAW_MAX boxes each,
    kept in the table's order (attempts first). The last column is grouped by tag, the tag as the group's heading and each address by its number. A curve only joins
    a scope line to an address a command naming it printed: «sin activo nombrado» stays in the table."""
    own = [(ip, host) for ip, host in ordered if tags[ip] in OWN_TAGS][:MAP_DRAW_MAX]
    out = [(ip, host) for ip, host in ordered if tags[ip] not in OWN_TAGS][:MAP_DRAW_MAX]
    linked = {source for _, host in own + out for source in host.sources}
    left = ([n for n in range(len(assets)) if n in linked] + [n for n in range(len(assets)) if n not in linked])[:MAP_DRAW_MAX]
    place = {source: i for i, source in enumerate(left)}
    out_nodes, edges = [], [(0, j, place[source]) for j, (_, host) in enumerate(own) for source in host.sources if source in place]
    for group in MAP_GROUPS:
        members = sorted(((ip, host) for ip, host in out if tags[ip] == group), key=lambda item: int(ipaddress.IPv4Address(item[0])))
        out_nodes += [(group,)] if group and members else []
        for ip, host in members:
            edges += [(1 if own else 0, place[source], len(out_nodes)) for source in host.sources if source in place]
            out_nodes.append((tag_label(ip, "", host.blocked), tag_class(group, host.blocked)))
    columns = ([("Operator side", [(tag_label(ip, tags[ip], host.blocked), tag_class(tags[ip], host.blocked)) for ip, host in own])] if own else []) + [
        (T("Alcance"), [(assets[n], COVERAGE_STATES[states[n]][1]) for n in left]), (out_title, out_nodes)]
    return layered_svg(columns, edges, T("Direcciones vistas y los activos desde los que se vieron")), len(left), len(own) + len(out)


def sources_cell_html(host: Host, assets: list[str]) -> str:
    """The «Visto desde» cell: at most MAP_SOURCES_MAX scope lines, each cut to SHOWN_ASSET_MAX, and how many more there were."""
    ordered = sorted(host.sources, key=lambda source: (source < 0, source))
    names = [esc(T(MAP_NO_NAMED) if source < 0 else shown_asset(assets[source])) for source in ordered[:MAP_SOURCES_MAX]]
    return ", ".join(names) + (" " + T("y {n} más", n=len(ordered) - MAP_SOURCES_MAX) if len(ordered) > MAP_SOURCES_MAX else "") or "—"


def map_page(ctx: Ctx, name: str) -> Response:
    led = _core.read_ledger(ctx.root, name)
    scope = _adata.read_scope_file(ctx.root, name)
    covered, _ = coverage(scope.text, led.rows)
    assets = [asset for asset, _ in covered]
    commands, found = host_map(ctx.root, name, assets, labels=scope_labels(scope.text))
    partial = read_incomplete(commands) or found.capped
    gap = ledger_gap(led)
    scope_read_whole = not (scope.unreadable or scope.skipped)
    states = [2 if hits else 1 if asset in commands.touched else 0 for asset, hits in covered]
    ordered = map_ordered(found.hosts)
    attempts = sum(1 for _, host in ordered if host.blocked)
    records = read_net_records(ctx.root, name)
    tags = {ip: host_tag(ip, host, scope_read_whole, records) for ip, host in ordered}
    own_side = [(ip, host) for ip, host in ordered if tags[ip] in OWN_TAGS]
    outside_rows = [(ip, host) for ip, host in ordered if tags[ip] not in OWN_TAGS]
    notices = scope_notices(scope) + session_notices(led, commands, "no se vio ninguna dirección") + broken_lines_notice(led, "el mapa")
    notices += map_notices(found)
    map_out_title = T("Fuera del alcance") if scope_read_whole else T("Sin línea de alcance leída")
    if ordered:
        figure, drawn_assets, drawn_hosts = map_drawing(assets, states, ordered, tags, map_out_title)
        shown_counts = T("El dibujo muestra {assets} de {all_assets} activos y {hosts} de {all_hosts} direcciones; la tabla las tiene todas.",
                         assets=drawn_assets, all_assets=len(assets), hosts=drawn_hosts, all_hosts=len(ordered))
        cut = (f'<p class="panel-hint">{shown_counts}</p>'
               if drawn_assets < len(assets) or drawn_hosts < len(ordered) else "")
    else:
        figure = (f'<p class="empty-state">{T("No se vio ninguna dirección fuera del alcance en lo que se pudo leer: la lectura fue parcial.")}</p>' if partial
                  else f'<p class="empty-state">{T("Ninguna dirección fuera del alcance apareció en las salidas.")}</p>')
        cut = ""
    last_cell = lambda host: f"{host.last:%Y-%m-%d %H:%M} UTC" if host.last else "—"
    seen_count = lambda n: T("visto en {n} salida", n=n) if n == 1 else T("visto en {n} salidas", n=n)
    blocked_count = lambda n: T("{n} intento no ejecutado", n=n) if n == 1 else T("{n} intentos no ejecutados", n=n)
    counts_cell = lambda host: " · ".join(([seen_count(host.seen)] if host.seen else []) + ([blocked_count(host.blocked)] if host.blocked else []))
    seen_label = lambda host: T(MAP_STATES[host.blocked > 0][0]) if scope_read_whole or host.blocked else T("Visto, sin línea de alcance leída")
    head_cell = lambda ip, host: f"<code>{esc(ip)}</code>{esc(tag_label('', tags[ip], host.blocked))}"
    evidence_cell = lambda host: f"<code>{esc(host.evidence[0])}</code> · {esc(host.evidence[1])}" if host.evidence != ("", "") else "—"
    host_row = lambda ip, host: (f'<tr><th scope="row">{head_cell(ip, host)}</th><td><span class="state {MAP_STATES[host.blocked > 0][1]}">{seen_label(host)}</span></td>'
                                 f'<td>{evidence_cell(host)}</td><td>{sources_cell_html(host, assets)}</td><td>{esc(counts_cell(host))}</td><td>{last_cell(host)}</td></tr>')
    host_table = lambda rows, caption: (f'<table class="cov-table"><caption class="sr">{caption}</caption><thead><tr><th scope="col">{T("Dirección")}</th><th scope="col">{T("Estado")}</th>'
                                        f'<th scope="col">{T("Línea")}</th><th scope="col">{T("Visto desde")}</th><th scope="col">{T("Comandos")}</th><th scope="col">{T("Último")}</th></tr></thead>'
                                        f'<tbody>{"".join(host_row(ip, host) for ip, host in rows)}</tbody></table>' if rows else "")
    out_table = host_table(outside_rows, T("Direcciones fuera del alcance de {name}", name=esc(name)))
    no_record_hint = (f'<p class="panel-hint">{T(MAP_NO_RECORD_TEXT)}</p>'
                      if any(tags[ip] == "Unclassified (out of scope)" and record_at(records, host.last) is None for ip, host in outside_rows) else "")
    own_section = (f'<section class="panel cov-out" aria-label="Operator side"><h2 class="panel-title">Operator side</h2><p class="panel-hint">{T(MAP_OWN_TEXT)}</p>'
                   f'{host_table(own_side, T("Direcciones iguales a una del registro de red de {name}", name=esc(name)))}</section>' if own_side else "")
    inside_tag = esc(tag_label("", address_tag(True, False)))
    inside_cell = lambda n: (", ".join(f"<code>{esc(ip)}</code>{inside_tag}" for ip in found.inside[n][0]) + (" " + T("y más") if found.inside[n][1] else "")) if n in found.inside else "—"
    asset_rows = "".join(f'<tr><th scope="row">{esc(shown_asset(asset))}</th><td><span class="state {COVERAGE_STATES[states[n]][1]}">{state_label(states[n], read_incomplete(commands), gap)}</span></td>'
                         f'<td>{inside_cell(n) if n in found.inside or not guard_note(asset) else ""}{cell_note(guard_note(asset))}</td></tr>' for n, asset in enumerate(assets))
    in_table = (f'<table class="cov-table"><caption class="sr">{T("Activos del alcance de {name}", name=esc(name))}</caption><thead><tr><th scope="col">{T("Activo")}</th><th scope="col">{T("Estado")}</th>'
                f'<th scope="col">{T("Vistas dentro")}</th></tr></thead><tbody>{asset_rows}</tbody></table>' if assets
                else f'<p class="empty-state">{T("scope.txt no tiene activos.")}</p>' if not (scope.unreadable or scope.skipped) else f'<p class="empty-state">{T("No se leyó ningún activo de scope.txt.")}</p>')
    at_least = "≥ " if partial else ""
    scope_count = T("sin leer") if scope.unreadable else f'{"≥ " if scope.skipped else ""}{len(assets)}'
    totals = T("En alcance {scope} · {title} {outside} · Operator side {own} · Intentos no ejecutados {attempts}", scope=scope_count, title=map_out_title,
               outside=f"{at_least}{len(outside_rows)}", own=f"{at_least}{len(own_side)}", attempts=f"{at_least}{attempts}")
    head_left = (f'<h1>{T("Mapa")}</h1>'
                 f'<p class="top-meta">{totals}</p>')
    scope_help = (f'<details class="literal cov-help"><summary>{T("Cómo agregar a scope.txt")}</summary><p class="panel-hint">{T(MAP_ADD_TEXT)}</p></details>'
                  if scope_read_whole else f'<p class="panel-hint">{T(MAP_UNREAD_TEXT)}</p>')
    body = (f'{notices}'
            f'<details class="literal cov-legend"><summary>{T("Cómo se lee esta página")}</summary>'
            f'<p class="panel-hint cov-legend">{T(MAP_LEGEND)}</p><ul class="panel-hint">'
            + "".join(f"<li><strong>{esc(T(term))}</strong>: {esc(T(text))}</li>" for term, text in MAP_HELP) + '</ul></details>'
            f'<section class="panel cov-out map-box" aria-label="{T("Mapa")}">{figure}{cut}</section>'
            f'<section class="panel cov-out" aria-label="{map_out_title}"><h2 class="panel-title">{map_out_title}</h2>{scope_help}'
            f'{no_record_hint}{out_table}</section>{own_section}'
            f'<section class="panel cov-out" aria-label="{T("Dentro del alcance")}"><h2 class="panel-title">{T("Dentro del alcance")}</h2>{in_table}</section>')
    return page(ctx, T("Mapa · {name}", name=name), [("Workspaces", "/"), (name, f"/w/{name}/"), (T("Mapa"), None)], body, workspace=name, nav="mapa", head=(head_left, ""))


GRAPH_LEVELS_MAX = 6  # levels of findings in the drawing: eight columns fit under ~1 800 px with MAP_COL_W=168 and MAP_GAP=64


GRAPH_TABLE_MAX = 500  # rows of «Cadenas de hallazgos» (about 150 KB of HTML)


GRAPH_ASSETS_MAX = 1000  # rows of «Activos» (about 300 KB of HTML); scope.txt can hold 10 000 lines


GRAPH_ASSETS_CELL_MAX = 5  # scope lines named in one row of «Cadenas»


GRAPH_SEEN_MAX = 20  # addresses listed in one row of «Activos»


GRAPH_LEGEND_HEAD = ("Cada nodo de hallazgo es una fila del ledger con su estado: hipótesis (una pista que se persigue), triado, por validar, confirmado, "
                "refutado (descartado, con su nota) o remediado. «Deriva de» une un hallazgo con el que lo hizo posible: lo escribe el modelo o el operador "
                "con findings.py --derived-from, y no lo prueba. Un hallazgo cuyo padre no está en el ledger, está repetido o forma un ciclo sale como raíz "
                "con una marca.")


GRAPH_LEGEND_TAIL = ("Las direcciones son las del Mapa vistas desde ellos; «blocked ×N» es que Pi no ejecutó N comandos que la nombraban. "
                "Con lectura parcial las cifras son un mínimo y «Sin tocar» un máximo. "
                "El dibujo tiene topes: la tabla es la fuente.")


CWE_CLASS = {78: "RCE", 77: "RCE", 94: "RCE", 95: "RCE", 89: "SQLi", 79: "XSS", 22: "Path traversal", 98: "LFI", 918: "SSRF", 287: "Auth bypass", 306: "Auth bypass",
             502: "Deserialización", 611: "XXE", 639: "IDOR", 352: "CSRF", 434: "Subida de archivos"}


GRAPH_ROW, GRAPH_BOX_H = 42, 34  # a finding node has two lines: id · status, then severity · class


def vuln_class(row: dict) -> str:
    cwe = row.get("cwe")
    m = re.fullmatch(r"CWE-0*([0-9]{1,6})", cwe, re.ASCII) if isinstance(cwe, str) else None
    return CWE_CLASS.get(int(m[1]), "") if m else ""


def finding_node(row: dict, href: str) -> tuple[str, str, str, str, str]:
    """A finding in the drawing: its id and status, never its title, then its severity (in its colour) and the class its CWE names; a link to its page.
    A confirmed one with no corroboration and a refuted one with no note carry a ⚠."""
    status = row.get("status") if isinstance(row.get("status"), str) else None
    unsupported = (status == "confirmed" and _blank(row.get("corroboration"))) or (status == "refuted" and _blank(row.get("refutation")))
    sev = row.get("severity")
    sev_label = T(SEV_LABEL[sev]) if isinstance(sev, str) and sev in SEV_LABEL else T("Sin severidad") if not present(sev) else T("Severidad no válida")
    second = sev_label + (f" · {T(vuln_class(row))}" if vuln_class(row) else "")
    return (f"{clip(row.get('id'), 20) if present(row.get('id')) else '—'} · {T(STATUS_LABEL.get(status, 'otro'))}{' ⚠' if unsupported else ''}", STATUS_CLASS.get(status, "st-other"),
            href, second, _class_of(sev, SEV_CLASS, "sev-other"))


def cell_note(note: str) -> str:
    """A note that qualifies a table cell (the guard ignores the line, no scope line matched): a muted second line, or nothing."""
    return f'<span class="cell-note">{esc(T(note))}</span>' if note else ""

def graph_drawing(assets: list[str], states: list[int], roots_at: dict[int, list[int]], hosts: list[tuple[str, Host]], found: Chains, row_of: dict[int, dict],
                  outside: str, name: str, scope_whole: bool = True, records: list[NetRecord] | None = None) -> tuple[str, set[int], int, int]:
    """The SVG of scope lines, the addresses seen from them and the findings by level, within the caps, and the ledger lines of the findings, the number of assets and of addresses it drew.
    `roots_at` maps a scope line position (-1: no scope line) to the root findings aimed at it; `outside` is the label of that node."""
    seen_from = {source for _, host in hosts for source in host.sources if source >= 0}
    linked = [n for n in range(len(assets)) if roots_at.get(n) or n in seen_from]
    unlinked = [n for n in range(len(assets)) if not (roots_at.get(n) or n in seen_from)]
    drawn = (linked + ([-1] if roots_at.get(-1) else []) + unlinked)[:MAP_DRAW_MAX]
    place_of = {asset: place for place, asset in enumerate(drawn)}
    first_place: dict[int, int] = {}
    for place, asset in enumerate(drawn):
        for line in roots_at.get(asset, ()):
            first_place.setdefault(line, place)
    rank_of = matrix_ranks(row_of)
    levels = [sorted(first_place, key=lambda line: (0 if line in found.children else 1, rank_of[line], first_place[line], line))[:MAP_DRAW_MAX]]
    while len(levels) < GRAPH_LEVELS_MAX:
        derived = [child for line in levels[-1] for child in found.children.get(line, ())][:MAP_DRAW_MAX]
        if not derived:
            break
        levels.append(derived)
    levels = [level for level in levels if level]
    addresses = [(ip, host) for ip, host in hosts if any(source in place_of and source >= 0 for source in host.sources)][:MAP_DRAW_MAX]
    shift = 1 if addresses else 0
    edges = [(0, i, place_of[source]) for i, (_, host) in enumerate(addresses) for source in host.sources if source >= 0 and source in place_of]
    root_place = {line: j for j, line in enumerate(levels[0])} if levels else {}
    edges += [(shift, place, root_place[line]) for place, asset in enumerate(drawn) for line in roots_at.get(asset, ()) if line in root_place]
    for k in range(1, len(levels)):
        parent_place = {line: j for j, line in enumerate(levels[k - 1])}
        edges += [(shift + k, parent_place[found.parent[child]], j) for j, child in enumerate(levels[k])]
    columns = ([(T("Vistas fuera del alcance"), [map_node(ip, host, scope_whole, records) for ip, host in addresses])] if addresses else [])
    columns.append((T("Alcance"), [(T(outside).capitalize(), "st-other") if n < 0 else (assets[n], COVERAGE_STATES[states[n]][1]) for n in drawn]))
    columns += [(T("Nivel {k}", k=k), [finding_node(row_of[line], f"/w/{name}/f/{line}") for line in level]) for k, level in enumerate(levels, 1)]
    return layered_svg(columns, edges, T("Grafo de exploración"), GRAPH_ROW, GRAPH_BOX_H), {line for level in levels for line in level}, len([n for n in drawn if n >= 0]), len(addresses)


def table_rows(order: tuple[tuple[int, int], ...], drawn: set[int]) -> list[tuple[int, int]]:
    """The rows of «Cadenas» in chain order: every finding the drawing shows, and the rest up to GRAPH_TABLE_MAX."""
    room = GRAPH_TABLE_MAX - len(drawn)
    kept = []
    for line, level in order:
        if line in drawn:
            kept.append((line, level))
        elif room > 0:
            kept.append((line, level))
            room -= 1
    return kept


def graph_filter_tag(name: str) -> str:
    """The opening tag of the one form of «Grafo»: a GET filter of its table, nothing it can write."""
    return f'<form class="filters" method="get" action="/w/{esc(name)}/grafo">'


def graph_filter(query: dict[str, list[str]]) -> tuple[str, str, str]:
    """(text, severity, status) of the table filter: a severity or status outside the fixed lists is no filter, the text is cut to 200 characters."""
    q = query.get("q", [""])[0][:200]
    sev, status = query.get("sev", [""])[0], query.get("status", [""])[0]
    return q, sev if sev in SEVERITIES else "", status if status in STATUSES else ""


def graph_page(ctx: Ctx, name: str, query: dict[str, list[str]] | None = None) -> Response:
    led = _core.read_ledger(ctx.root, name)
    scope = _adata.read_scope_file(ctx.root, name)
    covered, orphans = coverage(scope.text, led.rows)
    assets = [asset for asset, _ in covered]
    commands, found_hosts = host_map(ctx.root, name, assets, labels=scope_labels(scope.text))
    partial = read_incomplete(commands) or found_hosts.capped
    outside = outside_label(scope)
    scope_whole = not (scope.unreadable or scope.skipped)
    records = read_net_records(ctx.root, name)
    states = [2 if hits else 1 if asset in commands.touched else 0 for asset, hits in covered]
    first_asset: dict[int, int] = {}
    for place, (_, hits) in enumerate(covered):
        for line, _ in hits:
            first_asset.setdefault(line, place)
    found = chains(led.rows, lambda line: (first_asset.get(line, len(assets)), line))
    row_of = dict(led.rows)
    roots = {line for line, up in found.parent.items() if up is None}
    roots_at = {place: [line for line, _ in hits if line in roots] for place, (_, hits) in enumerate(covered)}
    roots_at[-1] = [line for line, _ in orphans if line in roots]
    ordered = map_ordered(found_hosts.hosts)
    from_assets = [(ip, host) for ip, host in ordered if any(source >= 0 for source in host.sources)]
    in_chains = sum(1 for line, up in found.parent.items() if up is not None or line in found.children)
    refuted = sum(1 for _, row in led.rows if row.get("status") == "refuted")

    notices = scope_notices(scope) + session_notices(led, commands, "no se vio ninguna dirección")
    if led.bad:
        notices += f'<p class="notice" role="alert">{T("Ledger con {n} línea(s) rota(s): el grafo usa sólo las válidas; «Hallazgos» las lista.", n=len(led.bad))}</p>'
    notices += map_notices(found_hosts)

    drawn_lines: set[int] = set()
    if led.rows or from_assets:
        figure, drawn_lines, drawn_assets, drawn_hosts = graph_drawing(assets, states, roots_at, from_assets, found, row_of, outside, name, scope_whole, records)
    else:
        empty = T("Sin hallazgos válidos en el ledger.") if led.bad else T("Sin hallazgos en el ledger.")
        figure = "" if led.error else f'<p class="empty-state">{empty}</p>'
    shown = table_rows(found.order, drawn_lines)
    q, sev, status = graph_filter(query or {})
    filtered = bool(q or sev or status)
    cut = ""
    if figure.startswith("<svg") and len(drawn_lines) < len(led.rows):
        counts = {"drawn": len(drawn_lines), "total": len(led.rows)}
        if len(shown) != len(found.order):
            hint = T('El dibujo muestra {drawn} de {total} hallazgos; la tabla muestra {shown}, el resto está en <a href="/w/{name}/">Hallazgos</a>.', shown=len(shown), name=esc(name), **counts)
        elif filtered:
            hint = T("El dibujo muestra {drawn} de {total} hallazgos; la tabla sin filtro los tiene todos.", **counts)
        else:
            hint = T("El dibujo muestra {drawn} de {total} hallazgos; la tabla los tiene todos.", **counts)
        cut += f'<p class="panel-hint">{hint}</p>'
    if figure.startswith("<svg") and (drawn_assets < len(assets) or drawn_hosts < len(from_assets)):
        hint = T("El dibujo muestra {assets} de {all_assets} activos y {hosts} de {all_hosts} direcciones; los activos están en «Activos», las direcciones en «Mapa».",
                 assets=drawn_assets, all_assets=len(assets), hosts=drawn_hosts, all_hosts=len(from_assets))
        cut += f'<p class="panel-hint">{hint}</p>'

    if filtered:  # the filter narrows only the table, over every finding in chain order; the drawing stays whole
        needle = q.casefold()
        shown = [(line, level) for line, level in found.order
                 if (not sev or row_of[line].get("severity") == sev) and (not status or row_of[line].get("status") == status)
                 and (not needle or any(needle in text(row_of[line].get(f)).casefold() for f in ("id", "title")))]
        matching = len(shown)
        shown = shown[:GRAPH_TABLE_MAX]
    wanted = {line for line, _ in shown}
    assets_of: dict[int, list[str]] = {}
    for asset, hits in covered:
        for line, _ in hits:
            if line in wanted:
                assets_of.setdefault(line, []).append(asset)

    def asset_name(asset: str) -> str:
        return f'<span class="cov-asset"><span class="cov-host">{esc(shown_asset(asset))}</span>{cell_note(guard_note(asset))}</span>'

    def where_cell(line: int) -> str:
        matched = assets_of.get(line)
        if not matched:
            target = row_of[line].get("target")
            return (f'<span class="cov-host">{esc(clip(target))}</span>' if present(target) else "—") + cell_note(outside)
        return "".join(asset_name(asset) for asset in matched[:GRAPH_ASSETS_CELL_MAX]) + (" " + T("y {n} más", n=len(matched) - GRAPH_ASSETS_CELL_MAX) if len(matched) > GRAPH_ASSETS_CELL_MAX else "")

    def chain_branch(level: int) -> str:  # the ↳ that indents a derived finding under its parent; CSS reads the depth class
        return f'<span class="chain-branch d{min(level, GRAPH_LEVELS_MAX)}" aria-hidden="true">↳</span>' if level > 1 else ""

    def chain_row(line: int, level: int) -> str:
        row = row_of[line]
        note = f'<a href="/w/{esc(name)}/f/{line}#evidencia">{T("nota")}</a>' if row.get("status") == "refuted" and present(row.get("refutation")) else "—"
        return (f'<tr><th scope="row"><a href="/w/{esc(name)}/f/{line}">{dash(clip(row.get("title")))}</a> <span class="mono">{dash(clip(row.get("id"), 64))}</span>{chain_branch(level)}</th>'
                f'<td>{status_pill(row)}</td><td>{where_cell(line)}</td><td>{sev_pill(row)}</td><td>{derived_cell(name, row.get("derived_from"), found.parent[line], T(found.mark[line])) if row.get("derived_from") is not None else "—"}</td>'
                f'<td>{level}</td><td>{note}</td></tr>')

    chain_table = (f'<table class="cov-table chains-table"><caption class="sr">{T("Cadenas de hallazgos de {name}", name=esc(name))}</caption><thead><tr><th scope="col">{T("Hallazgo")}</th><th scope="col">{T("Estado")}</th>'
                   f'<th scope="col">{T("Activo")}</th><th scope="col">{T("Severidad")}</th><th scope="col">{T("Deriva de")}</th><th scope="col">{T("Nivel")}</th><th scope="col">{T("Nota")}</th></tr></thead>'
                   f'<tbody>{"".join(chain_row(line, level) for line, level in shown)}</tbody></table>') if shown else ""
    rest = T('La tabla muestra {shown} de {total} hallazgos. El resto está en <a href="/w/{name}/">Hallazgos</a>.', shown=len(shown), total=len(found.order), name=esc(name))
    table_cut = f'<p class="panel-hint">{rest}</p>' if len(shown) < len(found.order) else ""
    if filtered:
        active = T("Filtro activo: la tabla muestra {shown} de los {matching} hallazgos que lo cumplen ({total} en el ledger). El dibujo no se filtra.",
                   shown=len(shown), matching=matching, total=len(found.order)) if shown else ""
        table_cut = f'<p class="panel-hint" role="status">{active}</p>' if shown else f'<p class="empty-state">{T("Ningún hallazgo cumple el filtro.")}</p>'
    severity_options = f'<option value="">{T("Severidad: todas")}</option>' + "".join(f'<option value="{s}"{" selected" if s == sev else ""}>{T(SEV_LABEL[s])}</option>' for s in reversed(SEVERITIES))
    status_options = f'<option value="">{T("Estado: todos")}</option>' + "".join(f'<option value="{s}"{" selected" if s == status else ""}>{T(STATUS_LABEL[s])}</option>' for s in STATUSES)
    filter_form = (graph_filter_tag(name) + f'<div class="search-field"><label class="sr" for="q">{T("Buscar por id o título")}</label><div class="searchbox">{ico("search")}'
                   f'<input id="q" name="q" type="search" maxlength="200" placeholder="{T("Id o título")}" value="{esc(q)}"></div></div>'
                   f'<div><label class="sr" for="status">{T("Estado")}</label><select id="status" name="status">{status_options}</select></div>'
                   f'<div><label class="sr" for="sev">{T("Severidad")}</label><select id="sev" name="sev">{severity_options}</select></div>'
                   f'<button class="secondary" type="submit">{T("Filtrar")}</button>'
                   + (f'<a class="filter-clear" href="/w/{esc(name)}/grafo">{T("Limpiar filtros")}</a>' if filtered else "") + '</form>')
    seen_by: dict[int, list[tuple[str, Host]]] = {}
    for ip, host in from_assets:
        for source in host.sources:
            if source >= 0:
                seen_by.setdefault(source, []).append((ip, host))

    def seen_cell(place: int) -> str:
        listed = seen_by.get(place, [])
        return (", ".join(f"<code>{esc(ip)}</code>{esc(tag_label('', host_tag(ip, host, scope_whole, records), host.blocked))}" for ip, host in listed[:GRAPH_SEEN_MAX]) + (" " + T('y {n} más (<a href="/w/{name}/mapa">ver Mapa</a>)', n=len(listed) - GRAPH_SEEN_MAX, name=esc(name)) if len(listed) > GRAPH_SEEN_MAX else "")) or "—"

    touched = [place for place, (_, hits) in enumerate(covered) if hits or place in seen_by]
    listed_assets = list(range(len(assets))) if len(assets) <= GRAPH_ASSETS_MAX else sorted({*touched, *range(len(assets))}, key=lambda place: (place not in touched, place))[:GRAPH_ASSETS_MAX]
    asset_rows = "".join(f'<tr><th scope="row">{esc(shown_asset(assets[place]))}</th><td><span class="state {COVERAGE_STATES[states[place]][1]}">{state_label(states[place], read_incomplete(commands), ledger_gap(led))}</span></td>'
                         f'<td>{len(roots_at[place])}</td><td>{seen_cell(place) if place in seen_by or not guard_note(assets[place]) else ""}{cell_note(guard_note(assets[place]))}</td></tr>' for place in listed_assets)
    asset_rows += f'<tr><th scope="row">{T(outside).capitalize()}</th><td>—</td><td>{len(roots_at[-1])}</td><td>—</td></tr>' if roots_at[-1] else ""
    listed_hint = T('La tabla muestra {shown} de {total} líneas del alcance, primero las que tienen hallazgos o direcciones; <a href="/w/{name}/mapa">Mapa</a> las tiene todas.',
                    shown=len(listed_assets), total=len(assets), name=esc(name))
    assets_cut = f'<p class="panel-hint">{listed_hint}</p>' if len(listed_assets) < len(assets) else ""
    asset_table = (f'<table class="cov-table"><caption class="sr">{T("Activos de {name}", name=esc(name))}</caption><thead><tr><th scope="col">{T("Activo")}</th><th scope="col">{T("Estado")}</th>'
                   f'<th scope="col">{T("Hallazgos raíz")}</th><th scope="col">{T("Vistas desde aquí")}</th></tr></thead><tbody>{asset_rows}</tbody></table>'
                   if asset_rows else f'<p class="empty-state">{T("scope.txt no tiene activos.")}</p>' if not (scope.unreadable or scope.skipped) else f'<p class="empty-state">{T("No se leyó ningún activo de scope.txt.")}</p>')
    chains_section = (f'<section class="panel cov-out" aria-label="{T("Cadenas de hallazgos")}"><h2 class="panel-title">{T("Cadenas de hallazgos")}</h2>{filter_form}{table_cut}{chain_table}</section>'
                      if found.order else "")
    at_least = "≥ " if led.bad else ""
    counts = T("Hallazgos sin leer") if led.error else T("Hallazgos {total} · En cadenas {chained} · Refutados {refuted}",
                                                         total=f"{at_least}{len(led.rows)}", chained=f"{at_least}{in_chains}", refuted=f"{at_least}{refuted}")
    head_left = f'<h1>{T("Grafo")}</h1><p class="top-meta">{counts}</p>'
    head_right = f'<a class="button button-secondary" href="/w/{esc(name)}/mapa">{T("Ver el mapa")}</a>'
    body = (f'{notices}'
            f'<details class="literal cov-help"><summary>{T("Cómo se lee esta página")}</summary><p class="panel-hint cov-legend">{T(GRAPH_LEGEND_HEAD)} {T(COVERAGE_LEGEND)} {T(GRAPH_LEGEND_TAIL)}</p></details>'
            f'<section class="panel cov-out map-box" aria-label="{T("Grafo")}">{figure}{cut}</section>'
            f'{chains_section}<section class="panel cov-out" aria-label="{T("Activos")}"><h2 class="panel-title">{T("Activos")}</h2>{assets_cut}{asset_table}</section>')
    return page(ctx, T("Grafo · {name}", name=name), [("Workspaces", "/"), (name, f"/w/{name}/"), (T("Grafo"), None)], body, workspace=name, nav="grafo", head=(head_left, head_right))


KB_TECHNIQUES_DIR = HERE.parent.parent / "kb" / "techniques"  # the repo's KB, the one the model reads: a workspace cannot move it (spec 037 D9)


KB_SCAN_MAX = 5000  # entries of kb/techniques/ looked at per visit (the KB has about 215)


MATRIX_ORDER = ("confirmed", "remediated", "needs_validation", "triaged", "hypothesis", None, "refuted")  # strongest first; None is any status the ledger does not define


MATRIX_ROWS_MAX = 150


MATRIX_COLS_MAX = 30  # technique columns; the two fixed ones do not count


MATRIX_CELL_LINKS = 5


MATRIX_LINKS_MAX = 1500  # links of the whole page, spent in row order: 150 rows x 30 columns x 5 links were 1.65 MiB


MATRIX_LABEL_MAX = 60


MATRIX_NO_TECHNIQUE = "sin técnica"


MATRIX_BAD_TECHNIQUE = "técnica no válida"


MATRIX_NO_TARGET = "sin objetivo legible"


MATRIX_LEGEND = ("Cada celda junta los hallazgos del ledger de ese activo con esa técnica y muestra el estado más fuerte: confirmado, remediado, por validar, triado, "
                 "hipótesis, otro estado (uno que el ledger no define), refutado. «Probado y descartado»: todos sus hallazgos están refutados; el enlace lleva a la nota. Una celda vacía (—) sólo dice que no hay "
                 "ningún hallazgo registrado: no significa que el activo no sea vulnerable ni que no se haya probado. Una técnica confirmada en un activo y vacía en sus "
                 "vecinos dentro del alcance es una candidata a probar ahí; en una fila «sin coincidencia en scope.txt» la celda vacía lo dice y no se prueba sin ampliar el alcance. Gekko no resuelve DNS: un nombre de un host del alcance también sale ahí. "
                 "La técnica la escribe el modelo o el operador con findings.py --technique; «no está en la KB» marca un nombre sin "
                 "entrada en kb/techniques/. Con más filas o columnas de las que caben salen primero las que tienen hallazgos, las del estado más fuerte; las cifras de arriba cuentan todo.")


def matrix_label(label: str) -> str:
    """A scope line or host as a row heading (HTML): cut to MATRIX_LABEL_MAX with a short hash of the whole value in a fixed span, so two long values that start alike do not look the same
    and a value that is literally the cut text of another is still another row (the span is markup, which a ledger value never produces: it is escaped)."""
    if len(label) <= MATRIX_LABEL_MAX:
        return esc(label)
    return esc(label[:MATRIX_LABEL_MAX - 7]) + '…<span class="cut-hash">' + hashlib.sha256(label.encode("utf-8", "replace")).hexdigest()[:6] + "</span>"


def kb_techniques(path: Path) -> tuple[frozenset[str], bool] | None:
    """The names (without .md) of the regular files of a kb/techniques/ directory, and whether the listing is complete; None when the directory is not there,
    and no names and incomplete when it is there but cannot be listed (a link, no permission): then no name can be called absent.
    Only names are read: no file is opened and no symlink is followed, the directory included."""
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        return frozenset(), False
    names: set[str] = set()
    try:
        with os.scandir(directory) as entries:
            for seen, entry in enumerate(entries):
                if seen >= KB_SCAN_MAX:
                    return frozenset(names), False
                stem = entry.name.removesuffix(".md")
                if stem != entry.name and len(stem) <= TECHNIQUE_MAX and TECHNIQUE_RE.fullmatch(stem) and entry.is_file(follow_symlinks=False):
                    names.add(stem)
    except OSError:
        return frozenset(), False
    finally:
        os.close(directory)
    return frozenset(names), True


def technique_column(row: dict) -> str:
    """The column of a finding: its technique when it has the form, «sin técnica» when the field is absent or null, «técnica no válida» for anything else."""
    value = row.get("technique")
    if value is None:
        return MATRIX_NO_TECHNIQUE
    return value if isinstance(value, str) and len(value) <= TECHNIQUE_MAX and TECHNIQUE_RE.fullmatch(value) else MATRIX_BAD_TECHNIQUE


@dataclass(frozen=True)
class Matrix:
    rows: tuple[str | None, ...]  # labels of the rows shown, in scope order: the scope lines, then the hosts outside the declared scope; None is the host-less row
    outside: int  # position of the first row shown outside the declared scope
    columns: tuple[str, ...]  # technique columns shown, alphabetical, then «técnica no válida» and «sin técnica» when they have findings
    cells: dict[tuple[int, str], tuple[int, ...]]  # (row, column) of the rows and columns shown -> ledger lines
    total_rows: int
    shown_techniques: int
    total_techniques: int
    total_cells: int  # cells with findings over ALL rows and columns, shown or not
    refuted_cells: int  # of those, the ones whose findings are all refuted
    hidden_in_rows: int  # findings that are only in rows not shown
    hidden_in_columns: int  # findings of the rows shown that are in no column shown


def technique_matrix(rows: list[tuple[int, dict]], covered: list[tuple[str, list[tuple[int, dict]]]], orphans: list[tuple[int, dict]]) -> Matrix:
    """Scope assets x techniques from `coverage()`: a finding aimed at two scope lines is in both rows; the ones outside the scope are one row per host.
    Past MATRIX_ROWS_MAX rows or MATRIX_COLS_MAX columns the ones with findings survive, the strongest status first, and the counters are those of everything."""
    hosts: dict[str | None, list[tuple[int, dict]]] = {}
    for line, row in orphans:
        hosts.setdefault(target_host(row.get("target")) or None, []).append((line, row))
    placed = [*covered, *hosts.items()]
    column_of = {line: technique_column(row) for line, row in rows}
    rank_of = matrix_ranks(dict(rows))
    in_cell: dict[tuple[int, str], list[int]] = {}
    for place, (_, hits) in enumerate(placed):
        for line, _ in hits:
            in_cell.setdefault((place, column_of[line]), []).append(line)
    best_of_row = dict.fromkeys(range(len(placed)), len(MATRIX_ORDER))  # a row with no findings comes after every status
    for (place, _), lines in in_cell.items():
        best_of_row[place] = min(best_of_row[place], *(rank_of[line] for line in lines))
    row_places = sorted(sorted(range(len(placed)), key=lambda place: (best_of_row[place], place))[:MATRIX_ROWS_MAX])
    shown_places = set(row_places)
    fixed = (MATRIX_BAD_TECHNIQUE, MATRIX_NO_TECHNIQUE)
    shown_lines: dict[str, set[int]] = {}
    for (place, column), lines in in_cell.items():
        if place in shown_places:
            shown_lines.setdefault(column, set()).update(lines)
    named = sorted((column for column in shown_lines if column not in fixed), key=lambda column: (min(rank_of[line] for line in shown_lines[column]), -len(shown_lines[column]), column))
    kept = sorted(named[:MATRIX_COLS_MAX])
    columns = (*kept, *(column for column in fixed if column in shown_lines))
    in_shown_rows = {line for (place, _), lines in in_cell.items() if place in shown_places for line in lines}
    in_shown_cells = {line for column in columns for line in shown_lines[column]}
    all_lines = {line for lines in in_cell.values() for line in lines}
    return Matrix(tuple(placed[place][0] for place in row_places), sum(place < len(covered) for place in row_places), columns,
                  {(index, column): tuple(lines) for index, place in enumerate(row_places) for column in columns if (lines := in_cell.get((place, column)))},
                  len(placed), len(kept), len(set(column_of.values()) - set(fixed)), len(in_cell),
                  sum(1 for lines in in_cell.values() if all(rank_of[line] == len(MATRIX_ORDER) - 1 for line in lines)),
                  len(all_lines - in_shown_rows), len(in_shown_rows - in_shown_cells))


def matrix_ranks(row_of: dict[int, dict]) -> dict[int, int]:
    """The position in MATRIX_ORDER of each finding's status, once per visit."""
    return {line: MATRIX_ORDER.index(row.get("status") if isinstance(row.get("status"), str) and row.get("status") in STATUS_CLASS else None) for line, row in row_of.items()}


def matrix_cell(name: str, lines: list[int] | tuple[int, ...], row_of: dict[int, dict], rank_of: dict[int, int], links: int = MATRIX_CELL_LINKS) -> str:
    """One cell (`lines` in ledger order): the strongest status of its findings, how many, and a link to the first `links` of them, strongest first."""
    if not lines:
        return "—"
    ranked = sorted(lines, key=rank_of.__getitem__)
    strongest = MATRIX_ORDER[rank_of[ranked[0]]]
    only_refuted = strongest == "refuted"
    pill = (f'<span class="state st-refuted">{T("Probado y descartado")}</span>' if only_refuted
            else f'<span class="state {STATUS_CLASS.get(strongest, "st-other")}">{T(STATUS_LABEL.get(strongest, "otro estado"))}</span>')

    def link(line: int) -> str:
        row = row_of[line]
        label = esc(clip(row.get("id"), 24)) if present(row.get("id")) else T("línea {line}", line=line)
        if not only_refuted:
            return f'<a href="/w/{esc(name)}/f/{line}">{label}</a>'
        return f'<a href="/w/{esc(name)}/f/{line}#evidencia">{label}</a>' + (f' <span class="signal-warning">{T("sin nota de refutación")}</span>' if _blank(row.get("refutation")) else "")

    if links <= 0:
        return f'<span class="mx-cell">{pill} ×{len(ranked)} · {T("sin enlaces")}</span>'
    more = " " + T("y {n} más", n=len(ranked) - links) if len(ranked) > links else ""
    return f'<span class="mx-cell">{pill} ×{len(ranked)} · {", ".join(link(line) for line in ranked[:links])}{more}</span>'


def matrix_page(ctx: Ctx, name: str) -> Response:
    led = _core.read_ledger(ctx.root, name)
    scope = _adata.read_scope_file(ctx.root, name)
    covered, orphans = coverage(scope.text, led.rows) if led.rows else ([], [])
    built = technique_matrix(led.rows, covered, orphans)
    row_of = dict(led.rows)
    kb_names = kb_techniques(KB_TECHNIQUES_DIR)
    rank_of = matrix_ranks(row_of)
    outside = outside_label(scope)
    links_left, linkless_cells = MATRIX_LINKS_MAX, 0

    notices = scope_notices(scope) + (f'<p class="notice" role="alert">{T(led.error)}.</p>' if led.error else "")
    if led.bad:
        notices += f'<p class="notice" role="alert">{T("Ledger con {n} línea(s) rota(s): la matriz usa sólo las válidas; «Hallazgos» las lista.", n=len(led.bad))}</p>'
    if kb_names is None:
        notices += f'<p class="notice" role="status">{T("No se encontró kb/techniques/ junto al módulo (o no se pudo leer): ninguna técnica se pudo cruzar con la KB.")}</p>'
    elif not kb_names[1]:
        notices += f'<p class="notice" role="status">{T("kb/techniques/ no se pudo leer entero (más de {n} entradas, o sin permiso): ninguna técnica se marca como ausente de la KB.", n=KB_SCAN_MAX)}</p>'
    if len(built.rows) < built.total_rows or built.shown_techniques < built.total_techniques:
        capped = T("La matriz muestra {rows} de {all_rows} activos y {columns} de {all_columns} técnicas; salen primero las filas y columnas con hallazgos, las del estado más fuerte.",
                   rows=len(built.rows), all_rows=built.total_rows, columns=built.shown_techniques, all_columns=built.total_techniques)
        notices += f'<p class="notice" role="status">{capped}'
        if built.hidden_in_rows:
            notices += " " + T("{n} hallazgos sólo están en filas no mostradas.", n=built.hidden_in_rows)
        if built.hidden_in_columns:
            notices += " " + T("{n} hallazgos están en columnas no mostradas.", n=built.hidden_in_columns)
        notices += " " + T('<a href="/w/{name}/">Hallazgos</a> los lista.', name=esc(name)) + "</p>"

    def heading(column: str) -> str:
        if column in (MATRIX_BAD_TECHNIQUE, MATRIX_NO_TECHNIQUE):
            return f'<th scope="col">{T(column)}</th>'
        missing = kb_names is None or (kb_names[1] and column not in kb_names[0])
        return f'<th scope="col"><code>{esc(column)}</code>{f' <span class="signal-warning">{T("no está en la KB")}</span>' if missing else ""}</th>'

    def cell_of(place: int, column: str) -> str:
        nonlocal links_left, linkless_cells
        lines = built.cells.get((place, column), ())
        links = min(MATRIX_CELL_LINKS, links_left, len(lines))
        links_left -= links
        linkless_cells += links < min(MATRIX_CELL_LINKS, len(lines))
        return matrix_cell(name, lines, row_of, rank_of, links)

    def line_of(place: int, label: str) -> str:
        ignored = guard_note(label) if label is not None and place < built.outside else ""
        shown = ("<em>" + T(MATRIX_NO_TARGET) + "</em>" if label is None else matrix_label(label)) + cell_note(ignored)
        outside_row = place >= built.outside
        empty = T("sin coincidencia") if outside_row and outside == "sin coincidencia en scope.txt" else "—"  # a row that may be inside an unread line does not say it
        cells = "".join(f"<td>{cell_of(place, column) if (place, column) in built.cells else empty}</td>" for column in built.columns)
        return f'<tr><th scope="row">{shown}{cell_note(outside) if outside_row else ""}</th>{cells}</tr>'

    if built.rows:
        table = (f'<table class="mx"><caption class="sr">{T("Matriz por técnica de {name}", name=esc(name))}</caption><thead><tr><th scope="col">{T("Activo")}</th>'
                 f'{"".join(heading(column) for column in built.columns)}</tr></thead><tbody>{"".join(line_of(place, label) for place, label in enumerate(built.rows))}</tbody></table>')
        if linkless_cells:
            linkless = T("La página tiene un tope de {max} enlaces: {cells} celdas, las de las últimas filas, muestran el estado y la cuenta sin enlaces; «Hallazgos» los lista.",
                         max=MATRIX_LINKS_MAX, cells=linkless_cells)
            notices += f'<p class="notice" role="status">{linkless}</p>'
        figure = table
    else:
        figure = f'<p class="empty-state">{T("Sin hallazgos en el ledger.")}</p>' if not led.error else ""
    at_least = "≥ " if led.bad or scope.skipped else ""
    counts = (T("Activos sin leer") if led.error or scope.unreadable
              else T("Activos {assets} · Técnicas {techniques} · Celdas con hallazgos {cells} · Probadas y descartadas {refuted}",
                     assets=f"{at_least}{built.total_rows if led.rows else len(scope_assets(scope.text))}", techniques=f"{at_least}{built.total_techniques}",
                     cells=f"{at_least}{built.total_cells}", refuted=f"{at_least}{built.refuted_cells}"))
    head_left = f'<h1>{T("Matriz")}</h1><p class="top-meta">{counts}</p>'
    body = (f'{notices}'
            f'<details class="literal cov-help"><summary>{T("Cómo se lee esta página")}</summary><p class="panel-hint cov-legend">{T(MATRIX_LEGEND)}</p></details>'
            f'<section class="panel cov-out map-box" aria-label="{T("Matriz")}">{figure}</section>')
    return page(ctx, T("Matriz · {name}", name=name), [("Workspaces", "/"), (name, f"/w/{name}/"), (T("Matriz"), None)], body, workspace=name, nav="matriz", head=(head_left, ""))
