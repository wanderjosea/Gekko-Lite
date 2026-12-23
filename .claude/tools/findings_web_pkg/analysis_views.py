"""Analysis pages and SVG renderers: coverage, host map, exploration graph and technique matrix."""
from __future__ import annotations
import bisect, errno, hashlib, html, ipaddress, json, os, re, stat, time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlencode

from findings import SEVERITIES, STATUSES, TECHNIQUE_MAX, TECHNIQUE_RE, _blank, _oneline, _read_regular
from findings_web_pkg import core as _core
from findings_web_pkg import analysis_data as _adata
from findings_web_pkg.core import (
    Ctx, HERE, Response, SEV_CLASS, SEV_LABEL, STATUS_CLASS, STATUS_LABEL, _class_of, clip, dash, esc, ico, present, sev_pill, status_pill, text,
)
from findings_web_pkg.chrome import (
    derived_cell, fixed, page,
)
from findings_web_pkg.analysis_data import (
    COVERAGE_CELL_LINKS, COVERAGE_LEGEND, COVERAGE_LINKS_MAX, COVERAGE_OUTSIDE_MAX, COVERAGE_STATES, Chains, GUARD_IGNORES, Host, MAP_DRAW_MAX, broken_lines_notice, chains, command_coverage, commands_cell, coverage, coverage_list, guard_note, host_map, layered_svg, ledger_gap, map_notices, outside_label, outside_title, parse_session_time, read_incomplete, read_scope_file, scope_assets, scope_labels, scope_notices, session_notices, shown_asset, state_label, target_host,
)


def coverage_page(ctx: Ctx, name: str) -> Response:
    led = _core.read_ledger(ctx.root, name)
    scope = _adata.read_scope_file(ctx.root, name)
    covered, orphans = coverage(scope.text, led.rows)
    commands = command_coverage(ctx.root, name, [asset for asset, _ in covered], labels=scope_labels(scope.text))
    partial = read_incomplete(commands)
    state_of = lambda asset, hits: 2 if hits else 1 if asset in commands.touched else 0
    by_state = [[(a, h) for a, h in covered if state_of(a, h) == state] for state in range(3)]
    rank_of = matrix_ranks(dict(led.rows))
    gap = ledger_gap(led)
    links_left, unlisted = COVERAGE_LINKS_MAX, max(0, len(orphans) - COVERAGE_OUTSIDE_MAX)

    def asset_row(asset: str, hits: list[tuple[int, dict]], state: int) -> str:
        nonlocal links_left, unlisted
        links = min(COVERAGE_CELL_LINKS, links_left, len(hits))
        links_left -= links
        unlisted += len(hits) - links
        return (f'<tr><th scope="row">{esc(shown_asset(asset))}</th><td><span class="state {COVERAGE_STATES[state][1]}">{state_label(state, partial, gap)}</span></td>'
                f'<td>{esc(commands_cell(commands.touched.get(asset)))}</td><td>{esc(guard_note(asset))}'
                + (coverage_list(name, hits, rank_of, links) if hits else "") + '</td></tr>')

    rows_html = "".join(asset_row(a, h, state) for state, group in enumerate(by_state) for a, h in group)
    table = (f'<table class="cov-table"><caption class="sr">Cobertura de {esc(name)}</caption><thead><tr><th scope="col">Activo</th>'
             f'<th scope="col">Estado</th><th scope="col">Comandos</th><th scope="col">Hallazgos</th></tr></thead><tbody>{rows_html}</tbody></table>'
             if covered else '<p class="empty-state">scope.txt no tiene activos.</p>' if not (scope.unreadable or scope.skipped) else '<p class="empty-state">No se leyó ningún activo de scope.txt.</p>')
    outside = (f'<section class="panel cov-out" aria-label="{outside_title(scope)}"><h2 class="panel-title">{outside_title(scope)}</h2>'
               f'{coverage_list(name, orphans, rank_of, COVERAGE_OUTSIDE_MAX, True)}</section>' if orphans else "")
    notices = scope_notices(scope) + session_notices(led, commands, "no se puede saber qué se tocó, sólo qué tiene hallazgos") + broken_lines_notice(led, "la página")
    if unlisted:
        notices += (f'<p class="notice" role="status">La página lista como mucho {COVERAGE_CELL_LINKS} hallazgos por activo, {COVERAGE_LINKS_MAX} en total y {COVERAGE_OUTSIDE_MAX} fuera del alcance declarado, '
                    f'los del estado más fuerte primero; los demás están en <a href="/w/{esc(name)}/">Hallazgos</a>. Las cifras de arriba cuentan todo.</p>')
    at_most = "≤ " if partial or gap else ""
    unknown = led.error or scope.unreadable  # no scope line, or no findings to put on one: no count says «0» as a fact
    with_findings = "sin leer" if unknown else f'{"≥ " if led.bad or scope.skipped else ""}{len(by_state[2])}'
    touched_count = "sin leer" if unknown or (partial and gap) else f'{"≥ " if partial else "≤ " if gap else ""}{len(by_state[1])}'
    untouched_count = "sin leer" if unknown else f"{at_most}{len(by_state[0])}"
    scope_count = "sin leer" if scope.unreadable else f'{"≥ " if scope.skipped else ""}{len(covered)}'
    head_left = (f'<h1>Cobertura</h1>'
                 f'<p class="top-meta">En alcance {scope_count} · Con hallazgos {with_findings} · Tocados sin hallazgos {touched_count} · Sin tocar {untouched_count}</p>')
    body = (f'{notices}'
            f'<details class="literal cov-help"><summary>Cómo se lee esta página</summary><p class="panel-hint cov-legend">{COVERAGE_LEGEND}</p></details>'
            f'<section class="panel cov-box" aria-label="Activos del alcance">{table}</section>{outside}')
    return page(ctx, f"Cobertura · {name}", [("Workspaces", "/"), (name, f"/w/{name}/"), ("Cobertura", None)], body, workspace=name, nav="cobertura", head=(head_left, ""))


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
    ("Tags", "de una lista fija, decididos con el alcance, nunca con lo que imprimió una shell:"),
    ("Target Network (scope)", "cae en una línea del alcance."),
    ("KB Reference", "sólo la imprimieron lecturas de kb/ del repo: texto del repo, no un host."),
    ("Unclassified", "Gekko-Lite no guarda registro de red: no se sabe si es tuya, de la VPN o del objetivo."),
)


MAP_SOURCES_MAX = 5  # scope lines named in one «Visto desde» cell


MAP_ADD_TEXT = ("Esta página no cambia el alcance. La dirección de cada fila es la línea exacta para scope.txt. Para agregarla, escríbela tú en scope.txt (la opción e del lanzador); "
                "con Pi abierto, el guard te pedirá confirmar cada host agregado. En un engagement de cliente, una dirección fuera de la lista autorizada necesita antes "
                "una re-autorización escrita. Una dirección pública impresa por el objetivo puede ser de un tercero.")


MAP_UNREAD_TEXT = ("scope.txt no se leyó entero: no se sabe si estas direcciones están en el alcance (una línea sin leer puede nombrarlas). "
                   "Esta página no ofrece agregarlas; corrige la lectura de scope.txt primero.")


MAP_NO_NAMED = "sin activo nombrado"


MAP_NO_RECORD_TEXT = ("Unclassified: Gekko-Lite no guarda registro de red, así que la página no sabe cuáles de estas direcciones son tuyas (toolbox, VPN) "
                      "y cuáles del objetivo. La línea de cada fila dice qué las imprimió.")


NET_TAGS = ("Target Network (scope)", "KB Reference", "Unclassified (out of scope)")


OWN_TAGS: frozenset[str] = frozenset()  # Gekko-Lite has no network record (spec 039 block 2), so no address is ever on the «Operator side»


def address_tag(in_scope: bool, kb_only: bool) -> str:
    """The tag of an address (spec 039 §4.1) from facts on the operator's side, never from what a shell printed: the scope and rule C. Gekko-Lite keeps no network
    record, so rows 2, 3 and 5-8 never apply and anything outside the scope that rule C does not catch is «Unclassified (out of scope)» (AC5)."""
    return "Target Network (scope)" if in_scope else "KB Reference" if kb_only else "Unclassified (out of scope)"


def tag_label(ip: str, tag: str, blocked: int = 0) -> str:
    """«<ip> — <Tag>», with « · blocked ×N» when Pi did not run N commands that named it; no tag ("") leaves only the address."""
    if tag and tag not in NET_TAGS:
        raise ValueError("tag outside NET_TAGS")
    return ip + (f" — {tag}" if tag else "") + (f" · blocked ×{blocked}" if blocked else "")


def host_tag(ip: str, host: Host, scope_whole: bool = True) -> str:
    """The tag «Mapa» and «Grafo» show for an address outside the scope. When scope.txt was not read whole only «KB Reference»
    is shown (operator decision O1): every other tag would say the address is outside the scope, or rank below a scope line nobody read (REQ-RPT-081)."""
    tag = address_tag(False, host.kb_only)
    return tag if scope_whole or tag == "KB Reference" else ""


def map_node(ip: str, host: Host, scope_whole: bool = True) -> tuple[str, str]:
    """The (label, class) of an address in a drawing. The colour follows the tag (operator decision O4): orange only for «Public (out of scope)»."""
    tag = host_tag(ip, host, scope_whole)
    return tag_label(ip, tag, host.blocked), tag_class(tag, host.blocked)


def tag_class(tag: str, blocked: int) -> str:
    return "st-refuted" if blocked else "st-other" if tag == "KB Reference" or tag in OWN_TAGS else "sev-high" if tag == "Public (out of scope)" else "st-hypothesis"


def map_ordered(hosts: dict[str, Host]) -> list[tuple[str, Host]]:
    """Attempts first, then public by commands seen, then private: the order of the map's table and drawing."""
    return sorted(hosts.items(), key=lambda item: (0 if item[1].blocked else 1 if item[1].public else 2, -(item[1].seen + item[1].blocked), int(ipaddress.IPv4Address(item[0]))))


# Spec 050: the groups of the drawing's last column, nearest first; "" (no tag: scope.txt not read whole) goes first and has no heading.
MAP_GROUPS = ("", "Unclassified (out of scope)", "KB Reference")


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
        ("Alcance", [(assets[n], COVERAGE_STATES[states[n]][1]) for n in left]), (out_title, out_nodes)]
    return layered_svg(columns, edges, "Direcciones vistas y los activos desde los que se vieron"), len(left), len(own) + len(out)


def sources_cell_html(host: Host, assets: list[str]) -> str:
    """The «Visto desde» cell: at most MAP_SOURCES_MAX scope lines, each cut to SHOWN_ASSET_MAX, and how many more there were."""
    ordered = sorted(host.sources, key=lambda source: (source < 0, source))
    names = [esc(MAP_NO_NAMED if source < 0 else shown_asset(assets[source])) for source in ordered[:MAP_SOURCES_MAX]]
    return ", ".join(names) + (f" y {len(ordered) - MAP_SOURCES_MAX} más" if len(ordered) > MAP_SOURCES_MAX else "") or "—"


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
    tags = {ip: host_tag(ip, host, scope_read_whole) for ip, host in ordered}
    own_side = [(ip, host) for ip, host in ordered if tags[ip] in OWN_TAGS]
    outside_rows = [(ip, host) for ip, host in ordered if tags[ip] not in OWN_TAGS]
    notices = scope_notices(scope) + session_notices(led, commands, "no se vio ninguna dirección") + broken_lines_notice(led, "el mapa")
    notices += map_notices(found)
    map_out_title = "Fuera del alcance" if scope_read_whole else "Sin línea de alcance leída"
    if ordered:
        figure, drawn_assets, drawn_hosts = map_drawing(assets, states, ordered, tags, map_out_title)
        cut = (f'<p class="panel-hint">El dibujo muestra {drawn_assets} de {len(assets)} activos y {drawn_hosts} de {len(ordered)} direcciones; la tabla las tiene todas.</p>'
               if drawn_assets < len(assets) or drawn_hosts < len(ordered) else "")
    else:
        figure = ('<p class="empty-state">No se vio ninguna dirección fuera del alcance en lo que se pudo leer: la lectura fue parcial.</p>' if partial
                  else '<p class="empty-state">Ninguna dirección fuera del alcance apareció en las salidas.</p>')
        cut = ""
    plural = lambda n, one, many: f"{n} {one if n == 1 else many}"
    last_cell = lambda host: f"{host.last:%Y-%m-%d %H:%M} UTC" if host.last else "—"
    counts_cell = lambda host: " · ".join(([f"visto en {plural(host.seen, 'salida', 'salidas')}"] if host.seen else []) + ([plural(host.blocked, "intento no ejecutado", "intentos no ejecutados")] if host.blocked else []))
    seen_label = lambda host: MAP_STATES[host.blocked > 0][0] if scope_read_whole or host.blocked else "Visto, sin línea de alcance leída"
    head_cell = lambda ip, host: f"<code>{esc(ip)}</code>{esc(tag_label('', tags[ip], host.blocked))}"
    evidence_cell = lambda host: f"<code>{esc(host.evidence[0])}</code> · {esc(host.evidence[1])}" if host.evidence != ("", "") else "—"
    host_row = lambda ip, host: (f'<tr><th scope="row">{head_cell(ip, host)}</th><td><span class="state {MAP_STATES[host.blocked > 0][1]}">{seen_label(host)}</span></td>'
                                 f'<td>{evidence_cell(host)}</td><td>{sources_cell_html(host, assets)}</td><td>{esc(counts_cell(host))}</td><td>{last_cell(host)}</td></tr>')
    host_table = lambda rows, caption: (f'<table class="cov-table"><caption class="sr">{caption} de {esc(name)}</caption><thead><tr><th scope="col">Dirección</th><th scope="col">Estado</th>'
                                        f'<th scope="col">Línea</th><th scope="col">Visto desde</th><th scope="col">Comandos</th><th scope="col">Último</th></tr></thead>'
                                        f'<tbody>{"".join(host_row(ip, host) for ip, host in rows)}</tbody></table>' if rows else "")
    out_table = host_table(outside_rows, "Direcciones fuera del alcance")
    no_record_hint = (f'<p class="panel-hint">{MAP_NO_RECORD_TEXT}</p>'
                      if any(tags[ip] == "Unclassified (out of scope)" for ip, host in outside_rows) else "")
    own_section = ""  # Gekko-Lite: no network record, so no «Operator side» section
    inside_tag = esc(tag_label("", address_tag(True, False)))
    inside_cell = lambda n: (", ".join(f"<code>{esc(ip)}</code>{inside_tag}" for ip in found.inside[n][0]) + (" y más" if found.inside[n][1] else "")) if n in found.inside else "—"
    asset_rows = "".join(f'<tr><th scope="row">{esc(shown_asset(asset))}</th><td><span class="state {COVERAGE_STATES[states[n]][1]}">{state_label(states[n], read_incomplete(commands), gap)}</span></td>'
                         f'<td>{inside_cell(n)}{" · " + esc(guard_note(asset)) if guard_note(asset) else ""}</td></tr>' for n, asset in enumerate(assets))
    in_table = (f'<table class="cov-table"><caption class="sr">Activos del alcance de {esc(name)}</caption><thead><tr><th scope="col">Activo</th><th scope="col">Estado</th>'
                f'<th scope="col">Vistas dentro</th></tr></thead><tbody>{asset_rows}</tbody></table>' if assets
                else '<p class="empty-state">scope.txt no tiene activos.</p>' if not (scope.unreadable or scope.skipped) else '<p class="empty-state">No se leyó ningún activo de scope.txt.</p>')
    at_least = "≥ " if partial else ""
    scope_count = "sin leer" if scope.unreadable else f'{"≥ " if scope.skipped else ""}{len(assets)}'
    head_left = (f'<h1>Mapa</h1>'
                 f'<p class="top-meta">En alcance {scope_count} · {map_out_title} {at_least}{len(outside_rows)} · Intentos no ejecutados {at_least}{attempts}</p>')
    scope_help = (f'<details class="literal cov-help"><summary>Cómo agregar a scope.txt</summary><p class="panel-hint">{MAP_ADD_TEXT}</p></details>'
                  if scope_read_whole else f'<p class="panel-hint">{MAP_UNREAD_TEXT}</p>')
    body = (f'{notices}'
            f'<details class="literal cov-legend"><summary>Cómo se lee esta página</summary>'
            f'<p class="panel-hint cov-legend">{MAP_LEGEND}</p><ul class="panel-hint">'
            + "".join(f"<li><strong>{esc(term)}</strong>: {esc(text)}</li>" for term, text in MAP_HELP) + '</ul></details>'
            f'<section class="panel cov-out map-box" aria-label="Mapa">{figure}{cut}</section>'
            f'<section class="panel cov-out" aria-label="{map_out_title}"><h2 class="panel-title">{map_out_title}</h2>{scope_help}'
            f'{no_record_hint}{out_table}</section>{own_section}'
            f'<section class="panel cov-out" aria-label="Dentro del alcance"><h2 class="panel-title">Dentro del alcance</h2>{in_table}</section>')
    return page(ctx, f"Mapa · {name}", [("Workspaces", "/"), (name, f"/w/{name}/"), ("Mapa", None)], body, workspace=name, nav="mapa", head=(head_left, ""))


GRAPH_LEVELS_MAX = 6  # levels of findings in the drawing: eight columns fit under ~1 800 px with MAP_COL_W=168 and MAP_GAP=64


GRAPH_TABLE_MAX = 500  # rows of «Cadenas de hallazgos» (about 150 KB of HTML)


GRAPH_ASSETS_MAX = 1000  # rows of «Activos» (about 300 KB of HTML); scope.txt can hold 10 000 lines


GRAPH_ASSETS_CELL_MAX = 5  # scope lines named in one row of «Cadenas»


GRAPH_SEEN_MAX = 20  # addresses listed in one row of «Activos»


GRAPH_LEGEND = ("Cada nodo de hallazgo es una fila del ledger con su estado: hipótesis (una pista que se persigue), triado, por validar, confirmado, "
                "refutado (descartado, con su nota) o remediado. «Deriva de» une un hallazgo con el que lo hizo posible: lo escribe el modelo o el operador "
                "con findings.py --derived-from, y no lo prueba. Un hallazgo cuyo padre no está en el ledger, está repetido o forma un ciclo sale como raíz "
                "con una marca. Los activos llevan su estado de Cobertura; las direcciones son las del Mapa vistas desde ellos; «no ejec.» es que Pi no ejecutó un comando que la nombraba. "
                "Las líneas de scope.txt se leen como las lee el guard, y la que él ignora lleva una nota. Con lectura parcial las cifras son un mínimo y «Sin tocar» un máximo. "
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
    sev_label = SEV_LABEL[sev] if isinstance(sev, str) and sev in SEV_LABEL else "Sin severidad" if not present(sev) else "Severidad no válida"
    second = sev_label + (f" · {vuln_class(row)}" if vuln_class(row) else "")
    return (f"{clip(row.get('id'), 20) if present(row.get('id')) else '—'} · {STATUS_LABEL.get(status, 'otro')}{' ⚠' if unsupported else ''}", STATUS_CLASS.get(status, "st-other"),
            href, second, _class_of(sev, SEV_CLASS, "sev-other"))


def graph_drawing(assets: list[str], states: list[int], roots_at: dict[int, list[int]], hosts: list[tuple[str, Host]], found: Chains, row_of: dict[int, dict],
                  outside: str, name: str, scope_whole: bool = True) -> tuple[str, set[int], int, int]:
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
    columns = ([("Vistas fuera del alcance", [map_node(ip, host, scope_whole) for ip, host in addresses])] if addresses else [])
    columns.append(("Alcance", [(outside.capitalize(), "st-other") if n < 0 else (assets[n], COVERAGE_STATES[states[n]][1]) for n in drawn]))
    columns += [(f"Nivel {k}", [finding_node(row_of[line], f"/w/{name}/f/{line}") for line in level]) for k, level in enumerate(levels, 1)]
    return layered_svg(columns, edges, "Grafo de exploración", GRAPH_ROW, GRAPH_BOX_H), {line for level in levels for line in level}, len([n for n in drawn if n >= 0]), len(addresses)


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
        notices += f'<p class="notice" role="alert">Ledger con {len(led.bad)} línea(s) rota(s): el grafo usa sólo las válidas; «Hallazgos» las lista.</p>'
    notices += map_notices(found_hosts)

    drawn_lines: set[int] = set()
    if led.rows or from_assets:
        figure, drawn_lines, drawn_assets, drawn_hosts = graph_drawing(assets, states, roots_at, from_assets, found, row_of, outside, name, scope_whole)
    else:
        figure = "" if led.error else f'<p class="empty-state">Sin hallazgos {"válidos " if led.bad else ""}en el ledger.</p>'
    shown = table_rows(found.order, drawn_lines)
    q, sev, status = graph_filter(query or {})
    filtered = bool(q or sev or status)
    cut = ""
    if figure.startswith("<svg") and len(drawn_lines) < len(led.rows):
        cut += (f'<p class="panel-hint">El dibujo muestra {len(drawn_lines)} de {len(led.rows)} hallazgos; '
                + (f"la tabla{' sin filtro' if filtered else ''} los tiene todos." if len(shown) == len(found.order) else f'la tabla muestra {len(shown)}, el resto está en <a href="/w/{esc(name)}/">Hallazgos</a>.') + "</p>")
    if figure.startswith("<svg") and (drawn_assets < len(assets) or drawn_hosts < len(from_assets)):
        cut += (f'<p class="panel-hint">El dibujo muestra {drawn_assets} de {len(assets)} activos y {drawn_hosts} de {len(from_assets)} direcciones; '
                f'los activos están en «Activos» y «Cobertura», las direcciones en «Mapa».</p>')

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
        return esc(shown_asset(asset)) + (f" ({GUARD_IGNORES})" if guard_note(asset) else "")

    def where_cell(line: int) -> str:
        matched = assets_of.get(line)
        if not matched:
            return f"{outside}: {dash(clip(row_of[line].get('target')))}"
        return ", ".join(asset_name(asset) for asset in matched[:GRAPH_ASSETS_CELL_MAX]) + (f" y {len(matched) - GRAPH_ASSETS_CELL_MAX} más" if len(matched) > GRAPH_ASSETS_CELL_MAX else "")

    def chain_row(line: int, level: int) -> str:
        row = row_of[line]
        note = f'<a href="/w/{esc(name)}/f/{line}#evidencia">nota</a>' if row.get("status") == "refuted" and present(row.get("refutation")) else "—"
        return (f'<tr><th scope="row"><a href="/w/{esc(name)}/f/{line}">{dash(clip(row.get("title")))}</a> <span class="mono">{dash(clip(row.get("id"), 64))}</span></th>'
                f'<td>{status_pill(row)}</td><td>{where_cell(line)}</td><td>{sev_pill(row)}</td><td>{derived_cell(name, row.get("derived_from"), found.parent[line], found.mark[line]) if row.get("derived_from") is not None else "—"}</td>'
                f'<td>{level}</td><td>{note}</td></tr>')

    chain_table = (f'<table class="cov-table chains-table"><caption class="sr">Cadenas de hallazgos de {esc(name)}</caption><thead><tr><th scope="col">Hallazgo</th><th scope="col">Estado</th>'
                   f'<th scope="col">Activo</th><th scope="col">Severidad</th><th scope="col">Deriva de</th><th scope="col">Nivel</th><th scope="col">Nota</th></tr></thead>'
                   f'<tbody>{"".join(chain_row(line, level) for line, level in shown)}</tbody></table>') if shown else ""
    table_cut = f'<p class="panel-hint">La tabla muestra {len(shown)} de {len(found.order)} hallazgos. El resto está en <a href="/w/{esc(name)}/">Hallazgos</a>.</p>' if len(shown) < len(found.order) else ""
    if filtered:
        table_cut = (f'<p class="panel-hint" role="status">Filtro activo: la tabla muestra {len(shown)} de los {matching} hallazgos que lo cumplen ({len(found.order)} en el ledger). '
                     'El dibujo no se filtra.</p>' if shown else '<p class="empty-state">Ningún hallazgo cumple el filtro.</p>')
    severity_options = '<option value="">Severidad: todas</option>' + "".join(f'<option value="{s}"{" selected" if s == sev else ""}>{SEV_LABEL[s]}</option>' for s in reversed(SEVERITIES))
    status_options = '<option value="">Estado: todos</option>' + "".join(f'<option value="{s}"{" selected" if s == status else ""}>{STATUS_LABEL[s]}</option>' for s in STATUSES)
    filter_form = (graph_filter_tag(name) + f'<div class="search-field"><label class="sr" for="q">Buscar por id o título</label><div class="searchbox">{ico("search")}'
                   f'<input id="q" name="q" type="search" maxlength="200" placeholder="Id o título" value="{esc(q)}"></div></div>'
                   f'<div><label class="sr" for="status">Estado</label><select id="status" name="status">{status_options}</select></div>'
                   f'<div><label class="sr" for="sev">Severidad</label><select id="sev" name="sev">{severity_options}</select></div>'
                   '<button class="secondary" type="submit">Filtrar</button>'
                   + (f'<a class="filter-clear" href="/w/{esc(name)}/grafo">Limpiar filtros</a>' if filtered else "") + '</form>')
    seen_by: dict[int, list[tuple[str, Host]]] = {}
    for ip, host in from_assets:
        for source in host.sources:
            if source >= 0:
                seen_by.setdefault(source, []).append((ip, host))

    def seen_cell(place: int) -> str:
        listed = seen_by.get(place, [])
        return (", ".join(f"<code>{esc(ip)}</code>{esc(tag_label('', host_tag(ip, host, scope_whole), host.blocked))}" for ip, host in listed[:GRAPH_SEEN_MAX]) + (f' y {len(listed) - GRAPH_SEEN_MAX} más (<a href="/w/{esc(name)}/mapa">ver Mapa</a>)' if len(listed) > GRAPH_SEEN_MAX else "")) or "—"

    touched = [place for place, (_, hits) in enumerate(covered) if hits or place in seen_by]
    listed_assets = list(range(len(assets))) if len(assets) <= GRAPH_ASSETS_MAX else sorted({*touched, *range(len(assets))}, key=lambda place: (place not in touched, place))[:GRAPH_ASSETS_MAX]
    asset_rows = "".join(f'<tr><th scope="row">{esc(shown_asset(assets[place]))}</th><td><span class="state {COVERAGE_STATES[states[place]][1]}">{state_label(states[place], read_incomplete(commands), ledger_gap(led))}</span></td>'
                         f'<td>{len(roots_at[place])}</td><td>{" · ".join(part for part in (seen_cell(place) if place in seen_by else "", esc(guard_note(assets[place]))) if part) or "—"}</td></tr>' for place in listed_assets)
    asset_rows += f'<tr><th scope="row">{outside.capitalize()}</th><td>—</td><td>{len(roots_at[-1])}</td><td>—</td></tr>' if roots_at[-1] else ""
    assets_cut = (f'<p class="panel-hint">La tabla muestra {len(listed_assets)} de {len(assets)} líneas del alcance, primero las que tienen hallazgos o direcciones; '
                  f'<a href="/w/{esc(name)}/cobertura">Cobertura</a> las tiene todas.</p>' if len(listed_assets) < len(assets) else "")
    asset_table = (f'<table class="cov-table"><caption class="sr">Activos de {esc(name)}</caption><thead><tr><th scope="col">Activo</th><th scope="col">Estado</th>'
                   f'<th scope="col">Hallazgos raíz</th><th scope="col">Vistas desde aquí</th></tr></thead><tbody>{asset_rows}</tbody></table>'
                   if asset_rows else '<p class="empty-state">scope.txt no tiene activos.</p>' if not (scope.unreadable or scope.skipped) else '<p class="empty-state">No se leyó ningún activo de scope.txt.</p>')
    chains_section = (f'<section class="panel cov-out" aria-label="Cadenas de hallazgos"><h2 class="panel-title">Cadenas de hallazgos</h2>{filter_form}{table_cut}{chain_table}</section>'
                      if found.order else "")
    at_least = "≥ " if led.bad else ""
    counts = "Hallazgos sin leer" if led.error else f"Hallazgos {at_least}{len(led.rows)} · En cadenas {at_least}{in_chains} · Refutados {at_least}{refuted}"
    head_left = f'<h1>Grafo</h1><p class="top-meta">{counts}</p>'
    head_right = f'<a class="button button-secondary" href="/w/{esc(name)}/mapa">Ver el mapa</a>'
    body = (f'{notices}'
            f'<details class="literal cov-help"><summary>Cómo se lee esta página</summary><p class="panel-hint cov-legend">{GRAPH_LEGEND}</p></details>'
            f'<section class="panel cov-out map-box" aria-label="Grafo">{figure}{cut}</section>'
            f'{chains_section}<section class="panel cov-out" aria-label="Activos"><h2 class="panel-title">Activos</h2>{assets_cut}{asset_table}</section>')
    return page(ctx, f"Grafo · {name}", [("Workspaces", "/"), (name, f"/w/{name}/"), ("Grafo", None)], body, workspace=name, nav="grafo", head=(head_left, head_right))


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
                 "vecinos dentro del alcance es una candidata a probar ahí; en una fila «fuera del alcance declarado» la celda vacía lo dice y no se prueba sin ampliar el alcance. "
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
    pill = ('<span class="state st-refuted">Probado y descartado</span>' if only_refuted
            else f'<span class="state {STATUS_CLASS.get(strongest, "st-other")}">{STATUS_LABEL.get(strongest, "otro estado")}</span>')

    def link(line: int) -> str:
        row = row_of[line]
        label = esc(clip(row.get("id"), 24)) if present(row.get("id")) else f"línea {line}"
        if not only_refuted:
            return f'<a href="/w/{esc(name)}/f/{line}">{label}</a>'
        return f'<a href="/w/{esc(name)}/f/{line}#evidencia">{label}</a>' + (' <span class="signal-warning">sin nota de refutación</span>' if _blank(row.get("refutation")) else "")

    if links <= 0:
        return f'<span class="mx-cell">{pill} ×{len(ranked)} · sin enlaces</span>'
    more = f" y {len(ranked) - links} más" if len(ranked) > links else ""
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

    notices = scope_notices(scope) + (f'<p class="notice" role="alert">{led.error}.</p>' if led.error else "")
    if led.bad:
        notices += f'<p class="notice" role="alert">Ledger con {len(led.bad)} línea(s) rota(s): la matriz usa sólo las válidas; «Hallazgos» las lista.</p>'
    if kb_names is None:
        notices += '<p class="notice" role="status">No se encontró kb/techniques/ junto al módulo (o no se pudo leer): ninguna técnica se pudo cruzar con la KB.</p>'
    elif not kb_names[1]:
        notices += f'<p class="notice" role="status">kb/techniques/ no se pudo leer entero (más de {KB_SCAN_MAX} entradas, o sin permiso): ninguna técnica se marca como ausente de la KB.</p>'
    if len(built.rows) < built.total_rows or built.shown_techniques < built.total_techniques:
        notices += (f'<p class="notice" role="status">La matriz muestra {len(built.rows)} de {built.total_rows} activos y {built.shown_techniques} de {built.total_techniques} técnicas; '
                    'salen primero las filas y columnas con hallazgos, las del estado más fuerte.')
        if built.hidden_in_rows:
            notices += f' {built.hidden_in_rows} hallazgos sólo están en filas no mostradas.'
        if built.hidden_in_columns:
            notices += f' {built.hidden_in_columns} hallazgos están en columnas no mostradas.'
        notices += f' <a href="/w/{esc(name)}/">Hallazgos</a> los lista.</p>'

    def heading(column: str) -> str:
        if column in (MATRIX_BAD_TECHNIQUE, MATRIX_NO_TECHNIQUE):
            return f'<th scope="col">{column}</th>'
        missing = kb_names is None or (kb_names[1] and column not in kb_names[0])
        return f'<th scope="col"><code>{esc(column)}</code>{" <span class=\"signal-warning\">no está en la KB</span>" if missing else ""}</th>'

    def cell_of(place: int, column: str) -> str:
        nonlocal links_left, linkless_cells
        lines = built.cells.get((place, column), ())
        links = min(MATRIX_CELL_LINKS, links_left, len(lines))
        links_left -= links
        linkless_cells += links < min(MATRIX_CELL_LINKS, len(lines))
        return matrix_cell(name, lines, row_of, rank_of, links)

    def line_of(place: int, label: str) -> str:
        ignored = guard_note(label) if label is not None and place < built.outside else ""
        shown = ("<em>" + MATRIX_NO_TARGET + "</em>" if label is None else matrix_label(label)) + (f'<span class="cov-target">{esc(ignored)}</span>' if ignored else "")
        outside_row = place >= built.outside
        empty = "fuera del alcance" if outside_row and outside == "fuera del alcance declarado" else "—"  # a row that may be inside an unread line is not «fuera del alcance»
        cells = "".join(f"<td>{cell_of(place, column) if (place, column) in built.cells else empty}</td>" for column in built.columns)
        return f'<tr><th scope="row">{shown}{f'<span class="cov-target">{outside}</span>' if outside_row else ""}</th>{cells}</tr>'

    if built.rows:
        table = (f'<table class="mx"><caption class="sr">Matriz por técnica de {esc(name)}</caption><thead><tr><th scope="col">Activo</th>'
                 f'{"".join(heading(column) for column in built.columns)}</tr></thead><tbody>{"".join(line_of(place, label) for place, label in enumerate(built.rows))}</tbody></table>')
        if linkless_cells:
            notices += (f'<p class="notice" role="status">La página tiene un tope de {MATRIX_LINKS_MAX} enlaces: {linkless_cells} celdas, las de las últimas filas, '
                        f'muestran el estado y la cuenta sin enlaces; «Hallazgos» los lista.</p>')
        figure = table
    else:
        figure = '<p class="empty-state">Sin hallazgos en el ledger.</p>' if not led.error else ""
    at_least = "≥ " if led.bad or scope.skipped else ""
    counts = ("Activos sin leer" if led.error or scope.unreadable
              else f"Activos {at_least}{built.total_rows if led.rows else len(scope_assets(scope.text))} · Técnicas {at_least}{built.total_techniques} · Celdas con hallazgos {at_least}{built.total_cells} · Probadas y descartadas {at_least}{built.refuted_cells}")
    head_left = f'<h1>Matriz</h1><p class="top-meta">{counts}</p>'
    body = (f'{notices}'
            f'<details class="literal cov-help"><summary>Cómo se lee esta página</summary><p class="panel-hint cov-legend">{MATRIX_LEGEND}</p></details>'
            f'<section class="panel cov-out map-box" aria-label="Matriz">{figure}</section>')
    return page(ctx, f"Matriz · {name}", [("Workspaces", "/"), (name, f"/w/{name}/"), ("Matriz", None)], body, workspace=name, nav="matriz", head=(head_left, ""))
