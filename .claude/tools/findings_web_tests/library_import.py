"""Library import, refusal and batch persistence."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
from pathlib import Path
from unittest import mock

from findings import Refusal
from findings_web_pkg.core import LIBRARY_IMPORT_MAX_BODY, body_limit, ticket


def selftest_library_import(ok, _tmp: Path) -> None:
    from findings_fixtures import SELFTEST_SYSREPTOR as template
    from findings_pkg.sysreptor_import import IMPORT_MAX_BYTES, parse_sysreptor, template_translations

    def rejects(fn, value):
        try:
            fn(value)
        except ValueError:
            return True
        return False

    raw = json.dumps(template, ensure_ascii=False).encode()
    tr = template["translations"][0]
    fields = {k: tr["data"][k] for k in ("title", "impact", "recommendation", "references")}
    batch = parse_sysreptor(b"[" + raw + b",null]")
    ok("REQ-RPT-111", len(batch) == 2 and rejects(template_translations, batch[1])
       and template_translations(batch[0]) == template_translations(parse_sysreptor(raw)[0]) == [(True, fields)],
       "objeto y lista conservan los campos aprobados y permiten contar el lote antes de revisar cada plantilla")
    extra = {**tr, "data": {**tr["data"], "summary": "pendiente", "extra": {"dato": 1}}}
    ok("REQ-RPT-111", template_translations({"translations": [extra, dict(tr, is_main=False)]}) == [(True, fields), (False, fields)],
       "se ignoran metadatos y campos pendientes o desconocidos sin elegir ni renombrar traducciones")
    for bad in (b'{"x":"\xff"}', b'{"x":1,"x":2}', b'{"x":{"a":1,"\\u0061":2}}', b'{"x":NaN}',
                b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":1e400}', b'{}{}', b'null', b'1', b'true', b'"x"'):
        ok("REQ-RPT-111", rejects(parse_sysreptor, bad), f"JSON o raíz inválida: {bad!r}")
    nested = b"[" * 64 + b"]" * 64
    ok("REQ-RPT-111", len(parse_sysreptor(nested)) == 1 and rejects(parse_sysreptor, b"[" + nested + b"]"),
       "el límite de 64 niveles se aplica antes de examinar las plantillas")
    full = raw.ljust(IMPORT_MAX_BYTES)
    deep = b"[" * (IMPORT_MAX_BYTES // 2) + b"]" * (IMPORT_MAX_BYTES // 2)
    ok("REQ-RPT-111", IMPORT_MAX_BYTES == 4 * 2**20 and rejects(parse_sysreptor, full + b" ")
       and rejects(parse_sysreptor, deep) and parse_sysreptor(full) == [template],
       "se rechazan el exceso de bytes y el anidamiento extremo y se sigue leyendo un archivo justo al tope")
    for bad in ({}, {"translations": {}}, {"translations": [None]}, {"translations": [{"data": {}}]},
                {"translations": [dict(tr, is_main=1)]}, {"translations": [dict(tr, is_main="true")]},
                {"translations": [dict(tr, data=[])]}):
        ok("REQ-RPT-111", rejects(template_translations, bad), f"estructura inválida: {bad!r}")
    for key, value in (("title", None), ("impact", 1), ("recommendation", {}), ("references", "x"), ("references", [False])):
        bad = {"translations": [dict(tr, data={**fields, key: value})]}
        ok("REQ-RPT-111", rejects(template_translations, bad), f"{key} exige su tipo exacto, sin conversión")
    selftest_library_import_batch(ok)


def selftest_library_import_batch(ok) -> None:
    """065b B1/B2: count, validation, guard and the single batch write. Synthetic workspaces and a private
    library only: nothing here reads the operator's real one, and no route is involved (that is B3)."""
    import inspect, re, tempfile
    from findings_pkg import library, sysreptor_import
    from findings_web_pkg import library_guard, library_import

    R = sysreptor_import
    box = tempfile.TemporaryDirectory(prefix="b65-")
    tmp = Path(box.name).resolve()
    lib, full = tmp / "cfg", tmp / "full"
    shelf_dir = [lib]
    repo = tmp / "repo"
    (repo / "engagements" / "importws").mkdir(parents=True)
    (repo / "engagements" / "importws" / "scope.txt").write_text("192.0.2.77\n", encoding="utf-8")

    def tpl(title="Hallazgo sintético", **data):
        payload = {"title": title, "impact": "Impacto de prueba", "recommendation": "Revisar la configuración",
                   "references": ["https://example.org/"]} | data
        return {"tags": ["synthetic"], "translations": [{"language": "es-ES", "is_main": True, "status": "finished",
                                                          "data": payload}]}

    def raw(*templates):
        return json.dumps(list(templates), ensure_ascii=False).encode("utf-8")

    def refused(call):
        try:
            call()
        except Refusal as refusal:  # ImportRefusal and the raw storage kinds of 065a
            return refusal
        return None

    def shelf():
        folder = shelf_dir[0] / Path(*library.LIBRARY_DIR)
        if not folder.exists():
            return ("ausente",)
        return tuple(sorted((item.name, hashlib.sha256(item.read_bytes()).hexdigest()) for item in folder.iterdir()))

    def names():
        return {name for name, _digest in shelf() if not name.startswith(".")}

    def in_shelf(title):
        rows, _notices = library.load_library(shelf_dir[0])
        return next((row for row in rows if row["title"] == title), None)

    def at(root, call):
        with mock.patch.object(library, "_root", return_value=root):
            return call()

    def imported(*templates, workspace=None):
        return library_import.import_sysreptor(repo, raw(*templates), workspace)

    def fill(root, total):
        at(root, lambda: library.save_library_many([{"title": f"Llena {n}"} for n in range(total)]))

    # The whole lot goes through 065a's one batch writer, and no guard scan is open while its lock is held.
    order = []
    real_scan, real_replace = R._scan_reason, library.replace_file

    def traced_scan(values, scan, notices=None):
        order.append("guardia")
        return real_scan(values, scan, notices)

    def traced_replace(fd, *args, **kwargs):
        order.append("escritura")
        return real_replace(fd, *args, **kwargs)

    with mock.patch.object(library, "_root", return_value=lib), \
         mock.patch.object(R, "_scan_reason", side_effect=traced_scan), \
         mock.patch.object(library, "replace_file", side_effect=traced_replace):
        count = imported(tpl("Uno"), tpl("Dos"), tpl("Tres"))
    ok("REQ-RPT-111", count.count == 3 and order == ["guardia"] * 3 + ["escritura"] * 3
       and len({row["id"] for row in library.load_library(lib)[0]}) == 3,
       "la guardia corre por completo antes de la primera escritura y el lote se escribe bajo un solo lock")

    rows, notices = library.load_library(lib)
    ok("REQ-RPT-111", notices == [] and count.count == 3
       and all(set(row) - {"id", "_expect"} == {"title", "impact", "remediation", "references"} for row in rows)
       and {row["impact"] for row in rows} == {"Impacto de prueba"}
       and {row["remediation"] for row in rows} == {"Revisar la configuración"}
       and {tuple(row["references"]) for row in rows} == {("https://example.org/",)}
       and not (repo / ".gekko-state").exists() and not (repo / "engagements" / "importws").joinpath("findings.jsonl").exists(),
       "las equivalencias aprobadas landing en la lista cerrada y el import no escribe ledger ni rastro")

    at(lib, lambda: imported(tpl("Pendiente", description="baja", summary="alto", cve="CVE-2026-0001",
                                 cvss_vector="CVSS:4.0/AV:N", cwe="CWE-89", severity="critical", extra={"dato": 1})))
    row = in_shelf("Pendiente")
    ok("REQ-RPT-111", set(row) - {"id", "_expect"} == {"title", "impact", "remediation", "references"},
       "summary, description, CVSS, CWE, CVE, severity y claves desconocidas se ignoran, nunca se mapean")

    # AC7: the closed motives, one guard read per request, no write, no piece of the matched data.
    library_rows, _notices = library.load_library(lib)
    taken = library_rows[0]["title"]
    bad_rows = [tpl(title=""),
                {"translations": [{"is_main": True, "data": {"title": "Dos principales"}},
                                  {"is_main": True, "data": {"title": "Dos principales"}}]},
                {"translations": [{"is_main": False, "data": {"title": "Sin principal"}}]},
                {"translations": [{"is_main": 1, "data": {"title": "main entero"}}]},
                {"translations": [{"is_main": "true", "data": {"title": "main texto"}}]},
                "una cadena", {"translations": []}, {"data": {"title": "sin traducciones"}},
                tpl("Referencias malas", references="https://example.org"),
                tpl("Referencias con número", references=[7]),
                tpl("Repetida en el archivo"), tpl("Repetida en el archivo"),
                tpl(taken),
                tpl("Con dirección", impact="el servidor 192.0.2.77 quedó expuesto"),
                tpl("Con correo", impact="avisar a persona@clienteficticio.local"),
                tpl("Con carácter de control", impact="texto \u202e oculto"),
                tpl("Campo vacío", impact="   ")]
    many = [tpl(title="") for _n in range(5)]
    with mock.patch.object(library, "_root", return_value=lib), \
         mock.patch.object(library, "replace_file", side_effect=AssertionError("escribió")), \
         mock.patch.object(library_guard, "load_guard", wraps=library_guard.load_guard) as loads:
        before = shelf()
        failure = refused(lambda: imported(*bad_rows, *many))
    shown, total = failure.rows, failure.total
    expected = {1: R.REASON_NO_TITLE, 2: R.REASON_MANY_MAIN, 3: R.REASON_NO_MAIN, 4: R.REASON_NO_TEMPLATE,
                5: R.REASON_NO_TEMPLATE, 6: R.REASON_NO_TEMPLATE, 7: R.REASON_NO_MAIN, 8: R.REASON_NO_TEMPLATE,
                9: R.REASON_NO_TEMPLATE, 10: R.REASON_NO_TEMPLATE, 12: R.REASON_DUPLICATE, 13: R.REASON_EXISTS,
                14: "dirección IPv4", 15: "correo", 16: R.REASON_CONTROL, 17: R.REASON_FIELD}
    expected.update({index: R.REASON_NO_TITLE for index in range(18, 23)})
    motives = {row.reason for row in shown}
    ok("REQ-RPT-111", failure.kind == "invalid_rows" and failure.total == 21 and len(shown) == 20
       == R.IMPORT_ERRORS_SHOWN and [row.index for row in shown] == [n for n in range(1, 23) if n != 11][:20]
       and shelf() == before and not (repo / ".gekko-state").exists(),
       "21 plantillas malas: avisa el total, muestra 20 con su número y no escribe nada")
    ok("REQ-RPT-111", all(row.reason == expected[row.index] for row in shown)
       and motives <= R.REASONS | {"dirección IPv4", "correo"},
       f"cada motivo sale de la lista cerrada o de una clase de la guardia: {sorted(motives - R.REASONS)}")
    ok("REQ-RPT-111", len(loads.call_args_list) == 1 and loads.call_args.args == (repo,)
       and loads.call_args.kwargs == {"current_workspace": None},
       "los alcances y los términos se leen una sola vez por petición")
    ok("REQ-RPT-111", all("192.0.2.77" not in row.title + row.reason
                          and "clienteficticio" not in row.title + row.reason for row in shown)
       and all(row.title == "" for row in shown if row.reason == R.REASON_NO_TITLE)
       and next(row.title for row in shown if row.reason == R.REASON_EXISTS) == taken
       and all(len(row.title) <= R.IMPORT_TITLE_CLIP for row in shown)
       and len(next(row.title for row in shown if row.reason == R.REASON_DUPLICATE)) == len("Repetida en el archivo"),
       "el motivo de guardia dice la clase sin el trozo y el título sale recortado a 40 caracteres")
    ok("REQ-RPT-111", R.REASON_NO_TEMPLATE in shown[5].reason and R.REASON_NO_MAIN in shown[6].reason,
       "una raíz que no es plantilla y una traducción vacía tienen su propio motivo")

    with mock.patch.object(library, "_root", return_value=lib), \
         mock.patch.object(library, "replace_file", side_effect=AssertionError("escribió")):
        before = shelf()
        big = refused(lambda: imported(tpl("Enorme", impact="á" * 70_000)))
        repeated = refused(lambda: imported(tpl("Par"), "s", tpl("Par")))
        existing = refused(lambda: imported(tpl(taken)))
    ok("REQ-RPT-111", big.kind == "invalid_rows" and big.rows[0].reason == R.REASON_SIZE
       and len(big.rows[0].title) == len("Enorme") and shelf() == before,
       "una entrada que pasa del tope de la entrada se rechaza con su motivo, sin escribir")
    ok("REQ-RPT-111", repeated.rows == (R.RowFailure(2, "", R.REASON_NO_TEMPLATE), R.RowFailure(3, "Par", R.REASON_DUPLICATE))
       and repeated.total == 2 and shelf() == before
       and existing.rows == (R.RowFailure(1, taken, R.REASON_EXISTS),) and shelf() == before,
       "el título repetido dentro del archivo y el que ya está en la biblioteca se resuelven antes del lock")

    # 65-8: a handled write failure lands on 065a's rollback under its own lock; the import writes nothing itself.
    calls = []
    with mock.patch.object(library, "_root", return_value=lib):
        before = shelf()

        def fail_third(fd, *args, **kwargs):
            calls.append(fd)
            if len(calls) == 3:
                raise OSError("escritura forzada a fallar")
            return real_replace(fd, *args, **kwargs)

        with mock.patch.object(library, "replace_file", side_effect=fail_third):
            half = refused(lambda: imported(tpl("Lote A"), tpl("Lote B"), tpl("Lote C"), tpl("Lote D")))
    ok("REQ-RPT-111", half.kind == "write_failed" and half.remaining is None and half.rows == ()
       and shelf() == before and len(calls) == 3,
       "una escritura que falla a mitad revierte el lote y queda el todo-o-nada sin restos")

    # The rollback itself failing: 065a says how many entries stayed, and that count must reach the caller as a number.
    written = []

    def break_the_rollback(fd, name, data, *args, **kwargs):
        if len(written) == 2:  # the third write fails, and the first entry no longer matches what we wrote
            with os.fdopen(os.open(written[0], os.O_WRONLY | os.O_TRUNC, dir_fd=fd), "wb") as handle:
                handle.write(b'{"title":"mutada por fuera"}\n')
            raise OSError("escritura forzada a fallar")
        result = real_replace(fd, name, data, *args, **kwargs)
        written.append(name)
        return result

    with mock.patch.object(library, "_root", return_value=lib):
        before = shelf()
        with mock.patch.object(library, "replace_file", side_effect=break_the_rollback):
            partial = refused(lambda: imported(tpl("Ru A"), tpl("Ru B"), tpl("Ru C"), tpl("Ru D")))
        residual = sorted(name for name, _digest in shelf() if name not in {name for name, _digest in before})
    ok("REQ-RPT-111", partial.kind == "rollback_incomplete" and partial.remaining == 1 and len(residual) == 1
       and residual[0].endswith(".json") and str(partial) == "" and half.remaining is None
       and library_import._ROLLBACK_RESIDUAL.fullmatch("No se pudo revertir el lote; quedan 1 entradas del lote.")
       and library_import._ROLLBACK_RESIDUAL.fullmatch("quedan 2 entradas del lote.") is None,
       "un rollback que no termina informa el conteo real, anclado en el texto congelado de 065a")

    # The rechecks under the lock answer with their closed kinds and write nothing.
    with mock.patch.object(library, "_root", return_value=lib), \
         mock.patch.object(library, "load_library", return_value=([], [])), \
         mock.patch.object(library, "replace_file", wraps=library.replace_file) as writes:
        before = shelf()
        raced = refused(lambda: imported(tpl(taken)))
    raced_writes = writes.call_count
    ok("REQ-RPT-111", raced.kind == "duplicate_title" and raced.rows == () and shelf() == before
       and raced_writes == 1,
       "un título escrito por otro proceso durante la petición se rechaza bajo el lock, sin escribir")

    fill(full, library.LIBRARY_MAX)
    shelf_dir[0] = full
    with mock.patch.object(library, "_root", return_value=full), \
         mock.patch.object(library, "load_library", return_value=([], [])), \
         mock.patch.object(library, "replace_file", wraps=library.replace_file) as quota_writes:
        before = shelf()
        quota = refused(lambda: imported(*(tpl(f"Cupo final {n}") for n in range(5))))
    ok("REQ-RPT-111", quota.kind == "library_full" and quota.rows == () and quota_writes.call_count == 1
       and shelf() == before,
       "la cuenta final bajo el lock rechaza el lote aunque la cuenta previa prometiera cupo")

    with mock.patch.object(library, "_root", return_value=full), \
         mock.patch.object(library, "replace_file", side_effect=AssertionError("escribió")):
        before = shelf()
        over = [refused(lambda: imported(tpl("Una más"))),
                refused(lambda: imported("s", {"x": 1}, tpl(title=""), tpl("Otra")))]
        capacity = at(full, lambda: library_import.free_capacity(*library.load_library()))
    ok("REQ-RPT-111", library.LIBRARY_MAX == 500 and capacity == 0 and len(names()) == 500
       and [refusal.kind for refusal in over] == ["capacity", "capacity"]
       and all(refusal.rows == () and refusal.total == 0 and str(refusal) == R.REASON_CAPACITY for refusal in over)
       and shelf() == before,
       "un cupo libre cero rechaza el lote sin validar ninguna plantilla y sin tocar la biblioteca")

    fill(tmp / "cupo", library.LIBRARY_MAX - 1)
    shelf_dir[0] = tmp / "cupo"
    with mock.patch.object(library, "_root", return_value=tmp / "cupo"):
        planted_file = tmp / "cupo" / Path(*library.LIBRARY_DIR) / ("f" * 16 + ".json")
        planted_file.write_bytes(b'{"title": "plantada"')
        capacity = at(tmp / "cupo", lambda: library_import.free_capacity(*library.load_library()))
        edge = [refused(lambda: imported(*(tpl(f"Lote {n}") for n in range(capacity + 1)))),
                refused(lambda: imported("s", *(tpl(title="") for _n in range(3))))]
        planted_file.unlink()
        fits = imported(tpl("Cabe"))
        planted = shelf()
    ok("REQ-RPT-111", capacity == 0 and edge[0].kind == "capacity" and edge[0].rows == ()
       and edge[1].kind == "capacity" and fits.count == 1 and in_shelf("Cabe") is not None
       and len([name for name, _digest in planted if name.endswith(".json")]) == library.LIBRARY_MAX,
       "una plantación inválida ocupa su cupo: la cuenta la incluye, el lote se rechaza sin validar y entra el que cabe")

    with mock.patch.object(library, "_REPO", repo), \
         mock.patch.object(library, "_root", return_value=repo), \
         mock.patch.object(library, "replace_file", side_effect=AssertionError("escribió")):
        inside = refused(lambda: imported(tpl("Biblioteca en el repo")))
    ok("REQ-RPT-111", inside.kind == "library_in_repo" and inside.rows == ()
       and not (repo / "gekko").exists(),
       "una biblioteca dentro del repositorio se rechaza con su clase, sin crear la carpeta")

    (tmp / "enlazada" / "gekko").mkdir(parents=True)
    (tmp / "fuera").mkdir()
    (tmp / "enlazada" / "gekko" / "hallazgos").symlink_to(tmp / "fuera", target_is_directory=True)
    with mock.patch.object(library, "_root", return_value=tmp / "enlazada"):
        linked = refused(lambda: imported(tpl("Enlace")))
    ok("REQ-RPT-111", isinstance(linked, Refusal) and linked.kind == "library_unreadable"
       and isinstance(linked, R.ImportRefusal) and str(linked) == "" and str(linked) not in R.REASONS
       and linked.kind in library_import.STATUS_409
       and (tmp / "enlazada" / "gekko" / "hallazgos").is_symlink()
       and list((tmp / "fuera").iterdir()) == [],
       "una biblioteca que no se puede leer sin seguir un enlace da su estado 409 y su texto con la ruta no sale")

    # B1-2: the writer is the size authority. `plan_row` measures the same bytes before the lock, so a lot
    # that only the writer finds oversized comes back as 065a's `invalid_library`; the import must answer it
    # with 065a's own status for that kind (422, as `post_entry` does) and a closed motive, never an open kind.
    shelf_dir[0] = lib  # the cases below read the library the writer is pointing at
    real_prepare = library._prepare_batch
    with mock.patch.object(library, "_root", return_value=lib), \
         mock.patch.object(library, "replace_file", side_effect=AssertionError("escribió")):
        before = shelf()

        def writer_says_too_big(entries):
            with mock.patch.object(library, "LIBRARY_ENTRY_MAX", 4096):  # the cap as the writer sees it under the lock
                return real_prepare(entries)

        with mock.patch.object(library, "_prepare_batch", side_effect=writer_says_too_big):
            over_cap = refused(lambda: imported(tpl("Al borde", impact="í" * 6_000)))

        def writer_rejects_the_batch(entries):
            raise Refusal("invalid_library", "el lote de biblioteca no es válido")

        with mock.patch.object(library, "_prepare_batch", side_effect=writer_rejects_the_batch):
            bad_batch = refused(lambda: imported(tpl("Lote raro")))
    ok("REQ-RPT-111", over_cap.kind == "lot_refused" and over_cap.rows == () and over_cap.total == 0
       and str(over_cap) == R.REASON_SIZE and over_cap.kind in library_import.STATUS_422 and shelf() == before,
       "la entrada que el writer encuentra sobre el tope bajo el lock da 422 con el motivo cerrado, sin índice inventado")
    ok("REQ-RPT-111", bad_batch.kind == "lot_refused" and str(bad_batch) == R.REASON_FIELD and shelf() == before,
       "un lote que el writer rechaza por forma sale con el motivo de campo, no con el texto interno de 065a")

    escaped = [(Refusal("invalid_library", "la entrada supera el tamaño máximo"), "lot_refused", R.REASON_SIZE),
               (Refusal("invalid_library", "el lote de biblioteca no es válido"), "lot_refused", R.REASON_FIELD),
               (Refusal("invalid_library", "identificador o huella no válidos"), "lot_refused", R.REASON_FIELD),
               (Refusal("stale", "la entrada de biblioteca ya existe"), "write_failed", ""),
               (Refusal("library_full", "cupo"), "library_full", ""),
               (Refusal("duplicate_title", "títulos"), "duplicate_title", ""),
               (Refusal("not_regular", "ruta/absoluta/no/regular"), "not_regular", ""),
               (Refusal("library_in_repo", "La biblioteca quedaría dentro del repositorio."), "library_in_repo",
                "La biblioteca quedaría dentro del repositorio."),
               (Refusal("too_large", "ruta/absoluta/pasada de tope"), "too_large", ""),
               (Refusal("algo_no_visto", "otro"), "write_failed", "")]
    answers = [(library_import._mapped(refusal).kind, str(library_import._mapped(refusal)))
               for refusal, _kind, _text in escaped]
    ok("REQ-RPT-111", answers == [(kind, text) for _r, kind, text in escaped]
       and all(kind in library_import.STATUS_422 | library_import.STATUS_409 for kind, _text in answers)
       and library_import.OPERATOR_TEXT == frozenset({"library_in_repo"})
       and all("ruta/absoluta" not in text for _kind, text in answers)
       and library_import._mapped(Refusal("library_rollback",
                                          "No se pudo revertir el lote; quedan 3 entradas del lote.")).remaining == 3,
       "ningún rechazo del writer escapa sin estado: el del writer da 422 con motivo cerrado, el texto con ruta no sale")

    def entry_bytes(title, impact):  # the writer's own serialization of the same fields the fixture sends
        values = library.validate_entry({"title": title, "impact": impact, "remediation": "Revisar la configuración",
                                         "references": ["https://example.org/"]})
        return len((json.dumps(values, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8"))

    threes, ones = divmod(library.LIBRARY_ENTRY_MAX - entry_bytes("Justo al tope", "x"), 2)  # «ó» son 2 bytes UTF-8
    edge = "x" + "ó" * threes + "x" * ones
    over_threes, over_ones = divmod(library.LIBRARY_ENTRY_MAX - entry_bytes("Un byte más", "x"), 2)
    over_edge = "x" + "ó" * over_threes + "x" * over_ones
    with mock.patch.object(library, "_root", return_value=lib):
        exact = entry_bytes("Justo al tope", edge)
        at_limit = imported(tpl("Justo al tope", impact=edge))
        over_one = refused(lambda: imported(tpl("Un byte más", impact=over_edge + "y")))
    ok("REQ-RPT-111", exact == library.LIBRARY_ENTRY_MAX and entry_bytes("Un byte más", over_edge) == library.LIBRARY_ENTRY_MAX
       and at_limit.count == 1 and in_shelf("Justo al tope") is not None
       and over_one.kind == "invalid_rows" and over_one.rows[0].reason == R.REASON_SIZE
       and in_shelf("Un byte más") is None,
       "la entrada que mide exactamente el tope entra y la que lo pasa por un byte se rechaza: el corte es estricto")

    unreadable = [(library_import._unreadable(error).kind, str(library_import._unreadable(error)))
                  for error in (Refusal("not_regular", "ruta/absoluta/enlazada"), OSError("lee"))]
    ok("REQ-RPT-111", unreadable == [("library_unreadable", "")] * 2
       and all(kind in library_import.STATUS_409 for kind, _text in unreadable),
       "la lectura fallida de la biblioteca tiene su estado 409 y no lleva la ruta del storage")

    ok("REQ-RPT-111", issubclass(R.ImportRefusal, Refusal) and issubclass(Refusal, SystemExit)
       and library_import.STATUS_422 == frozenset({"invalid_file", "capacity", "invalid_rows", "library_full",
                                                   "duplicate_title", "lot_refused"})
       and library_import.STATUS_409 == frozenset({"write_failed", "rollback_incomplete", "not_regular",
                                                   "library_in_repo", "too_large", "library_unreadable"}),
       "el rechazo es un SystemExit nombrado y su tabla de estados está cerrada (422 incluye la del writer)")
    swallowed, escaped = [], None
    with mock.patch.object(library, "_root", return_value=lib):
        try:
            library_import.import_sysreptor(repo, b'{"x": 1, "x": 2}')
        except Exception as error:  # noqa: BLE001 - the point of the case: this branch must stay empty
            swallowed.append(error)
        except SystemExit as escape:
            escaped = escape
    ok("REQ-RPT-111", swallowed == [] and isinstance(escaped, R.ImportRefusal)
       and escaped.kind == "invalid_file" and str(escaped) == R.REASON_FILE,
       "un except Exception no traga el rechazo: sube como SystemExit con su clase y su motivo")

    arguments = list(inspect.signature(library_import.import_sysreptor).parameters)
    ok("REQ-RPT-111", arguments == ["root", "raw", "workspace"]
       and all("plantillas_exportadas.json" not in repr(refusal) for refusal in (half, partial, over[0], failure, big))
       and not any(name.startswith("plantillas") for name in names()),
       "el nombre del archivo subido no entra por la API, no sale en el rechazo y no queda en el disco")

    # P5: the notices of the request ride on the import. They are 065a's own strings — the library load's and
    # the common guard's — never invented here, in order, without repeats, and they never carry the matched
    # piece, a title, a path or the name of a workspace. The guard is loaded exactly once per request.
    shelf_dir[0] = lib
    planted_notice = "e" * 16
    with mock.patch.object(library, "_root", return_value=lib):
        (lib / Path(*library.LIBRARY_DIR) / f"{planted_notice}.json").write_bytes(b'{"title": "plantada"')
    terms = repo / "engagements" / "importws" / "terminos.txt"
    if terms.is_symlink() or terms.exists():
        terms.unlink()
    terms.symlink_to(tmp / "terminos-enlazado")  # unreadable without following: the guard warns TERMS_OMITTED
    load_note = f"{planted_notice}: entrada no válida"
    one_guard = lambda: mock.patch.object(library_guard, "load_guard", wraps=library_guard.load_guard)
    with mock.patch.object(library, "_root", return_value=lib), one_guard() as loads_ok:
        notices_ok = imported(tpl("Avisos A"), tpl("Avisos B"))
    with mock.patch.object(library, "_root", return_value=lib), one_guard() as loads_rows:
        notices_rows = refused(lambda: imported(tpl("Con dirección", impact="el servidor 192.0.2.77 quedó expuesto")))
    with mock.patch.object(library, "_root", return_value=lib), one_guard() as loads_cap:
        notices_cap = refused(lambda: imported(*(tpl(f"Sin cupo {n}") for n in range(library.LIBRARY_MAX + 100))))
    with mock.patch.object(library, "_root", return_value=lib), one_guard() as loads_lot, \
         mock.patch.object(library, "_prepare_batch",
                           side_effect=lambda entries: (_ for _ in ()).throw(
                               Refusal("invalid_library", "la entrada supera el tamaño máximo"))):
        notices_lot = refused(lambda: imported(tpl("Lote rechazado", impact="í" * 200)))
    notices_file = refused(lambda: library_import.import_sysreptor(repo, b'{"x":1,"x":2}'))
    all_notices = [notices_ok.notices, notices_rows.notices, notices_cap.notices, notices_lot.notices,
                   notices_file.notices]
    ok("REQ-RPT-111", isinstance(notices_ok, library_import.ImportReport) and notices_ok.count == 2
       and load_note in notices_ok.notices and library_guard.TERMS_OMITTED in notices_ok.notices
       and list(notices_ok.notices).index(load_note) < list(notices_ok.notices).index(library_guard.TERMS_OMITTED)
       and sum(note == library_guard.TERMS_OMITTED for note in notices_ok.notices) == 1,
       "el import válido devuelve su recuento y los avisos de 065a: los de la biblioteca antes que los del guardia")
    ok("REQ-RPT-111", len(loads_ok.call_args_list) == 1 and len(loads_rows.call_args_list) == 1
       and len(loads_lot.call_args_list) == 1 and len(loads_cap.call_args_list) == 0
       and all(call.kwargs == {"current_workspace": None} for call in loads_ok.call_args_list),
       "la guardia se carga una sola vez por petición y nada se carga cuando el cupo respondió antes")
    ok("REQ-RPT-111", notices_rows.kind == "invalid_rows" and load_note in notices_rows.notices
       and library_guard.TERMS_OMITTED in notices_rows.notices
       and notices_lot.kind == "lot_refused" and str(notices_lot) == R.REASON_SIZE
       and load_note in notices_lot.notices and library_guard.TERMS_OMITTED in notices_lot.notices,
       "los rechazos que corrieron la guardia se llevan sus avisos puestos, sin inventar texto")
    ok("REQ-RPT-111", notices_cap.kind == "capacity" and load_note in notices_cap.notices
       and library_guard.TERMS_OMITTED not in notices_cap.notices and notices_file.notices == ()
       and R.ImportRefusal("invalid_file").notices == (),
       "el cupo se lleva sólo los avisos que ya tenía y un JSON roto no tiene ninguno")
    ok("REQ-RPT-111", all(len(tuple(dict.fromkeys(notes))) == len(notes) for notes in all_notices)
       and all("192.0.2.77" not in note and "importws" not in note and str(tmp) not in note
           for notes in all_notices for note in notes)
       and all(re.fullmatch(r"[0-9a-f]{16}: entrada no válida|" + re.escape(library_guard.TERMS_OMITTED), note)
               for notes in all_notices for note in notes),
       "ningún aviso lleva el trozo que coincidió, el workspace ni la ruta: son los textos de 065a, sin repetirse")
    with mock.patch.object(library, "_root", return_value=lib):
        (lib / Path(*library.LIBRARY_DIR) / f"{planted_notice}.json").unlink()
    if terms.is_symlink() or terms.exists():
        terms.unlink()
    terms.write_text("Término sintético" + chr(10), encoding="utf-8")

    ledger = repo / "engagements" / "importws" / "findings.jsonl"
    ledger.write_bytes(b'{"id":"F-1","title":"sint\xc3\xa9tico","status":"hypothesis"}\n')
    ledger_before = ledger.read_bytes()
    shelf_dir[0] = lib
    with mock.patch.object(library, "_root", return_value=lib):
        imported(tpl("Sin tocar el ledger"))
    ok("REQ-RPT-111", ledger.read_bytes() == ledger_before and not (repo / ".gekko-state").exists(),
       "importar deja el ledger byte a byte y no agrega líneas al rastro de retención")

    box.cleanup()


def check_library_uploads(ok, ctx, workspace, request, global_page, ws_page) -> None:
    from findings_pkg import library
    from findings_web_pkg import library_guard, library_import

    root = ctx.root

    def multipart(*files, fields=(), content=b'{"translations":[]}'):
        boundary = "B3SYNTHETIC"
        parts = []
        for name, value in fields:
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'.encode() + value.encode() + b"\r\n")
        for filename, payload in files:
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="archivo"; filename="{filename}"\r\nContent-Type: application/json\r\n\r\n'.encode() + payload + b"\r\n")
        return b"".join(parts) + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"

    ok("REQ-RPT-111", body_limit("/biblioteca/importar", "multipart/form-data; boundary=x") == LIBRARY_IMPORT_MAX_BODY
       and body_limit("/w/ws/biblioteca/importar", "multipart/form-data; boundary=x") == LIBRARY_IMPORT_MAX_BODY,
       "global and workspace import routes use the bounded multipart body limit")
    capped = request("POST", "/biblioteca/importar", extra={"Content-Type": "multipart/form-data; boundary=x"},
                     c=dataclasses.replace(ctx, too_long=True))
    ok("REQ-RPT-111", capped[0] == 413,
       "a multipart request beyond the total HTTP body cap gets 413 before parsing")
    import_form = re.search(r'<form method="post" action="/biblioteca/importar" enctype="multipart/form-data">.*?</form>', global_page[2], re.S)
    ws_import_form = re.search(r'<form method="post" action="/w/ws/biblioteca/importar" enctype="multipart/form-data">.*?</form>', ws_page[2], re.S)
    ok("REQ-RPT-111", import_form is not None and import_form.group(0).count("reptor template --export json") == 1
       and 'accept=".json,application/json"' in import_form.group(0)
       and 'name="ficha"' in import_form.group(0) and ws_import_form is not None,
       "global and workspace forms have the same single-file help, ticket and prefixed action")
    from findings_web_pkg.core import IMPORT_ONE_FILE_NOTICE
    template_empty_body, template_empty_type = multipart(fields=(
        ("nombre", "b3-vacio"), ("ficha", ticket(ctx, "plantilla-importar", "ninguno"))))
    template_empty = request("POST", "/plantillas/importar", extra={"Content-Type": template_empty_type}, body=template_empty_body)
    ok("REQ-RPT-111", template_empty[0] == 422 and IMPORT_ONE_FILE_NOTICE in template_empty[2],
       "the 063b template importer reuses the same one-file message")
    with mock.patch.object(library, "load_library", return_value=([{"id": f"{n:016x}", "title": f"Cap {n}"}
                                                                    for n in range(library.LIBRARY_MAX)], [])):
        full_page = request("GET", "/biblioteca")
    full_form = re.search(r'<form method="post" action="/biblioteca/importar" enctype="multipart/form-data">.*?</form>', full_page[2], re.S)
    ok("REQ-RPT-111", full_page[0] == 200 and full_form is not None
       and re.search(r'<button type="submit" disabled class="button" aria-disabled="true">Importar</button>', full_form.group(0)) is not None
       and f"La biblioteca llegó al máximo de {library.LIBRARY_MAX} entradas." in full_page[2],
       "a full library shows its existing notice and disables the import control")
    valid_raw = '{"translations":[{"is_main":true,"data":{"title":"B3 HTTP sintético","impact":"Impacto sintético","recommendation":"Revisar configuración","references":["https://example.invalid/advisory"]}}]}'.encode()
    valid_body, valid_type = multipart(("filename-must-not-escape.json", valid_raw),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    before_ledger = (workspace / "findings.jsonl").read_bytes()
    imported = request("POST", "/biblioteca/importar", extra={"Content-Type": valid_type}, body=valid_body)
    location = imported[1].get("location", "")
    ok("REQ-RPT-111", imported[0] == 303 and location == "/biblioteca?importadas=1"
       and "filename-must-not-escape" not in imported[2]
       and (workspace / "findings.jsonl").read_bytes() == before_ledger,
       "global HTTP import redirects with the written count, hides the filename and leaves the ledger unchanged")
    imported_page = request("GET", "/biblioteca", "importadas=1")
    ok("REQ-RPT-111", imported_page[0] == 200 and "Se importaron 1 entradas." in imported_page[2]
       and "B3 HTTP sintético" in imported_page[2],
       "the import count is rendered once on the destination list")
    empty_list_body, empty_list_type = multipart(("empty.json", b"[]"),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    empty_list_import = request("POST", "/biblioteca/importar", extra={"Content-Type": empty_list_type}, body=empty_list_body)
    empty_list_page = request("GET", "/biblioteca", "importadas=0")
    ok("REQ-RPT-111", empty_list_import[0] == 303
       and empty_list_import[1].get("location") == "/biblioteca?importadas=0"
       and empty_list_page[0] == 200 and "Se importaron 0 entradas." in empty_list_page[2],
       "an empty JSON array completes successfully with a bounded zero count")
    bad_id = "c" * 16
    library_dir = library._root(None).joinpath(*library.LIBRARY_DIR)
    library_dir.mkdir(parents=True, exist_ok=True)
    (library_dir / f"{bad_id}.json").write_bytes(b"not valid library JSON")
    load_note = f"{bad_id}: entrada no válida"
    (workspace / "terminos.txt").write_bytes(b"\xff")
    duplicate_row = valid_raw.replace("B3 HTTP sintético".encode(), "B3 repetido".encode())
    duplicate_batch = b"[" + duplicate_row + b"," + duplicate_row + b"]"
    duplicate_body, duplicate_type = multipart(("duplicate.json", duplicate_batch),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    duplicate_import = request("POST", "/biblioteca/importar", extra={"Content-Type": duplicate_type}, body=duplicate_body)
    duplicate_notice = f"<p class=\"notice\" role=\"status\">{load_note} <a href=\"/biblioteca/{bad_id}/borrar\">Borrar entrada no válida</a></p>"
    ok("REQ-RPT-111", duplicate_import[0] == 422 and duplicate_import[2].count(load_note) == 1
       and duplicate_notice in duplicate_import[2]
       and duplicate_import[2].index(load_note) < duplicate_import[2].index("No se pudo comprobar una de las listas de términos."),
       "a persisted invalid-entry notice keeps its delete link and order, once, on rejection")
    persisted_raw = valid_raw.replace("B3 HTTP sintético".encode(), "B3 persistido sintético".encode())
    persisted_body, persisted_type = multipart(("ignored-persisted.json", persisted_raw),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    persisted_import = request("POST", "/biblioteca/importar", extra={"Content-Type": persisted_type}, body=persisted_body)
    persisted_location = persisted_import[1].get("location", "")
    persisted_page = request("GET", "/biblioteca", "importadas=1&aviso=No+se+pudo+comprobar+una+de+las+listas+de+t%C3%A9rminos.")
    ok("REQ-RPT-111", persisted_import[0] == 303 and len(persisted_location) < 180
       and persisted_location.count("aviso=") == 1
       and persisted_page[0] == 200 and persisted_page[2].count(load_note) == 1
       and duplicate_notice in persisted_page[2]
       and persisted_page[2].count("No se pudo comprobar una de las listas de términos.") == 1
       and persisted_page[2].index(load_note) < persisted_page[2].index("No se pudo comprobar una de las listas de términos."),
       "success carries only the closed guard warning; reload restores persisted library warnings once")
    (library_dir / f"{bad_id}.json").unlink()
    (workspace / "terminos.txt").unlink()
    ws_body, ws_type = multipart(("ignored.json", valid_raw),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    with mock.patch.object(library_import, "import_sysreptor",
                           return_value=library_import.ImportReport(2, (library_guard.TERMS_OMITTED,))) as importer:
        ws_import = request("POST", "/w/ws/biblioteca/importar", extra={"Content-Type": ws_type}, body=ws_body)
    ws_result = request("GET", "/w/ws/biblioteca", "importadas=2&aviso=No+se+pudo+comprobar+una+de+las+listas+de+t%C3%A9rminos.")
    ok("REQ-RPT-111", ws_import[0] == 303
       and ws_import[1].get("location") == "/w/ws/biblioteca?importadas=2&aviso=No+se+pudo+comprobar+una+de+las+listas+de+t%C3%A9rminos."
       and importer.call_args.args == (root, valid_raw, "ws")
       and ws_result[0] == 200 and "Se importaron 2 entradas." in ws_result[2]
       and ws_result[2].count(library_guard.TERMS_OMITTED) == 1 and len(ws_import[1]["location"]) < 180,
       "workspace import passes its name to v3 and carries its count and notices to the list")
    with mock.patch.object(library_import, "import_sysreptor",
                           side_effect=library_import._sysreptor.ImportRefusal("invalid_file", "", notices=(library_guard.TERMS_OMITTED,))):
        refused_notice = request("POST", "/biblioteca/importar", extra={"Content-Type": valid_type}, body=valid_body)
    ok("REQ-RPT-111", refused_notice[0] == 422 and refused_notice[2].count(library_guard.TERMS_OMITTED) == 1,
       "an import refusal carries the closed v3 guard notice without reloading the guard")
    many_refusals = library_import._sysreptor.ImportRefusal(
        "invalid_rows", rows=(library_import._sysreptor.RowFailure(1, "<script>", "motivo sintético"),), total=21)
    with mock.patch.object(library_import, "import_sysreptor", side_effect=many_refusals):
        many_failed = request("POST", "/biblioteca/importar", extra={"Content-Type": valid_type}, body=valid_body)
    ok("REQ-RPT-111", many_failed[0] == 422
       and "No se importó nada: fallaron 21 plantillas (se muestran las primeras 20)." in many_failed[2]
       and "&lt;script&gt;" in many_failed[2] and "<script>" not in many_failed[2],
       "row refusals show the total, cap the details and escape untrusted titles")
    reload_refusal = library_import._sysreptor.ImportRefusal(
        "invalid_rows", rows=(library_import._sysreptor.RowFailure(1, "<script>", "motivo sintético"),),
        total=21, notices=(library_guard.TERMS_OMITTED,))
    with mock.patch.object(library_import, "import_sysreptor", side_effect=reload_refusal), \
         mock.patch.object(library, "load_library", side_effect=OSError("synthetic reload failure")):
        reload_failed = request("POST", "/biblioteca/importar", extra={"Content-Type": valid_type}, body=valid_body)
    ok("REQ-RPT-111", reload_failed[0] == 422
       and "fallaron 21 plantillas" in reload_failed[2] and "&lt;script&gt;" in reload_failed[2]
       and library_guard.TERMS_OMITTED in reload_failed[2] and "synthetic reload failure" not in reload_failed[2],
       "a list reload failure preserves the refusal status, row count, escaped detail and closed notices")
    with mock.patch.object(library_import, "import_sysreptor",
                           side_effect=library_import._sysreptor.ImportRefusal("write_failed", notices=(library_guard.TERMS_OMITTED,))), \
         mock.patch.object(library, "load_library", side_effect=OSError("synthetic reload failure")):
        reload_failed_409 = request("POST", "/biblioteca/importar", extra={"Content-Type": valid_type}, body=valid_body)
    ok("REQ-RPT-111", reload_failed_409[0] == 409
       and "No se pudo terminar de importar. No se importó nada." in reload_failed_409[2],
       "a list reload failure keeps the original 409 refusal and its fixed message")
    rollback_refusal = library_import._sysreptor.ImportRefusal("rollback_incomplete", remaining=2)
    with mock.patch.object(library_import, "import_sysreptor", side_effect=rollback_refusal):
        rollback_notice = request("POST", "/biblioteca/importar", extra={"Content-Type": valid_type}, body=valid_body)
    ok("REQ-RPT-019", rollback_notice[0] == 409
       and "quedaron 2 entradas de este archivo en la biblioteca" in rollback_notice[2],
       "the import form shows the partial rollback count on its 409 response")
    import_paths = (("global", "/biblioteca/importar"), ("workspace", "/w/ws/biblioteca/importar"))
    import_library_dir = library._root(None) / Path(*library.LIBRARY_DIR)
    import_trail = root / Path(*library.RETENTION_DIR) / "ws.jsonl"
    def import_files_snapshot():
        return (tuple(sorted((p.name, p.read_bytes()) for p in import_library_dir.glob("*.json"))),
                (workspace / "findings.jsonl").read_bytes(),
                (import_trail.exists(), import_trail.read_bytes() if import_trail.exists() else None))
    for import_scope, import_path in import_paths:
        valid_ticket = ticket(ctx, "biblioteca-importar", "ninguno")
        invalid_utf8_body, invalid_utf8_type = multipart(fields=(("ficha", valid_ticket),))
        invalid_utf8_body = invalid_utf8_body.replace(valid_ticket.encode(), valid_ticket.encode() + b"\xff")
        duplicate_import_body, duplicate_import_type = multipart(("x.json", valid_raw),
            fields=(("ficha", valid_ticket), ("ficha", "otro")))
        missing_import_body, missing_import_type = multipart(("x.json", valid_raw))
        rejection_forms = (
            ("Host", {"Host": "localhost:4993"}, None, 403),
            ("Origin", {"Origin": "http://localhost:4993"}, None, 403),
            ("Sec-Fetch-Site", {"Sec-Fetch-Site": "cross-site"}, None, 403),
            ("body cap", {}, dataclasses.replace(ctx, too_long=True), 413),
            ("malformed UTF-8 text field", {"Content-Type": invalid_utf8_type}, None, 400, invalid_utf8_body),
            ("malformed multipart", {"Content-Type": "multipart/form-data"}, None, 400, b"not multipart"),
            ("duplicate ficha", {"Content-Type": duplicate_import_type}, None, 400, duplicate_import_body),
            ("missing ficha", {"Content-Type": missing_import_type}, None, 403, missing_import_body),
            ("false ficha", {"Content-Type": valid_type}, None, 403,
             multipart(("x.json", valid_raw), fields=(("ficha", "invalid-ticket"),))[0]),
            ("other-form ficha", {"Content-Type": valid_type}, None, 403,
             multipart(("x.json", valid_raw), fields=(("ficha", ticket(ctx, "plantilla-importar", "ninguno")),))[0]),
            ("GET method", {}, None, 405, "GET"),
            ("method", {}, None, 405, "PUT"),
        )
        results = []
        for case in rejection_forms:
            label, extra, use_ctx, expected, *body_arg = case
            before_rejection = import_files_snapshot()
            rejected = request(body_arg[0] if label in ("method", "GET method") else "POST", import_path,
                               extra=extra, c=use_ctx or ctx,
                               body=body_arg[0] if body_arg and label not in ("method", "GET method") else valid_body)
            unchanged = import_files_snapshot() == before_rejection
            results.append((label, rejected[0], expected, unchanged))
        route_passes = all(status == expected and unchanged
                           for _, status, expected, unchanged in results)
        ok("REQ-RPT-019", route_passes,
           f"AC8 {import_scope} import {import_path}: Host/Origin/fetch 403, cap 413, malformed UTF-8/multipart and duplicate ficha 400, missing/false/other-form ficha 403, GET/PUT 405; observed {results}")
        route_checks = []
        for method, path in (("GET", import_path + "/desconocida"),
                             ("POST", import_path + "/desconocida")):
            before_route = import_files_snapshot()
            result = request(method, path)
            route_checks.append((result[0], 404, import_files_snapshot() == before_route))
        ok("REQ-RPT-019", all(status == expected and unchanged for status, expected, unchanged in route_checks),
           f"AC8 {import_scope} import GET/POST unknown route under {import_path}: 404; each preserves library, ledger and retention")
    unknown_workspace_checks = []
    for method in ("GET", "POST"):
        before_route = import_files_snapshot()
        result = request(method, "/w/unknown/biblioteca/importar")
        unknown_workspace_checks.append((result[0], 404, import_files_snapshot() == before_route))
    ok("REQ-RPT-019", all(status == expected and unchanged
                           for status, expected, unchanged in unknown_workspace_checks),
       "AC8 unknown workspace import route stays 404 for GET and POST without changing library, ledger or retention")
    no_files_body, no_files_type = multipart(fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    no_files = request("POST", "/biblioteca/importar", extra={"Content-Type": no_files_type}, body=no_files_body)
    two_files_body, two_files_type = multipart(("a.json", valid_raw), ("b.json", valid_raw),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    two_files = request("POST", "/biblioteca/importar", extra={"Content-Type": two_files_type}, body=two_files_body)
    ok("REQ-RPT-111", no_files[0] == two_files[0] == 422
       and no_files[2].count(IMPORT_ONE_FILE_NOTICE) == 1
       and two_files[2].count(IMPORT_ONE_FILE_NOTICE) == 1,
       "zero and two files share the single fixed 422 message")
    repeated_ticket_body, repeated_ticket_type = multipart(("a.json", valid_raw),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")), ("ficha", "otro")))
    bad_fields_body, bad_fields_type = multipart(("a.json", valid_raw),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")), ("extra", "x")))
    bad_ticket = request("POST", "/biblioteca/importar", extra={"Content-Type": repeated_ticket_type}, body=repeated_ticket_body)
    no_ticket_body, no_ticket_type = multipart(("no-ticket.json", valid_raw))
    no_ticket = request("POST", "/biblioteca/importar", extra={"Content-Type": no_ticket_type}, body=no_ticket_body)
    bad_fields = request("POST", "/biblioteca/importar", extra={"Content-Type": bad_fields_type}, body=bad_fields_body)
    malformed = request("POST", "/biblioteca/importar", extra={"Content-Type": "multipart/form-data"}, body=b"not multipart")
    ok("REQ-RPT-111", bad_ticket[0] == bad_fields[0] == malformed[0] == 400 and no_ticket[0] == 403,
       "repeated fields are 400, a missing ficha is 403, and unexpected fields or malformed multipart are 400")
    invalid_body, invalid_type = multipart(("secret-name.json", b"not json"),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    invalid = request("POST", "/biblioteca/importar", extra={"Content-Type": invalid_type}, body=invalid_body)
    unsupported_body, unsupported_type = multipart(("secret-name.json", b"42"),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    unsupported = request("POST", "/biblioteca/importar", extra={"Content-Type": unsupported_type}, body=unsupported_body)
    ok("REQ-RPT-111", invalid[0] == unsupported[0] == 422
       and "El archivo no tiene el formato esperado." in invalid[2]
       and "El archivo no tiene el formato esperado." in unsupported[2]
       and "secret-name.json" not in invalid[2] + unsupported[2],
       "invalid JSON and unsupported roots get a file-level 422 without reflecting the filename")
    large_body, large_type = multipart(("large.json", b" " * (4 * 2**20 + 1)),
        fields=(("ficha", ticket(ctx, "biblioteca-importar", "ninguno")),))
    large = request("POST", "/biblioteca/importar", extra={"Content-Type": large_type}, body=large_body)
    ok("REQ-RPT-111", large[0] == 413 and "large.json" not in large[2],
       "an individual upload above 4 MiB gets HTTP 413 and does not reveal its filename")
