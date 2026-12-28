"""Run the complete web suite or one family against isolated synthetic data."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from findings import brand_root
from findings_fixtures import selftest_ok as ok
from findings_pdf_double import forbid_host_pdf
from findings_web_library_guard_selftest import selftest_library_guard
from findings_web_ratings_selftest import selftest_report_ratings
from findings_web_tests import (
    addresses, audit, brand_choice, captures, chat, edit_comments, editor, evidence, gallery,
    graph, host_map, identity, kb, library, library_import, library_storage, live_preview, matrix,
    page_script, pages, pdf, pdf_controls, pdf_delivery, report_layout, report_options, reports, service,
    session_history, shortcuts, stale_drafts, state, status, storage, style, template_files, template_versions, templates,
    theme, views,
)
from findings_web_tests.processes import kill_matching


def _pages(check, tmp: Path) -> None:
    ctx, detail = pages.selftest_lists(check, tmp)
    pages.selftest_detail(check, tmp)
    pages.selftest_markup(check, tmp)
    storage.selftest_storage(check, tmp, ctx, detail)
    theme.selftest_theme(check, ctx)


FAMILIES = {
    "library-import": (library_import.selftest_library_import,),
    "state": (state.selftest_state,),
    "pages": (_pages,),
    "service": (service.selftest_service,),
    "chat": (chat.selftest_chat,),
    "edit": (edit_comments.selftest_edit_comments,),
    "ratings": (lambda check, tmp: selftest_report_ratings(check),),
    "reports": (reports.selftest_reports, report_layout.selftest_spec029),
    "gallery": (gallery.selftest_gallery_web,),
    "status": (status.selftest_remediated_web, status.selftest_refutation_coverage_web),
    "history": (session_history.selftest_session_commands,),
    "map": (host_map.selftest_host_map, addresses.selftest_address_tags, addresses.selftest_network_record),
    "graph": (graph.selftest_exploration_graph,),
    "matrix": (matrix.selftest_technique_matrix,),
    "views": (views.selftest_analysis_views,),
    "kb": (kb.selftest_kb_web,),
    "library-guard": (selftest_library_guard,),
    "script": (page_script.selftest_page_script, page_script.selftest_no_js_fixes),
    "captures": (captures.selftest_comment_images_web, captures.selftest_report_captures_web,
                 captures.selftest_presentation_web, gallery.selftest_figure_sizes_web),
    "branding": (brand_choice.selftest_brand_choice_web, identity.selftest_brand_library_web,
                 identity.selftest_client_logo_web),
    "audit": (audit.selftest_auditoria_web,),
    "evidence": (evidence.selftest_evidence_files,),
    "template-files": (template_files.selftest_spec055_web, template_files.selftest_spec056_web),
    "dark-theme": (theme.selftest_spec057_web,),
    "report-options": (report_options.selftest_spec060_web, report_options.selftest_spec061_web),
    "styles": (style.selftest_view_css,),
    "editor": (editor.selftest_spec062b_web,),
    "templates": (template_versions.selftest_spec063a_web, templates.selftest_template_loader, stale_drafts.selftest_stale_drafts),
    "preview": (editor.selftest_spec062a_local, shortcuts.selftest_spec064a, live_preview.selftest_spec064b),
    "library": (library_storage.selftest_library_storage, library_storage.selftest_library_batch,
                library_storage.selftest_library_writers, library.selftest_library_web),
    "pdf": (pdf.selftest_spec066_w1, pdf.selftest_spec066_w2, pdf.selftest_spec066_w3, pdf.selftest_spec066_w4,
            pdf_delivery.selftest_spec066_w5, pdf_controls.selftest_spec066_w6, pdf_controls.selftest_spec066_w7),
}


# These bound the time of large inputs: they run first and one at a time, or the other families would make them fail.
TIMED = ("map", "graph", "matrix", "views", "kb")


def run_family(family: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", __file__, family], capture_output=True, text=True, timeout=170)


def cmd_selftest(family: str | None = None) -> None:
    """One family in this process, or all of them, each in its own process and tmp: TIMED alone, the rest a few at a time, printed in FAMILIES order."""
    if family is None:
        with ThreadPoolExecutor(min(6, max(1, (os.cpu_count() or 2) // 2))) as pool:
            runs = {name: run_family(name) for name in TIMED}
            rest = [name for name in FAMILIES if name not in TIMED]
            runs.update(zip(rest, pool.map(run_family, rest)))
        for name in FAMILIES:
            print(runs[name].stdout, end="")
        failed = [f"{name}: {(run.stderr.strip().splitlines() or ['no output'])[-1]}" for name, run in runs.items()
                  if run.returncode or f"selftest {name} OK" not in run.stdout]
        if failed:
            sys.exit(" | ".join(failed))
        print("selftest OK")
        return
    with forbid_host_pdf(), tempfile.TemporaryDirectory(prefix="gekko-report-") as tmp_name:
        root = Path(tmp_name).resolve()
        try:
            tmp = root / family
            (tmp / "xdg").mkdir(parents=True)
            (tmp / "home").mkdir()
            appearance = tmp / "appearance.json"
            appearance.write_text('{"language":"Español","theme":"Oscuro","position":"Derecha","width":"Normal","greeting":"Visible","separator":"Línea","footer":"Completo"}')
            with mock.patch.dict(os.environ, XDG_CONFIG_HOME=str(tmp / "xdg"), HOME=str(tmp / "home"), GEKKO_APPEARANCE_FILE=str(appearance),
                                      GEKKO_JSONL_FIXTURE_ROOT=str(root)):
                assert tmp in brand_root().parents and brand_root() == tmp / "xdg", "the brand library must be inside the selftest tmp"
                for case in FAMILIES[family]:
                    case(ok, tmp)
            failures = list(root.glob("*/pdf-server-*/failures.jsonl"))
            ok("REQ-RPT-110", not failures,
               f"spec 066 W8: todos los servidores secundarios de {family} usaron el doble sin llamadas inesperadas")
        finally:
            kill_matching(str(root))
    print(f"selftest {family} OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("family", choices=FAMILIES, nargs="?", help="omit to run the full suite")
    cmd_selftest(parser.parse_args().family)
