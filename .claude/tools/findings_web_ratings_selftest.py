"""Synthetic classification cases for the Markdown, HTML and print projections."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from findings_pkg.branding import load_templates
from findings_pkg.report import render_report
from findings_web_pkg.report_views import report_body_for


def selftest_report_ratings(ok) -> None:
    """Selection and presentation of classification fields in customer documents."""
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    row = {"id": "F-1", "title": "Example", "status": "confirmed", "corroboration": "Synthetic", "severity": "high",
           "cvss": 9.3, "cvss_vector": vector, "cvss_justification": "LOCAL-NOTE", "cve": "CVE-2099-12345",
           "references": ["CVE-2099-12346"]}
    with TemporaryDirectory() as config:
        templates, _ = load_templates(user_root=Path(config))
    tpl = templates["tecnico"]
    for lang, band in (("es", "Crítica"), ("en", "Critical")):
        for render in (render_report, report_body_for):
            tech = render([row], lang, "tecnico", plantillas=templates)
            executive = render([row], lang, "ejecutivo", plantillas=templates)
            ok("REQ-RPT-112", all(k in tech for k in ("9.3", "4.0", band, vector, "LOCAL-NOTE", row["cve"]))
               and tech.count(vector) == tech.count(row["cve"]) == 1 and "www.cve.org" not in tech
               and not any(k in executive for k in ("9.3", "CVSS", "CVE-", "LOCAL-NOTE")),
               f"{render.__name__} {lang}: the technical card shows the base rating separately from recorded severity, executive stays compact")
            custom = deepcopy(tpl.datos)
            block = next(s["hallazgos"] for s in custom["secciones"] if "hallazgos" in s)
            for mode in ("grilla", "completa", "corta"):
                block.update(ficha=mode, campos=["references"] if mode == "corta" else ["cvss", "references"])
                if mode == "corta":
                    block["tabla"] = ["id", "cvss"]
                out = render([row], lang, "custom", plantillas={"custom": tpl._replace(nombre="custom", datos=custom)})
                ok("REQ-RPT-112", all(v in out for v in ("9.3", "4.0", band, "CVE-2099-12346"))
                   and not any(v in out for v in (row["cve"], vector, "LOCAL-NOTE", "www.cve.org")),
                   f"{render.__name__} {lang} {mode}: only selected classification fields and related references appear")
        body = report_body_for([row], lang, plantillas=templates, pdf=True)
        ok("REQ-RPT-112", vector in body and row["cve"] in body and band in body and "www.cve.org" not in body,
           f"PDF {lang}: includes the vector and rating but no public link")


if __name__ == "__main__":
    from findings_fixtures import selftest_ok

    selftest_report_ratings(selftest_ok)
