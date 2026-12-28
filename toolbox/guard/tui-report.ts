// Reportes desde la TUI (REQ-RPT-114): lo pide el operador o el fin del alta, nunca el modelo.
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { t } from "../panel/i18n.ts";
import { resolvePythonBin } from "../workspace/coord.ts";
import { execDeps } from "./exec-control.ts";

const REPORT_CLI = fileURLToPath(new URL("../../.claude/tools/findings_web.py", import.meta.url));
const REPORT_URL = /^http:\/\/127\.0\.0\.1:\d{1,5}\/$/;

// `ensure` se acopla al módulo de esta raíz o lo levanta; la URL sólo se publica si la confirmó (como REQ-RPT-013).
export async function startReport(): Promise<string | null> {
  const run = await execDeps.run(resolvePythonBin(), [REPORT_CLI, "ensure"], 15_000);
  const url = run.out.trim();
  if (run.code !== 0 || !REPORT_URL.test(url)) return null;
  process.env.GEKKO_REPORT_URL = url;
  return url;
}

export function registerReportCommand(pi: ExtensionAPI, deps: { pending: () => boolean; refresh: () => void }): void {
  pi.registerCommand("gekko-report", {
    description: t("GEKKO: levanta el módulo de Reportes en 127.0.0.1 y muestra su dirección"),
    handler: async (_args, ctx) => {
      if (ctx.mode !== "tui" || !ctx.hasUI) { if (ctx.hasUI) ctx.ui.notify(t("GEKKO: /gekko-report sólo funciona en la TUI."), "warning"); return; }
      const ws = process.env.GEKKO_WORKSPACE?.trim();
      if (!ws || ws === "none" || deps.pending()) { ctx.ui.notify(t("GEKKO: /gekko-report necesita un workspace activo y configurado."), "warning"); return; }
      const url = await startReport();
      if (url) ctx.ui.notify(t("GEKKO: Reportes en {url}", { url: `${url}w/${ws}/` }), "info");
      else ctx.ui.notify(t("GEKKO: no se pudo levantar Reportes: puerto ocupado por otra copia o fallo de arranque (ver .gekko-state/report.log)"), "error");
      deps.refresh();
    },
  });
}
