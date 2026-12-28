import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import {
  canonicalWorkspaceRoot, commentOutHitlEnvOvpn, discoverOvpnCandidates, formatWorkspaceNetwork, inspectNetConflict,
  readWorkspaceNetwork, realRun, reconnectWorkspaceVpn, replaceNetContainers, validWorkspaceName, validateOvpnPath,
  workspaceDir, writeWorkspaceNetwork, type WorkspaceNetwork,
} from "../gekko-workspace.ts";
import { t } from "../panel/i18n.ts";
import { changeToToolbox } from "./exec-control.ts";

export type VpnCommandDeps = {
  idle: () => boolean;
  pending: () => boolean;
  configuring: () => boolean;
  refreshContainerIps: () => Promise<void>;
  networkChanged: () => void;
};

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

export function registerVpnCommand(pi: ExtensionAPI, deps: VpnCommandDeps): void {
  pi.registerCommand("gekko-vpn", {
    description: t("GEKKO: estado, reconexión y cambio de VPN/salida de la Toolbox"),
    handler: async (args, ctx) => {
      if (ctx.mode !== "tui" || !ctx.hasUI) {
        if (ctx.hasUI) ctx.ui.notify(t("GEKKO: /gekko-vpn sólo funciona en la TUI."), "warning");
        return;
      }
      const ws = process.env.GEKKO_WORKSPACE?.trim(), dir = process.env.GEKKO_WORKSPACE_DIR;
      if (!ws || ws === "none" || !validWorkspaceName(ws) || !dir || deps.pending() || deps.configuring()) {
        ctx.ui.notify(t("GEKKO: /gekko-vpn necesita un workspace activo y configurado."), "warning");
        return;
      }
      if (!deps.idle() || (ctx.isIdle && !ctx.isIdle()) || (ctx.hasPendingMessages && ctx.hasPendingMessages())) {
        ctx.ui.notify(t("GEKKO: espera a que termine el turno antes de cambiar la red."), "warning");
        return;
      }
      const root = canonicalWorkspaceRoot(process.env.GEKKO_WS_ROOT || repoRoot);
      if (!root || workspaceDir(root, ws) !== dir) { ctx.ui.notify(t("GEKKO: no se pudo verificar la raíz del workspace."), "error"); return; }
      const image = process.env.GEKKO_TOOLBOX_IMAGE || "gekko-toolbox:latest";
      const saved = readWorkspaceNetwork(root, ws), envOvpn = process.env.GEKKO_OVPN?.trim();
      const activeOvpn = envOvpn || (saved.kind === "vpn" ? saved.ovpn : null);
      const source = process.env.GEKKO_OVPN_SOURCE;
      const say = (message: string, level: "info" | "warning" | "error" = "info") => ctx.ui.notify(message, level);

      const clearHitlOverride = async (): Promise<boolean> => {
        if (!envOvpn) return true;
        if (source !== "hitl-env") {
          say(t("GEKKO_OVPN proviene de la shell invocadora; status/reconnect están disponibles, pero para cambiar la red debes quitarla y relanzar Pi."), "warning");
          return false;
        }
        const yes = await ctx.ui.confirm(t("GEKKO · quitar VPN fijada"), t("GEKKO_OVPN viene de pi-hitl.env. ¿Comentarla para permitir el cambio de red en esta sesión?"));
        if (!yes) return false;
        try {
          const profileDir = process.env.PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent");
          const credEnv = process.env.GEKKO_CRED_ENV || join(root, ".gekko-state", "env");
          const hitlEnv = process.env.GEKKO_HITL_ENV || join(root, ".gekko-state", "pi-hitl.env");
          const result = commentOutHitlEnvOvpn({ repoRoot, profileDir, credEnv, hitlEnv }) as { ok?: boolean };
          if (result.ok !== true) throw new Error("respuesta inválida");
          delete process.env.GEKKO_OVPN;
          delete process.env.GEKKO_OVPN_SOURCE;
          return true;
        } catch { say(t("No se pudo comentar GEKKO_OVPN en pi-hitl.env; no se cambió la red."), "error"); return false; }
      };

      const applyNetwork = async (next: WorkspaceNetwork): Promise<void> => {
        if (!(await clearHitlOverride())) return;
        const conflict = inspectNetConflict({ root, ws, image, next, run: realRun });
        if (conflict.kind === "foreign") { say(conflict.reason, "error"); return; }
        if (conflict.kind === "vpn-mismatch") {
          const yes = await ctx.ui.confirm(t("GEKKO · recrear red"), t("Cambiar la red recreará {names} y cerrará las shells activas. ¿Continuar?", { names: conflict.names.join(", ") }));
          if (!yes) return;
          const removed = replaceNetContainers(conflict.ids, realRun);
          if (!removed.ok) { say(t("No se reemplazó la red: {error}", { error: removed.error }), "error"); return; }
        }
        writeWorkspaceNetwork(root, ws, next);
        deps.networkChanged();
        const restarted = await changeToToolbox();
        await deps.refreshContainerIps();
        say(restarted.note, restarted.ok ? "info" : "error");
      };

      const reconnect = async (): Promise<void> => {
        if (!activeOvpn) { say(t("El workspace no tiene una VPN configurada."), "warning"); return; }
        const result = reconnectWorkspaceVpn({ root, ws, image, ovpn: activeOvpn, run: realRun });
        if (result.ok) { await deps.refreshContainerIps(); deps.networkChanged(); say(t("VPN reconectada · {ip}", { ip: result.vpnIp })); return; }
        if (!result.needsRecreate) { say(t("No se pudo reconectar la VPN ({reason}).", { reason: result.reason }), "error"); return; }
        if (result.reason === "net_missing") { say(t("gekko-net-{ws} no está en marcha.", { ws }), "error"); return; }
        const yes = await ctx.ui.confirm(t("GEKKO · recrear red"), t("La VPN o su destino cambió. Recrear gekko-net/gekko-tb cerrará las shells activas. ¿Continuar?"));
        if (!yes) return;
        const conflict = inspectNetConflict({ root, ws, image, next: { kind: "scope" }, run: realRun });
        if (conflict.kind !== "vpn-mismatch") { say(conflict.kind === "foreign" ? conflict.reason : t("No se verificaron los contenedores que habría que recrear."), "error"); return; }
        const removed = replaceNetContainers(conflict.ids, realRun);
        if (!removed.ok) { say(t("No se reemplazó la red: {error}", { error: removed.error }), "error"); return; }
        const restarted = await changeToToolbox();
        await deps.refreshContainerIps();
        if (restarted.ok) deps.networkChanged();
        say(restarted.note, restarted.ok ? "info" : "error");
      };

      const command = args.trim().toLowerCase();
      if (command === "status") {
        const network = t("Red guardada: {network}", { network: formatWorkspaceNetwork(saved) });
        const origin = source === "hitl-env" ? "pi-hitl.env" : t("shell invocadora");
        say(`${network}${envOvpn ? ` · GEKKO_OVPN (${origin})` : ""}`);
        return;
      }
      if (command === "reconnect") { await reconnect(); return; }
      if (command === "off") { await applyNetwork({ kind: "scope" }); return; }
      if (command) { say(t("Uso: /gekko-vpn [status|reconnect|off]"), "warning"); return; }

      const candidates = discoverOvpnCandidates({ root, ws, homeDir: process.env.HOME || homedir(), activeOvpn });
      const reconnectOption = activeOvpn ? t("Reconectar VPN actual") : null;
      const otherPath = t("Escribir otra ruta .ovpn…");
      const scopeOnly = t("Pasar a sólo scope");
      const publicInternet = t("Pasar a internet público");
      const labels = candidates.map((candidate) => t("Cambiar a {label}", { label: candidate.label }));
      const options = [...(reconnectOption ? [reconnectOption] : []), ...labels, otherPath, scopeOnly, publicInternet];
      const selected = await ctx.ui.select(t("GEKKO · VPN y salida de red"), options);
      if (!selected) return;
      if (selected === reconnectOption) { await reconnect(); return; }
      if (selected === scopeOnly) { await applyNetwork({ kind: "scope" }); return; }
      if (selected === publicInternet) {
        const yes = await ctx.ui.confirm(t("GEKKO · abrir internet público"),
          t("Se abrirá internet IPv4 público y DNS para las shells del modelo y el puente del operador. La LAN y redes privadas seguirán bloqueadas salvo lo autorizado en scope.txt. ¿Continuar?"));
        if (yes) await applyNetwork({ kind: "internet" });
        return;
      }
      let path = candidates[labels.indexOf(selected)]?.path;
      if (selected === otherPath) path = await ctx.ui.input(t("Ruta absoluta al .ovpn"));
      if (!path) return;
      try { await applyNetwork({ kind: "vpn", ovpn: validateOvpnPath(dir, path) }); }
      catch (error) { say((error as Error).message, "error"); }
    },
  });
}
