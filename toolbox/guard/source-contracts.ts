// Contrato por texto (AC14; spec 052 AC5; spec 053 AC6): ninguna tool del modelo llega a las funciones que cambian el modo,
// cambian la salida o detienen el contenedor; sólo el overlay, /gekko-toolbox y /gekko-internet, todos gateados por TUI.
const MODE_CHANGERS = /(?<!function\s)\b(?:changeToToolbox|changeToOs|changeEgressMode|toolboxOff)\s*\(/g;
const ENV_WRITES = /process\.env\.GEKKO_(?:EXEC|TOOLBOX|EGRESS)(?!_)\s*=(?!=)|delete\s+process\.env\.GEKKO_(?:EXEC|TOOLBOX|EGRESS)(?!_)\b/g;
export function execPathViolations(guardSrc: string, shellSrc: string): string[] {
  const out: string[] = [];
  const end = guardSrc.lastIndexOf("if (process.env.GEKKO_GUARD_SELFTEST) selftest();"); // la última: el contrato nombra esta línea en su propio texto
  const selfStart = guardSrc.indexOf(["async function", "selftest("].join(" "));
  const prod = selfStart >= 0 && end > selfStart ? guardSrc.slice(0, selfStart) + guardSrc.slice(end) : guardSrc; // el selftest fija el entorno a mano
  const region = (startRe: RegExp, closer: string): [number, number] | null => {
    const matches = [...prod.matchAll(new RegExp(startRe.source, startRe.flags.includes("g") ? startRe.flags : startRe.flags + "g"))];
    if (matches.length !== 1) return null;
    const at = matches[0].index!;
    const stop = prod.indexOf(closer, at);
    return stop < 0 ? null : [at, stop];
  };
  const overlay = region(/^ {2}function openPolicyView\(/m, "\n  }\n"), command = region(/^ {2}pi\.registerCommand\("gekko-toolbox"/m, "\n  });\n");
  const workspaceView = region(/^ {2}async function openWorkspaceView\(/m, "\n  }\n");
  if (!workspaceView) out.push("no se encontró la configuración de Alt+W");
  const internetCmd = region(/^ {2}pi\.registerCommand\("gekko-internet"/m, "\n  });\n");
  const vpnCmd = region(/^ {2}pi\.registerCommand\("gekko-vpn"/m, "\n  });\n");
  const endpointCmd = region(/^ {2}pi\.registerCommand\("gekko-endpoint"/m, "\n  });\n");
  const proxyCmd = region(/^ {2}pi\.registerCommand\("gekko-proxy"/m, "\n  });\n");
  const browserCmd = region(/^ {2}pi\.registerCommand\("gekko-browser"/m, "\n  });\n");
  const burpCmd = region(/^ {2}pi\.registerCommand\("gekko-burpsuite"/m, "\n  });\n");
  const zapCmd = region(/^ {2}pi\.registerCommand\("gekko-zap"/m, "\n  });\n");
  const bringUp = region(/^export async function changeToToolbox\(/m, "\n}\n"), toOs = region(/^export function changeToOs\(/m, "\n}\n");
  const egressSwitch = region(/^export async function changeEgressMode\(/m, "\n}\n");
  const off = region(/^export async function toolboxOff\(/m, "\n}\n");
  if (!overlay || !command || !internetCmd || !vpnCmd || !endpointCmd || !proxyCmd || !browserCmd || !burpCmd || !zapCmd || !bringUp || !toOs || !egressSwitch || !off) out.push("no se encontró el overlay o un comando de operador requerido");
  const inside = (i: number, ...regions: ([number, number] | null)[]) => regions.some((r) => r && i >= r[0] && i < r[1]);
  if (/\bregisterTool\s*\(/.test(prod)) out.push("el guard registra una tool para el modelo");
  for (const m of prod.matchAll(MODE_CHANGERS)) {
    if (/^changeTo(?:Os|Toolbox)/.test(m[0]) && inside(m.index!, workspaceView)) continue;
    const allowed = inside(m.index!, overlay, command, vpnCmd)
      || (m[0].startsWith("changeEgressMode") && inside(m.index!, internetCmd))
      || (m[0].startsWith("changeToOs") && inside(m.index!, off));
    if (!allowed) out.push(`${m[0].trim()} fuera del overlay, /gekko-toolbox y /gekko-internet`);
  }
  for (const m of prod.matchAll(ENV_WRITES)) {
    // Alt+W sólo puede volver al bloqueo si falla la activación.
    if (inside(m.index!, workspaceView) && /^(?:process\.env\.GEKKO_EXEC = "pending";|delete process\.env\.GEKKO_TOOLBOX;)/.test(prod.slice(m.index!))) continue;
    if (!inside(m.index!, bringUp, toOs, egressSwitch)) out.push(`${m[0]} fuera de changeToToolbox, changeToOs y changeEgressMode`);
  }
  const NETWORK_MUTATORS = /\b(?:reconnectWorkspaceVpn|commentOutHitlEnvOvpn|writeWorkspaceNetwork|writeWorkspaceOvpn|removeWorkspaceOvpn|replaceNetContainers)\s*\(|delete\s+process\.env\.GEKKO_OVPN(?:_SOURCE)?\b|process\.env\.GEKKO_OVPN(?:_SOURCE)?\s*=(?!=)/g;
  for (const mutation of prod.matchAll(NETWORK_MUTATORS)) {
    if (!inside(mutation.index!, vpnCmd)) out.push(`${mutation[0].trim()} fuera de /gekko-vpn`);
  }
  for (const dynamicEnv of prod.matchAll(/process\.env\[([^\]]+)\]/g)) {
    const key = dynamicEnv[1].trim();
    if (key !== "name") out.push(`el guard indexa process.env con una clave dinámica: ${key}`);
  }
  for (const [label, at] of [["el overlay", overlay], ["Alt+W", workspaceView], ["/gekko-toolbox", command], ["/gekko-internet", internetCmd], ["/gekko-vpn", vpnCmd], ["/gekko-endpoint", endpointCmd], ["/gekko-proxy", proxyCmd], ["/gekko-browser", browserCmd], ["/gekko-burpsuite", burpCmd], ["/gekko-zap", zapCmd]] as const)
    if (at && !/ctx\.mode\s*(?:===|!==)\s*"tui"/.test(prod.slice(at[0], at[1]))) out.push(`${label} no se rehúsa por ctx.mode`);
  // Spec 058 (REQ-TMUX-019): /gekko-mirrors vive en shell-session.ts, es del operador y la rehúsa fuera de la TUI; reopenMirrors (la función que abre
  // ventanas por orden explícita) sólo se llama desde ese comando, y nunca se registra como tool del modelo.
  const mirrorsAt = shellSrc.search(/^ {2}pi\.registerCommand\("gekko-mirrors"/m), mirrorsStop = mirrorsAt < 0 ? -1 : shellSrc.indexOf("\n  });\n", mirrorsAt);
  if (mirrorsAt < 0 || mirrorsStop < 0) out.push("no se encontró /gekko-mirrors en shell-session.ts");
  else {
    if (!/ctx\.mode\s*(?:===|!==)\s*"tui"/.test(shellSrc.slice(mirrorsAt, mirrorsStop))) out.push("/gekko-mirrors no se rehúsa por ctx.mode");
    for (const m of shellSrc.matchAll(/(?<!function\s)\breopenMirrors\s*\(/g))
      if (m.index! < mirrorsAt || m.index! >= mirrorsStop) out.push("reopenMirrors se llama fuera de /gekko-mirrors");
    const fnAt = shellSrc.search(/^async function reopenMirrors\(/m), fnStop = fnAt < 0 ? -1 : shellSrc.indexOf("\n}\n", fnAt);
    if (fnAt < 0 || fnStop < 0) out.push("no se encontró reopenMirrors en shell-session.ts");
    for (const m of shellSrc.matchAll(/\breopenMirrorsRun\s*[<(]/g))
      if (fnAt < 0 || m.index! < fnAt || m.index! >= fnStop) out.push("reopenMirrorsRun se llama fuera de reopenMirrors");
  }
  if (/registerTool\s*\(\s*\{\s*name:\s*["'`]gekko-mirrors/.test(shellSrc)) out.push("/gekko-mirrors está registrado como tool del modelo");
  const forbidden = /\b(?:changeToToolbox|changeToOs|changeEgressMode|toolboxOff|writeExecMode|writeEgressMode|writeWorkspaceOvpn|writeWorkspaceNetwork|removeWorkspaceOvpn|reconnectWorkspaceVpn|commentOutHitlEnvOvpn|saveMode)\b|["']\.\/(?:gekko-)?guard(?:\.ts)?["'\/]|process\.env\.GEKKO_(?:EXEC|TOOLBOX|EGRESS|OVPN)(?!_)\s*=(?!=)|delete\s+process\.env\.GEKKO_(?:EXEC|TOOLBOX|EGRESS|OVPN)(?!_)\b/;
  if (!/function placeInForce\(\): ShellPlace \{\s*if \(process\.env\.GEKKO_ONBOARDING_READY\) throw/.test(shellSrc)) out.push("las shells no se rehúsan en pendiente");
  const hit = forbidden.exec(shellSrc);
  if (hit) out.push(`shell-session.ts toca el modo: ${hit[0]}`);
  return out;
}

export function coordPathViolations(guardSrc: string, coordSrc: string): string[] {
  const out: string[] = [];
  const end = guardSrc.lastIndexOf("if (process.env.GEKKO_GUARD_SELFTEST)");
  const selfStart = guardSrc.indexOf(["async function", "selftest("].join(" "));
  const prod = selfStart >= 0 && end > selfStart ? guardSrc.slice(0, selfStart) + guardSrc.slice(end) : guardSrc;
  if (/\bregisterTool\s*\(/.test(prod)) out.push("el guard registra una tool para el modelo");
  if (!/\bformatCoordToolResult\s*\(/.test(prod) || !/\bcoordEnvBlock\s*\(/.test(prod)) out.push("el guard no conecta formatCoordToolResult/coordEnvBlock");
  const forbidden = /\b(?:changeToToolbox|changeToOs|changeEgressMode|toolboxOff|writeExecMode|writeEgressMode|writeWorkspaceOvpn|writeWorkspaceNetwork|removeWorkspaceOvpn|reconnectWorkspaceVpn|commentOutHitlEnvOvpn|saveMode|authorizeFor|runtime\.mode|runtime\.auth)\b|process\.env\.GEKKO_(?:EXEC|TOOLBOX|EGRESS|OVPN|SCOPE|ALLOW_)|scope\.txt/;
  const hit = forbidden.exec(coordSrc);
  if (hit) out.push(`gekko-coord.ts toca frontera prohibida: ${hit[0]}`);
  if (/\bbefore_agent_start\b|\bcontext_with_system\b|\bsystemPrompt\b/.test(coordSrc)) out.push("gekko-coord.ts toca before_agent_start, context_with_system o systemPrompt");
  if (/\bsend(?:User)?Message\s*\(/.test(coordSrc)) out.push("gekko-coord.ts usa sendMessage/sendUserMessage");
  if (/["']\.\/gekko-guard(?:\.ts)?["']/.test(coordSrc)) out.push("gekko-coord.ts importa gekko-guard.ts");
  const guardPathRe = /["'](\.\/guard\/[^"']+)["']/g;
  for (const path of coordSrc.matchAll(guardPathRe)) {
    if (path[1] !== "./guard/coord-format.ts") out.push(`gekko-coord.ts importa módulo guard prohibido: ${path[1]}`);
  }
  const formatImportRe = /(?:^|[;\n])[ \t]*import[ \t]+(type[ \t]+)?([^;]*?)[ \t]+from[ \t]+["']\.\/guard\/coord-format\.ts["']/g;
  let formatImports = 0;
  for (const m of coordSrc.matchAll(formatImportRe)) {
    formatImports++;
    if (m[1]) continue; // import type sin binding runtime
    const clause = m[2].trim();
    const named = /^\{\s*([\s\S]*?)\s*\}$/.exec(clause);
    if (!named) {
      out.push(`gekko-coord.ts importa coord-format con forma no permitida: ${clause}`);
      continue;
    }
    const items = named[1].split(",").map((s) => s.trim()).filter(Boolean);
    for (const item of items) {
      if (/^type\s+/.test(item)) continue;
      const sym = item.split(/\s+as\s+/)[0].trim();
      if (sym !== "formatCoordInboxBatch") {
        out.push(`gekko-coord.ts importa símbolo no permitido de coord-format: ${sym}`);
      }
    }
  }
  if (formatImports !== 1) out.push("gekko-coord.ts debe importar formatCoordInboxBatch una sola vez desde coord-format.ts");
  if (!/\bformatCoordInboxBatch\s*\(/.test(coordSrc)) out.push("gekko-coord.ts no invoca formatCoordInboxBatch");
  for (const m of coordSrc.matchAll(/name:\s*["'`]([^"'`]+)["'`]/g)) {
    if (/(?:cancel|purge|replace)/i.test(m[1])) out.push(`gekko-coord.ts registra tool administrativa: ${m[1]}`);
  }
  const cmdAt = coordSrc.search(/pi\.registerCommand\("gekko-coord"/);
  const cmdStop = cmdAt < 0 ? -1 : coordSrc.indexOf("\n    });\n", cmdAt);
  if (cmdAt < 0 || cmdStop < 0) out.push("no se encontró /gekko-coord en gekko-coord.ts");
  else if (!/ctx\.mode\s*(?:===|!==)\s*"tui"/.test(coordSrc.slice(cmdAt, cmdStop))) out.push("/gekko-coord no verifica ctx.mode === \"tui\"");
  return out;
}
