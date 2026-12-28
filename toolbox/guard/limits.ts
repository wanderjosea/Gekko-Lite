// Límites de sesión: loop-guard y topes de llamadas y tokens.
import { createHash } from "node:crypto";

// Estado con vida de sesión (reset en session_start). Mantiene deny-wins: corre DESPUÉS de que
// deny/scope dejaron pasar la llamada, para no inflar contadores con llamadas ya bloqueadas.
export type Limits = { maxRepeat: number; maxCalls: number; maxTokens: number };
export type GuardState = { total: number; tokens: number; lastFp: string; repeat: number; recent: { fp: string; out: string }[] };
export function newState(): GuardState { return { total: 0, tokens: 0, lastFp: "", repeat: 0, recent: [] }; }
export function resetState(s: GuardState): void { s.total = 0; s.tokens = 0; s.lastFp = ""; s.repeat = 0; s.recent = []; }
export function forgetLoops(s: GuardState): void { s.lastFp = ""; s.repeat = 0; s.recent = []; }
// Loop NO consecutivo (A,B,A,B…): la racha de `repeat` no lo ve. Se guarda (llamada, hash de su
// salida) de las últimas 4×maxRepeat llamadas; si las últimas maxRepeat veces que se corrió ESTA
// llamada devolvieron lo mismo, repetirla no aporta nada. Un poll cuya salida cambia no se bloquea.
export function recordResult(s: GuardState, toolName: string, input: unknown, output: string, lim: Limits): void {
  if (lim.maxRepeat <= 0) return;
  s.recent.push({ fp: fingerprint(toolName, input), out: createHash("sha1").update(output).digest("hex") });
  if (s.recent.length > 4 * lim.maxRepeat) s.recent.shift();
}

// JSON con claves ordenadas → fingerprint estable sin importar el orden de las props del input.
function stableStringify(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(stableStringify).join(",") + "]";
  const o = v as Record<string, unknown>;
  return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + stableStringify(o[k])).join(",") + "}";
}
export function fingerprint(toolName: string, input: unknown): string {
  return toolName + "\0" + stableStringify(input);
}
export function tokensOf(usage: unknown): number {
  if (!usage || typeof usage !== "object") return 0;
  const u = usage as Record<string, unknown>;
  const n = u.totalTokens ?? u.total_tokens ??
    ((Number(u.inputTokens ?? u.input_tokens ?? 0) || 0) + (Number(u.outputTokens ?? u.output_tokens ?? 0) || 0));
  const v = Number(n);
  return Number.isFinite(v) ? v : 0;
}

export function checkLimits(s: GuardState, toolName: string, input: unknown, lim: Limits): { block: boolean; reason?: string } {
  const fp = fingerprint(toolName, input);
  s.repeat = fp === s.lastFp ? s.repeat + 1 : 1;
  s.lastFp = fp;
  if (lim.maxRepeat > 0 && s.repeat >= lim.maxRepeat)
    return { block: true, reason: `GEKKO: ${s.repeat} llamadas idénticas a ${toolName} — probable loop; parar y re-planear (scope.md). Cambiá el comando para continuar.` };
  if (lim.maxRepeat > 0) {
    const mine = s.recent.filter((r) => r.fp === fp).slice(-lim.maxRepeat);
    if (mine.length === lim.maxRepeat && mine.every((r) => r.out === mine[0].out))
      return { block: true, reason: `GEKKO: ${toolName} ya devolvió ${lim.maxRepeat} veces la MISMA salida en las últimas ${4 * lim.maxRepeat} llamadas — loop (aunque no sea consecutivo); parar y re-planear (scope.md). Cambiá el comando para continuar.` };
  }
  s.total += 1;
  if (lim.maxCalls > 0 && s.total > lim.maxCalls)
    return { block: true, reason: `GEKKO: límite de ${lim.maxCalls} tool-calls/sesión alcanzado (GEKKO_MAX_CALLS). Revisá el progreso antes de seguir.` };
  if (lim.maxTokens > 0 && s.tokens > lim.maxTokens)
    return { block: true, reason: `GEKKO: límite de ${lim.maxTokens} tokens/sesión alcanzado (GEKKO_MAX_TOKENS).` };
  return { block: false };
}
export function intEnv(name: string, dflt: number): number {
  const raw = process.env[name];
  if (raw === undefined) return dflt;
  const n = parseInt(raw, 10);
  return Number.isFinite(n) && n >= 0 ? n : dflt;
}
