// KB verificada por huella (spec 020, REQ-FW-009..014).
import { readFileSync, realpathSync } from "node:fs";
import { createHash } from "node:crypto";
import { isAbsolute, resolve } from "node:path";
import { DELIM_RE, KB_CLOSE, KB_OPEN, processContent, wrap } from "./firewall.ts";

// Única excepción a «toda lectura va cercada»: un `read` de una entrada de KB cuya huella figura sin señal en el
// manifiesto sellado por quien lanzó a Pi. Ante cualquier duda devuelve null = el camino de siempre. Nunca lanzan.
export type KbTrust = { roots: string[]; verified: Set<string> };
type KbIo = { readFile: (p: string) => Buffer; realpath: (p: string) => string };
const KB_IO: KbIo = { readFile: (p) => readFileSync(p), realpath: (p) => realpathSync(p) };
const sha256hex = (b: Buffer) => createHash("sha256").update(b).digest("hex");
// shortcut: topes fijos (manifiesto 8 MB, entrada 1 MiB); subirlos si la KB crece hasta rozarlos (hoy: ~100 KB y <200 KB).
const KB_MANIFEST_MAX = 8 * 1024 * 1024, KB_ENTRY_MAX = 1024 * 1024;
// Nota de continuación que agrega el `read` de Pi (copiada de Pi 1.5.0): forma fija, sólo dígitos.
const KB_PI_NOTE = /\n\n\[(?:Showing lines \d+-\d+ of \d+(?: \([^)\n]{1,20} limit\))?|\d+ more lines in file)\. Use offset=\d+ to continue\.\]$/;
export function loadKbTrust(env: { manifest?: string; pin?: string; fence?: string }, io: KbIo = KB_IO): KbTrust | null {
  try {
    if (/^(?:1|true|yes)$/i.test(env.fence ?? "")) return null;
    if (!env.manifest || !/^[0-9a-f]{64}$/i.test(env.pin ?? "")) return null;
    const raw = io.readFile(env.manifest);
    if (raw.length > KB_MANIFEST_MAX || sha256hex(raw) !== env.pin!.toLowerCase()) return null;
    const m = JSON.parse(raw.toString("utf8")) as { version?: unknown; roots?: unknown; entries?: unknown };
    if (m.version !== 1 || !Array.isArray(m.roots) || !m.roots.every((r) => typeof r === "string" && isAbsolute(r))) return null;
    if (typeof m.entries !== "object" || m.entries === null || Array.isArray(m.entries)) return null;
    const roots = (m.roots as string[]).flatMap((r) => { try { return [io.realpath(r)]; } catch { return []; } });
    if (!roots.length) return null;
    const verified = new Set<string>();
    for (const [hash, e] of Object.entries(m.entries as Record<string, { flagged?: unknown } | null>))
      if (/^[0-9a-f]{64}$/.test(hash) && e?.flagged === false) verified.add(hash);
    return { roots, verified };
  } catch { return null; }
}
export function kbVerifiedRead(kb: KbTrust | null, toolName: string, input: Record<string, unknown>,
  content: Array<{ type?: string; text?: string }> | undefined, cwd: string, io: KbIo = KB_IO): string | null {
  try {
    if (kb === null || toolName !== "read" || typeof input.path !== "string" || !input.path) return null;
    if (!content?.length || !content.every((c) => c?.type === "text" && typeof c.text === "string")) return null;
    const rp = io.realpath(isAbsolute(input.path) ? input.path : resolve(cwd, input.path));
    if (!kb.roots.some((r) => rp.startsWith(r + "/"))) return null;
    const buf = io.readFile(rp);
    if (buf.length > KB_ENTRY_MAX || !kb.verified.has(sha256hex(buf))) return null;
    // El texto que entregó Pi tiene que ser un tramo del contenido recién comprobado: cierra la ventana entre su lectura y ésta.
    const delivered = content.map((c) => c.text!).join("\n");
    const body = delivered.replace(KB_PI_NOTE, "");
    return body.length > 0 && buf.toString("utf8").includes(body) ? delivered : null;
  } catch { return null; }
}
export function kbWrap(text: string): string {
  return `${KB_OPEN}\n${text}\n${KB_CLOSE}`;
}
// Una lectura cercada no altera el texto SALVO las cadenas con forma de delimitador (no se pueden
// dejar: romperían el cerco). Si las hubo, se le dice al modelo — sin el aviso, un `edit` con el
// texto que vio falla sin explicación (pasa al leer el propio guard o scope.md).
export function fenceNote(content: Array<{ type?: string; text?: string }>): string | null {
  const n = content.reduce((acc, c) => acc + (c?.type === "text" ? (c.text ?? "").match(DELIM_RE)?.length ?? 0 : 0), 0);
  return n ? `[GEKKO] Este archivo contiene ${n} cadena(s) con forma de delimitador, mostradas arriba como [STRIPPED-DELIMITER]. El archivo en disco NO cambió. Para editar esas líneas usá bash (sed/python); un edit con el texto mostrado no va a matchear.` : null;
}

export function sanitizeContent(
  content: Array<{ type?: string; text?: string }>, fenceOnly = false,
): { content: Array<{ type: string; text?: string }>; failed: boolean } {
  try {
    const out = content.map((c) => (c.type === "text" ? { ...c, text: fenceOnly ? wrap(c.text!) : processContent(c.text!) } : c));
    return { content: out as Array<{ type: string; text?: string }>, failed: false };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return { content: [{ type: "text", text: `[GEKKO: el firewall falló al sanitizar esta salida (${msg}) — contenido retenido por seguridad (fail-closed)]` }], failed: true };
  }
}
