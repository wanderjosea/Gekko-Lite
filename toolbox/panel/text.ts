// Saneado del texto visible (AC13–AC15) y ancho en celdas de terminal.


// Visible data never carries terminal control/escape sequences (AC13).
// CSI con cualquier byte de parámetro (ECMA-48: 0x30–0x3F), C0, DEL, C1, bidi y zero-width fuera.
// Por defecto (spec 008 AC20) también \t \r \n: quien renderiza UNA línea no puede recibir un salto.
// keepWs=true conserva \t y \n para los llamadores multilínea (captura de pane, preview de tool);
// el CR se quita siempre: sobrescribe la línea.
export const FORMAT_CH = /[\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/gu; // bidi, ancho cero, LS/PS, BOM, interlineales, tags
export function stripControl(text: string, keepWs = false): string {
  // eslint-disable-next-line no-control-regex
  const t = text.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "").replace(keepWs ? /[\x00-\x08\x0b-\x1f\x7f-\x9f]/g : /[\x00-\x1f\x7f-\x9f]/g, "");
  return t.replace(FORMAT_CH, "");
}
// Texto que ocupa UNA línea en pantalla: un LF o un TAB dejarían forjar otra línea del panel (el
// sidebar parte por "\n") o descuadrarla. Sin redacción: el diálogo de scope debe mostrar el host.
export function oneLine(text: string): string { return stripControl(text.replace(/[\n\t]+/g, " ")); } // LF/TAB a espacio ANTES del strip: por defecto los borra
// The summary uses controlled labels + sanitized paths; it never interpolates commands,
// args, flags, file content, tokens or pane output (AC13). Redacts obvious secret shapes
// from fixtures so a summary cannot leak them.
// Dos pasadas, sin distinguir mayúsculas: (1) el valor de `nombre=valor` / `nombre: valor` cuando el
// nombre CONTIENE una palabra de credencial (db_password, api_token, X-Api-Key) — el nombre queda,
// el sufijo va acotado para no hacer backtracking cuadrático; (2) corridas con forma de token: 32
// caracteres de una misma familia (base64url o base64 clásico) y todo lo que sigue pegado. Dos
// familias y no una clase única: así una ruta que mezcla `/` con `-`/`_` no se tapa entera.
// Tras la comilla de cierre el valor sigue hasta el espacio: para el shell `'ab'cd` es una sola palabra.
const KV_RE = /((?:pass|pwd|secret|token|hash|key|authorization)[\w-]{0,64}["']?\s*[=:]{1,2}>?\s*)(?:(?:"[^"]*"|'[^']*')+\S*|(?:(?:bearer|basic)\s+)?\S+)/gi;
const SECRET_RE = /\b(?:[\w-]{32}|[A-Za-z0-9+/]{32})[A-Za-z0-9+/_-]*={0,2}/g;
export function redactSummary(text: string, keepWs = false): string { return stripControl(text, keepWs).replace(KV_RE, "$1[REDACTED]").replace(SECRET_RE, "[REDACTED]"); }

// Width in terminal cells (shortcut: East-Asian wide/emoji ranges and zero-width marks only, not the full
// wcwidth table; upgrade if a real terminal disagrees).
const cw = (ch: string): number => {
  const c = ch.codePointAt(0)!;
  if (c < 0x300) return 1;
  if ((c >= 0x300 && c <= 0x36f) || (c >= 0xfe00 && c <= 0xfe0f) || c === 0x200d) return 0;
  return (c >= 0x1100 && c <= 0x115f) || (c >= 0x2e80 && c <= 0xa4cf) || (c >= 0xac00 && c <= 0xd7a3) || (c >= 0xf900 && c <= 0xfaff)
    || (c >= 0xfe30 && c <= 0xfe6f) || (c >= 0xff00 && c <= 0xff60) || (c >= 0xffe0 && c <= 0xffe6) || (c >= 0x1f300 && c <= 0x1f64f)
    || (c >= 0x1f900 && c <= 0x1f9ff) || (c >= 0x20000 && c <= 0x3fffd) ? 2 : 1;
};
export const cells = (s: string): number => { let n = 0; for (const ch of s) n += cw(ch); return n; };
export function fit(s: string, w: number): string {
  if (cells(s) <= w) return s;
  if (w <= 0) return "";
  let out = "", n = 0;
  for (const ch of s) { const k = cw(ch); if (n + k > w - 1) break; out += ch; n += k; }
  return out + "…";
}
export const vlen = (s: string): number => cells(s.replace(/\x1b\[[0-9;]*m/g, ""));
