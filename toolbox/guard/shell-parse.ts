// Lectura de una línea de shell como la ejecutaría bash: tramos, comillas, envoltorios, llaves y globs.
import { basename } from "node:path";

// ── Lectura de un comando de shell por palabras (la comparten REQ-BRK-008, 009 y 010) ──
// Un tramo es lo que hay entre separadores FUERA de comillas (`; & | ( ) $(` y el salto de línea): sus palabras ya sin
// comillas y los destinos de sus redirecciones de salida. Una palabra entre comillas es un DATO, no un comando. Un heredoc
// lee su cuerpo línea por línea como comandos (cada línea con su propio estado de comillas: una comilla suelta en el cuerpo
// no esconde lo que sigue). Con una comilla sin cerrar se relee sin comillas (sobre-aproxima: nunca deja pasar de más).
// `after` es el separador que precede al tramo ("" al inicio, `;` `&&` `|` `(` `$(` salto…); `hereStrings` los `<<< texto`.
export type ShellSegment = { words: string[]; outputs: string[]; inputs: string[]; hereStrings: string[]; after: string };
export const MAX_NESTING = 5; // `sh -c "sh -c '…'"` y `$( … )` entre comillas dobles se leen hasta esta profundidad; más adentro, sin comillas
function trimLeadingTabs(line: string): string { let at = 0; while (line[at] === "\t") at++; return line.slice(at); }
// El `)` que cierra un `$(` cuyo cuerpo empieza en `from`: salta `'…'`, `"…"` (con sus `$(` anidados) y `\x`. null = el cuerpo trae un
// `case` o un `#` (su `)` o su comentario desincronizan el conteo): se relee sin comillas, la vía conservadora. -1 = sin cerrar.
function closingParen(text: string, from: number): number | null {
  const open: ("(" | '"')[] = ["("];
  for (let at = from; at < text.length; at++) {
    const char = text[at], inQuotes = open[open.length - 1] === '"';
    if (char === "\\") at++;
    else if (char === "'" && !inQuotes) { at = text.indexOf("'", at + 1); if (at < 0) return -1; }
    else if (char === '"') { if (inQuotes) open.pop(); else open.push('"'); }
    else if (char === "$" && text[at + 1] === "(") { open.push("("); at++; }
    else if (char === "(" && !inQuotes) open.push("(");
    else if (char === ")" && !inQuotes) {
      open.pop();
      if (open.length === 0) return /(?:^|[\s;&|(])case\s|(?:^|\s)#/.test(text.slice(from, at)) ? null : at;
    }
  }
  return -1;
}
// El carácter que un escape de `$'…'` (en `text[at]`, tras la barra) dice, y dónde sigue el texto: `\xHH`, `\NNN`, `\uHHHH`, `\UHHHHHHHH`
// y los de una letra; cualquier otro, el carácter mismo.
const SIMPLE_ESCAPES: Readonly<Record<string, string>> = { a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v" };
function decodeAnsiCEscape(text: string, at: number): { char: string; next: number } {
  const kind = text[at];
  const numeric = kind === "x" ? { digits: /^[0-9a-fA-F]{1,2}/, radix: 16, skip: 1 } : kind === "u" ? { digits: /^[0-9a-fA-F]{1,4}/, radix: 16, skip: 1 }
    : kind === "U" ? { digits: /^[0-9a-fA-F]{1,8}/, radix: 16, skip: 1 } : /[0-7]/.test(kind) ? { digits: /^[0-7]{1,3}/, radix: 8, skip: 0 } : null;
  const hit = numeric?.digits.exec(text.slice(at + numeric.skip, at + numeric.skip + 8));
  if (numeric && hit) {
    const code = parseInt(hit[0], numeric.radix);
    return { char: code <= 0x10ffff ? String.fromCodePoint(code) : "", next: at + numeric.skip + hit[0].length };
  }
  return { char: SIMPLE_ESCAPES[kind] ?? kind, next: at + 1 };
}
function scanShell(text: string, quoted: boolean, depth: number): ShellSegment[] | null {
  const segments: ShellSegment[] = [];
  const heredocs: { delimiter: string; strip: boolean }[] = [];
  let words: string[] = [], outputs: string[] = [], inputs: string[] = [], hereStrings: string[] = [], after = "";
  let word = "", inWord = false, plain = true; // plain: ninguna parte de la palabra vino entre comillas
  let redirect: "out" | "fd-out" | "in" | "here" | "heredoc" | null = null, heredocStrip = false;
  const endWord = () => {
    if (!inWord) return;
    if (redirect === "out" || (redirect === "fd-out" && !/^(?:\d+|-)$/.test(word))) outputs.push(word);
    else if (redirect === "in") inputs.push(word);
    else if (redirect === "heredoc") heredocs.push({ delimiter: word, strip: heredocStrip });
    else if (redirect === "here") hereStrings.push(word);
    else if (redirect === null && !(plain && (word === "{" || word === "}"))) words.push(word);
    redirect = null; word = ""; inWord = false; plain = true;
  };
  const endSegment = (separator = "") => {
    endWord();
    if (words.length > 0 || outputs.length > 0 || inputs.length > 0) segments.push({ words, outputs, inputs, hereStrings, after });
    words = []; outputs = []; inputs = []; hereStrings = []; redirect = null; after = separator;
  };
  const dropFileDescriptor = () => { if (inWord && plain && /^\d+$/.test(word)) { word = ""; inWord = false; } else endWord(); };
  let at = 0;
  while (at < text.length) {
    const char = text[at];
    if (char === "\\") {
      if (text[at + 1] !== "\n" && at + 1 < text.length) { word += text[at + 1]; inWord = true; plain = false; }
      at += 2; continue;
    }
    if (quoted && char === "'") {
      const close = text.indexOf("'", at + 1);
      if (close < 0) return null;
      word += text.slice(at + 1, close); inWord = true; plain = false; at = close + 1; continue;
    }
    if (quoted && char === "$" && text[at + 1] === "'") { // $'…': el `\` escapa
      let end = at + 2;
      while (end < text.length && text[end] !== "'") {
        if (text[end] === "\\" && end + 1 < text.length) { const escape = decodeAnsiCEscape(text, end + 1); word += escape.char; end = escape.next; } else word += text[end++];
      }
      if (end >= text.length) return null;
      inWord = true; plain = false; at = end + 1; continue;
    }
    if (quoted && char === "$" && text[at + 1] === '"') { at++; continue; } // `$"…"`: traducción de locale, para el guard es `"…"`
    if (quoted && char === '"') { // dentro de comillas dobles `$(…)` y los backticks SÍ se ejecutan: se leen como comandos aparte
      inWord = true; plain = false;
      let end = at + 1;
      for (;;) {
        if (end >= text.length) return null;
        const inner = text[end];
        if (inner === '"') break;
        if (inner === "\\" && end + 1 < text.length) { word += text[end + 1]; end += 2; continue; }
        if (inner === "`" || (inner === "$" && text[end + 1] === "(")) {
          const open = inner === "`" ? end + 1 : end + 2;
          const close = inner === "`" ? text.indexOf("`", open) : closingParen(text, open);
          if (close === null) return null;
          segments.push(...shellSegments(text.slice(open, close < 0 ? text.length : close), depth + 1));
          end = close < 0 ? text.length : close + 1; continue;
        }
        word += inner; end++;
      }
      at = end + 1; continue;
    }
    if (!quoted && (char === "'" || char === '"')) { at++; continue; }
    if (char === " " || char === "\t" || char === "\r") { endWord(); at++; continue; }
    if (char === "\n") {
      endSegment("\n"); at++;
      for (const { delimiter, strip } of heredocs.splice(0)) {
        while (at < text.length) {
          const lineEnd = text.indexOf("\n", at) < 0 ? text.length : text.indexOf("\n", at);
          const line = text.slice(at, lineEnd); at = lineEnd + 1;
          if ((strip ? trimLeadingTabs(line) : line) === delimiter) break;
          segments.push(...shellSegments(line, depth + 1));
        }
      }
      continue;
    }
    if (char === "#" && quoted && !inWord) { const lineEnd = text.indexOf("\n", at); at = lineEnd < 0 ? text.length : lineEnd; continue; }
    if (char === "$" && text[at + 1] === "(") { endSegment("$("); at += 2; continue; }
    if (char === ";" || char === "|" || char === "(" || char === ")" || char === "`") { endSegment(char); at++; continue; }
    if (char === "&") {
      if (text[at + 1] === ">") { endWord(); redirect = "out"; at += text[at + 2] === ">" ? 3 : 2; }
      else if (text[at + 1] === "&") { endSegment("&&"); at += 2; }
      else { endSegment("&"); at++; }
      continue;
    }
    if (char === ">") {
      dropFileDescriptor(); at++;
      if (text[at] === ">" || text[at] === "|") { redirect = "out"; at++; }
      else if (text[at] === "&") { redirect = "fd-out"; at++; }
      else redirect = "out";
      continue;
    }
    if (char === "<") {
      dropFileDescriptor();
      if (text.startsWith("<<<", at)) { redirect = "here"; at += 3; }
      else if (text.startsWith("<<", at)) { heredocStrip = text[at + 2] === "-"; redirect = "heredoc"; at += heredocStrip ? 3 : 2; }
      else if (text[at + 1] === "(") at++;
      else { redirect = "in"; at += text[at + 1] === "&" ? 2 : 1; }
      continue;
    }
    word += char; inWord = true; at++;
  }
  endSegment();
  return segments;
}
export function shellSegments(text: string, depth = 0): ShellSegment[] {
  return (depth < MAX_NESTING ? scanShell(text, true, depth) : null) ?? scanShell(text, false, depth)!;
}

// El comando de un tramo: tras las asignaciones `VAR=…`, las palabras de control (`! coproc if then …`) y los envoltorios
// (sudo, env, xargs, timeout…) con TODAS sus opciones (las que llevan valor, también el valor).
export type Command = { name: string; args: string[]; assigns: string[]; chdir?: string }; // chdir: `env -C dir` / `--chdir=dir`
export const ASSIGNMENT = /^[A-Za-z_]\w*=/;
const CONTROL_WORDS: ReadonlySet<string> = new Set(["!", "coproc", "if", "elif", "then", "else", "do", "while", "until"]);
type Wrapper = { valueOptions: string[]; operands: number; lookupOptions?: string[] };
const WRAPPERS: ReadonlyMap<string, Wrapper> = new Map([
  ["sudo", { valueOptions: ["-u", "-g", "-h", "-p", "-C", "-r", "-t", "-U", "-D", "-R", "-T"], operands: 0 }], ["doas", { valueOptions: ["-u", "-C"], operands: 0 }],
  ["env", { valueOptions: ["-u", "-C", "-S", "--chdir", "--split-string", "--unset"], operands: 0 }], ["xargs", { valueOptions: ["-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a"], operands: 0 }],
  ["timeout", { valueOptions: ["-s", "-k"], operands: 1 }], ["nice", { valueOptions: ["-n"], operands: 0 }], ["ionice", { valueOptions: ["-c", "-n", "-p", "-t"], operands: 0 }],
  ["stdbuf", { valueOptions: ["-i", "-o", "-e"], operands: 0 }], ["watch", { valueOptions: ["-n"], operands: 0 }], ["command", { valueOptions: [], operands: 0, lookupOptions: ["-v", "-V"] }],
  ...["exec", "nohup", "time", "setsid", "eval"].map((name): [string, Wrapper] => [name, { valueOptions: [], operands: 0 }]),
]);
// El valor de `env -S 'docker ps'` / `-Sdocker` / `--split-string=…`: env lo parte y lo ejecuta, así que es el comando.
function splitStringValue(words: string[], at: number): string | null {
  if (words[at] === "-S" || words[at] === "--split-string") return words[at + 1] ?? null;
  if (words[at].startsWith("--split-string=")) return words[at].slice("--split-string=".length);
  return /^-S./.test(words[at]) ? words[at].slice(2) : null;
}
export function commandOf(words: string[]): Command | null {
  const assigns: string[] = [];
  let chdir: string | undefined;
  let at = 0;
  while (at < words.length) {
    if (ASSIGNMENT.test(words[at])) { assigns.push(words[at++]); continue; }
    if (CONTROL_WORDS.has(words[at])) { at++; continue; }
    const wrapper = WRAPPERS.get(basename(words[at]));
    if (wrapper === undefined) break;
    const wrapperAt = at++;
    for (let operands = wrapper.operands; at < words.length;) {
      const next = words[at];
      if (next === "--") { at++; break; }
      if (ASSIGNMENT.test(next)) { assigns.push(next); at++; continue; }
      if (next.length > 1 && next.startsWith("-")) {
        if (wrapper.lookupOptions?.includes(next)) return null;
        if (basename(words[wrapperAt]) === "env") {
          const script = splitStringValue(words, at);
          if (script !== null) return { name: script, args: words.slice(at + (/^(?:-S|--split-string)$/.test(next) ? 2 : 1)), assigns, chdir };
          if (next === "-C" || next === "--chdir") chdir = words[at + 1];
          else if (next.startsWith("--chdir=")) chdir = next.slice("--chdir=".length);
        }
        at += wrapper.valueOptions.includes(next) ? 2 : 1; continue;
      }
      if (operands > 0) { operands--; at++; continue; }
      break;
    }
  }
  if (at < words.length) return { name: words[at], args: words.slice(at + 1), assigns, chdir };
  return assigns.length > 0 ? { name: "", args: [], assigns } : null;
}
// Los comandos de un texto, incluido lo que una shell o `eval` recibe como cadena (`sh -c "…"`, `bash -c -- '…'`, `bash <<< '…'`,
// `env -S '…'`, `script -c '…'`, `sg grupo -c '…'`, `tmux new-window '…'`) y la palabra que `${IFS}` parte (`docker${IFS}ps`).
export const SHELL_NAME = /^(?:ba|da|z|k|a)?sh$|^su$/;
export const DASH_C_CARRIER = /^(?:script|sg)$/;
export const IFS_EXPANSION = /\$\{IFS\}|\$IFS\b/g;
const TMUX_VALUE_FLAGS: ReadonlySet<string> = new Set(["-L", "-S", "-f", "-c", "-T"]);
const TMUX_SHELL_COMMANDS: ReadonlySet<string> = new Set(["new-window", "neww", "new-session", "new", "split-window", "splitw", "run-shell", "run", "respawn-pane", "respawn-window"]);
const TMUX_SHELL_COMMAND_VALUE_FLAGS: ReadonlySet<string> = new Set(["-t", "-c", "-n", "-e", "-F", "-s", "-x", "-y", "-l", "-p"]);
// El subcomando de un `tmux` (tras sus opciones globales) y sus argumentos.
export function tmuxSubcommand(args: string[]): { name: string; rest: string[] } {
  let at = 0;
  while (at < args.length && args[at].startsWith("-")) at += TMUX_VALUE_FLAGS.has(args[at]) ? 2 : 1;
  return { name: args[at] ?? "", rest: args.slice(at + 1) };
}
// El texto que tmux le da a `sh -c`: lo que queda tras las opciones del subcomando (`run-shell -d 5 'cmd'`: `-d` lleva valor sólo ahí).
export function tmuxShellText({ name, rest }: { name: string; rest: string[] }): string | null {
  if (!TMUX_SHELL_COMMANDS.has(name)) return null;
  const valueFlags = name === "run-shell" || name === "run" ? new Set([...TMUX_SHELL_COMMAND_VALUE_FLAGS, "-d"]) : TMUX_SHELL_COMMAND_VALUE_FLAGS;
  let at = 0;
  while (at < rest.length && rest[at].startsWith("-") && rest[at] !== "--") at += valueFlags.has(rest[at]) ? 2 : 1;
  return rest.slice(at + (rest[at] === "--" ? 1 : 0)).join(" ");
}
export function dashCScript(args: string[]): string | undefined {
  const dashC = args.findIndex((arg) => /^-\w*c$/.test(arg));
  return dashC < 0 ? undefined : args[dashC + 1] === "--" ? args[dashC + 2] : args[dashC + 1];
}
export const COPIES_FILES: ReadonlySet<string> = new Set(["cp", "ln", "install"]);
// Llaves `{a,b}` (el primer grupo cerrado con coma, hasta 16 alternativas, un solo nivel) y glob (`?`, `*`, `[…]`) de una palabra:
// la forma que bash ejecutaría o escribiría, sin ser una shell (REQ-BRK-009/010; el resto va al Límite).
const MAX_BRACE_ALTERNATIVES = 16;
export function expandBraces(word: string): string[] {
  const groups: { open: number; commas: number[] }[] = [];
  for (let at = 0; at < word.length; at++) {
    if (word[at] === "{") groups.push({ open: at, commas: [] });
    else if (word[at] === "," && groups.length > 0) groups[groups.length - 1].commas.push(at);
    else if (word[at] === "}" && groups.length > 0) {
      const { open, commas } = groups.pop()!;
      if (commas.length === 0) continue;
      const bounds = [open, ...commas, at];
      return bounds.slice(0, -1).slice(0, MAX_BRACE_ALTERNATIVES).map((from, k) => word.slice(0, open) + word.slice(from + 1, bounds[k + 1]) + word.slice(at + 1));
    }
  }
  return [word];
}
export const HAS_GLOB = /[?*]|\[[^\]]+\]/;
export function globRegExp(glob: string): RegExp | null {
  const source = glob.replace(/\*+/g, "*").split(/(\*|\?|\[[^\]]+\])/).map((part) =>
    part === "*" ? "[^/]*" : part === "?" ? "[^/]" : part.length > 1 && part.startsWith("[") ? part.replace(/^\[!/, "[^") : part.replace(/[.+^${}()|\\\]\[]/g, "\\$&")).join("");
  try { return new RegExp(`^${source}$`); } catch { return null; } // una clase mal formada (`[z-a]`) no calza con nada
}
// `bash` y el comando de `session_new` corren en el HOST; el texto de `session_send` va a lo que corra en el panel (casi siempre
// una shell del objetivo): ahí `docker` y `iptables` son técnicas válidas dentro del scope, y no se miran (GAP-79).
export const HOST_SHELL_TOOLS = new Set(["bash", "session_new"]);
export const SHELL_TOOLS = new Set(["bash", "session_new", "session_send"]);
export function shellText(tool: string, input: Record<string, unknown>): string {
  const field = tool === "session_send" ? input.input : input.command; // `name` de una sesión no es un comando
  return typeof field === "string" ? field : "";
}
export const operandsOf = (args: string[]): string[] => {
  const endOfOptions = args.indexOf("--");
  return args.filter((arg, k) => arg !== "" && k !== endOfOptions && (endOfOptions >= 0 && k > endOfOptions ? true : !arg.startsWith("-")));
};
export const optionValues = (args: string[], shortFlags: string, longFlags: string[]): string[] => args.flatMap((arg, k) => {
  if (longFlags.includes(arg)) return [args[k + 1] ?? ""];
  const joined = longFlags.find((flag) => arg.startsWith(flag + "="));
  if (joined !== undefined) return [arg.slice(joined.length + 1)];
  return /^-[A-Za-z]+$/.test(arg) && shortFlags.includes(arg[arg.length - 1]) ? [args[k + 1] ?? ""] : [];
});
