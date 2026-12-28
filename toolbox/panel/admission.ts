// Clasificación de cambios y confirmación según el modo; gates extra pedidos por el operador (AC04).
import { HYPHEN_HOST_IP_RE, PREFIXED_HOST_IP_RE, TARGET_RE, ipIntToDotted, listMatches, parseTarget, shortIpv4Matches } from "../guard/scope.ts";


// Slots into the guard pipeline AFTER prohibitions/scope (deny-wins) and BEFORE limits
// (plan §3 order). Only the three agreed change-types + brute-force are handled here;
// everything else is "other" and left to the existing guard stages.
export type ChangeClass =
  | "account" | "password" | "binary-upload" | "bruteforce" | "lateral"
  | "persistence" | "cred-dump" | "service-control" | "log-cleanup" | "other";
export type Admission = { action: "allow" | "confirm" | "block"; cls: ChangeClass; reason: string };
export type Authorization = { target: string; action: ChangeClass; until: number }; // until = epoch ms; no secrets

// Explicit, supported patterns for the COMMON documented vectors — NOT an exhaustive classifier.
// A regex does not prove semantic safety (plan §3/§7): the durable backstop is the container +
// egress allowlist, not this gate. The design response to that limit is fail-closed on uncertain
// ATTRIBUTION (below), not an ever-growing pattern list. Each matched class is gated independently.
// COMMAND-POSITION anchor (CMD): a sensitive verb counts ONLY when it STARTS a command - string
// start, after a shell separator, after sudo/doas/env VAR=, or as a path into a real bin dir
// (/bin, /sbin, /usr/bin, /usr/sbin, /usr/local/{bin,sbin}). This stops a sensitive word that is
// merely an ARGUMENT or PATH from being misread as the mutating command - the read-FP fix (plan 6):
// `cat /etc/passwd`, `grep useradd`, `less /var/log/useradd.log`, `curl .../upload.php` are reads/
// args, not account/password/upload actions, and must NOT block (empirically confirmed in F2).
const CMD = String.raw`(?:^|[;&|\n\r][^\S\n\r]*|\bsudo\s+|\bdoas\s+|\benv\s+\S+=\S+\s+|/(?:usr/)?(?:local/)?s?bin/)`;
const ACCOUNT_RE = new RegExp(
  CMD + String.raw`(?:useradd|userdel|adduser|deluser|usermod\b[^\n]*-aG|gpasswd\b[^\n]*-a|New-LocalUser|Remove-LocalUser|Add-LocalGroupMember|net\s+user\s+\S+(?:\s+\S+)?\s+(?:/add|/delete|/active)|net\s+localgroup\b[^\n]*/add|dscl\b[^\n]*-(?:create|delete)\b[^\n]*/Users)`,
  "i",
);
// `net user <u> <pw>` sets a password, but a 2nd token starting with - or / is a FLAG (e.g.
// `net user administrator /domain` is ENUMERATION) -> excluded, so enumeration never blocks.
const PASSWORD_RE = new RegExp(
  CMD + String.raw`(?:passwd\b(?!\s*-S)|chpasswd\b|net\s+user\s+\S+\s+(?![-/])\S+|Set-LocalUser\b[^\n]*-Password|usermod\b[^\n]*(?:-p|--password))`,
  "i",
);
// bare `upload` dropped (it matched upload.php, file-upload, ...): real upload vectors all carry an
// executable extension or a specific tool+flag, far lower-FP than the bare word.
const BINARY_UPLOAD_RE = new RegExp(
  CMD + String.raw`(?:put\s+\S+\.(?:exe|dll|elf|bin|so|ps1|sh|py)\b|certutil\b[^\n]*-urlcache|(?:scp|rsync)\b[^\n]*\.(?:exe|dll|elf|bin|so|sh|ps1|py)\b|(?:curl|wget)\b[^\n]*\.(?:exe|dll|elf|bin|so|ps1)\b|Invoke-WebRequest\b[^\n]*-OutFile)`,
  "i",
);
// BRUTE-FORCE is DENY-WINS (scope.md), unlike the account/password/upload UX gates — so it must NOT
// be evadable by a command wrapper. The old CMD-position anchor let `proxychains hydra …`,
// `timeout 300 hydra …`, `sudo -u svc hydra …`, `bash -c 'hydra …'`, `nice medusa …` all SLIP
// (verified fail-open: 5/6 wrappers). Fix: match the tool as a standalone SHELL WORD — a shell edge
// (start/space/separator/quote/∅) on each side — so it is caught behind any wrapper, but WITHOUT the
// false positives a bare \b adds inside URLs/paths/filenames (`curl .../hydra-status`, `/opt/hydra/x`,
// `hydra.log` — those neighbours are `-`/`/`/`.`, not shell edges). Residual, ACCEPTED FP (style.md
// "weight the costlier error"): the tool name as a bare read argument (`grep hydra`, `man medusa`)
// blocks — a safe operator stop, never a forwarded credential attack. The cme/nxc family keeps its
// password-list-flag requirement (so plain CME enumeration does not FP) on top of the shell-word edge.
const BFL = "(?:^|[\\s;&|('\"`])";          // left shell edge (command position)
// FIX-A2 (2º audit): the tool can also be invoked by PATH (`/usr/bin/hydra`, `./hydra`,
// `/opt/hydra/hydra`, `proxychains /usr/bin/hydra`) — the old CMD anchor caught /usr/bin/… but the
// shell-word edge dropped it (verified slip). BFP = an OPTIONAL executable-path prefix between the
// edge and the tool name. It does NOT re-introduce the URL false-positive that a bare `/` in BFL would:
// a prefix must START at a shell edge, so `curl http://h/hydra` (no edge before the URL path) is not
// matched, and the RIGHT edge (BFR) still kills `.../hydra-status`, `/opt/hydra/wordlist.txt`.
const BFP = String.raw`(?:[./][\w.+/-]*/)?`; // /usr/bin/ · ./ · ../ · /opt/x/  (ends in /)
const BFR = "(?=$|[\\s;&|)<>'\"`])";        // right shell edge (lookahead); `<`/`>`: una redirección pegada (`hydra>out`) también corta la palabra
// GAP-59: en POSICIÓN DE COMANDO (inicio, separador, sudo/doas) la herramienta cuenta también por ruta
// relativa, `~` o variable (tools/ · ~/ · $HOME/bin/) y por nombre variante (`thc-hydra`, `hydra.exe`).
// Sólo ahí: como argumento sería un FP nuevo de lectura (`cat tools/hydra`, `cd thc-hydra`). La familia
// cme/nxc queda fuera: ampliarla extendería a esas formas su FP de `-p <una contraseña>` (GAP-47).
const BFC = String.raw`(?:^|[;&|\n\r]|\b(?:sudo|doas)\s)[^\S\n\r]*(?:[\w.+~{}$/-]*/)?`; // sin saltos de línea tras el separador: `\s*` era cuadrático con muchas líneas vacías (GAP-88); el salto ya es un separador
const BRUTEFORCE_RE = new RegExp(
  BFL + BFP + String.raw`(?:hydra|medusa|ncrack|patator|kerbrute)` + BFR + "|" +
  BFC + String.raw`(?:thc-)?(?:hydra|medusa|ncrack|patator|kerbrute)(?:\.exe)?` + BFR + "|" +
  BFL + BFP + String.raw`(?:crackmapexec|cme|nxc|netexec)` + BFR + String.raw`[^\n]*\s-(?:P\s+\S+|p\s+(?:\S+,|\S+\.(?:txt|lst)))|` +
  BFL + BFP + String.raw`(?:smb_login|ssh_login)` + BFR + "|--password-spray\\b",
  "i",
);

// LATERAL MOVEMENT (AC04) — a CONFIRM gate, not deny-wins: moving to / executing on another host
// is "allowed but ask first" (the operator's own words). Scope (Gate A) still bounds it to the
// allowlist BEFORE this stage runs, so an OUT-of-scope host is hard-denied regardless of the box —
// "a scopes permitidos" is enforced by scope, never by this class. Ticking it ⇒ AGGRESSIVE auto-
// approves an attributable, in-scope lateral exec; default / untilled still confirms. Matches the
// documented remote-exec tooling (impacket exec family, evil-winrm / winrs, PS-Remoting, wmic
// /node:) in command position, plus a bare `*exec.py` (so `python3 psexec.py …` counts). NOT
// exhaustive — same stance as the other confirm gates; the durable backstop is the container.
const LATERAL_RE = new RegExp(
  CMD + String.raw`(?:ps|wmi|smb|at|dcom)exec(?:\.(?:py|exe))?\b` + "|" +
  String.raw`\b(?:ps|wmi|smb|at|dcom)exec\.py\b` + "|" +
  CMD + String.raw`(?:evil-winrm|winrs)\b` + "|" +
  String.raw`\b(?:Enter|New)-PSSession\b` + "|" +
  String.raw`\bwmic\b[^\n]*\s/node:`,
  "i",
);

// Mismo criterio que las clases de arriba: posición-de-comando, NO exhaustivo (el backstop duro es el
// contenedor + egress), fail-closed en atribución dudosa. Cada clase se gatea independiente.
// PERSISTENCE — cron/servicios/tareas/run-keys/implantes. `account` sólo cubría altas de usuario; esto
// cubre el resto de los mecanismos de persistencia. `crontab -l`/`-r` (listar/borrar) NO cuentan como alta.
// Un `-u <usuario>` delante no cambia la acción: se salta antes de mirarla (GAP-59).
const PERSISTENCE_RE = new RegExp(
  CMD + String.raw`(?:crontab\s+(?:-u\s*\S+\s+)?(?:-e\b|[^-]\S*)|systemctl\s+enable\b|sc\s+create\b|schtasks\b[^\n]*/create|New-Service\b|(?:New|Register)-ScheduledTask\w*\b|at\s+(?:now|\d))` + "|" +
  String.raw`\breg(?:\.exe)?\s+add\b[^\n]*\\(?:Run|RunOnce)\b`,
  "i",
);
// CRED-DUMP — volcado de credenciales (AD/host): secretsdump/DCSync/mimikatz/lsass. Toca el DC o LSASS;
// es "loot" pero intrusivo, por eso se gatea. Un `-just-dc` de impacket = DCSync.
const CRED_DUMP_RE = new RegExp(
  String.raw`\bsecretsdump(?:\.py)?\b` + "|" +                 // también la envoltura kali (impacket-secretsdump)
  CMD + String.raw`(?:mimikatz|pypykatz|lsassy|nanodump|procdump\b[^\n]*lsass)\b` + "|" +
  String.raw`\b(?:lsadump|sekurlsa)::\w+` + "|" +
  String.raw`\s-just-dc(?:-ntlm|-user)?\b` + "|" +
  String.raw`\breg(?:\.exe)?\s+save\b[^\n]*\b(?:sam|security|system)\b` + "|" +
  String.raw`\bcomsvcs\.dll\b[^\n]*MiniDump` + "|" +
  CMD + String.raw`(?:crackmapexec|cme|nxc|netexec)\b[^\n]*--(?:sam|lsa|ntds)\b`,
  "i",
);
// SERVICE-CONTROL — parar/reiniciar/deshabilitar servicios (riesgo de outage). `systemctl enable` es
// persistencia (arriba); stop/restart/disable/mask aquí.
const SERVICE_CTRL_RE = new RegExp(
  CMD + String.raw`(?:systemctl\s+(?:stop|restart|disable|mask)\b|service\s+\S+\s+(?:stop|restart)\b|sc\s+(?:stop|config|delete)\b|net\s+stop\b|iisreset\b|Stop-Service\b|Restart-Service\b|Set-Service\b)`,
  "i",
);
// LOG-CLEANUP — borrado/limpieza de logs (anti-forense). NUNCA auto-aprobable (integridad de evidencia,
// engagement-authz §3/§4): admitOne lo fuerza a confirm/block incluso en AGRESIVO con auth. Un `cat`/
// `tail` de un log NO cuenta (sólo borrado/truncado/redirección).
const LOG_CLEANUP_RE = new RegExp(
  CMD + String.raw`(?:wevtutil\s+cl\b|Clear-EventLog\b|journalctl\b[^\n]*--vacuum|history\s+-c\b|auditpol\b[^\n]*/clear|(?:rm|truncate|unlink|shred)\b[^\n]*/var/log/)` + "|" +
  String.raw`(?:>|>>)\s*/var/log/\S+`,
  "i",
);

// Returns EVERY change-class the command matches (not first-wins): a command that both adds an
// account and uploads a binary must satisfy BOTH gates, so one authorization can't cover a
// bundled second change-type.
export function classifyChanges(hay: string): ChangeClass[] {
  const out: ChangeClass[] = [];
  if (BRUTEFORCE_RE.test(hay)) out.push("bruteforce");
  if (LATERAL_RE.test(hay)) out.push("lateral");
  if (ACCOUNT_RE.test(hay)) out.push("account");
  if (BINARY_UPLOAD_RE.test(hay)) out.push("binary-upload");
  if (PASSWORD_RE.test(hay)) out.push("password");
  if (PERSISTENCE_RE.test(hay)) out.push("persistence");
  if (CRED_DUMP_RE.test(hay)) out.push("cred-dump");
  if (SERVICE_CTRL_RE.test(hay)) out.push("service-control");
  if (LOG_CLEANUP_RE.test(hay)) out.push("log-cleanup");
  return out;
}

// Archivos que el comando EJECUTA directo (`bash x.sh`, `source x.sh`, `./x.sh`), no los que sólo lee:
// el guard lee su cuerpo y lo clasifica (REQ-ADM-014). `bash -c '…'` ya lo cubre el clasificador (REQ-ADM-005).
const SCRIPT_SHELLS = new Set(["bash", "sh", "zsh", "dash", "ksh"]);
// Envoltorios y palabras clave del shell que preceden al comando real → sus flags que consumen un valor.
const SCRIPT_WRAPPERS: Record<string, string[]> = {
  sudo: ["-u", "-g"], doas: ["-u"], timeout: ["-k", "-s"], nice: ["-n"], env: ["-u"], xargs: ["-n", "-I", "-P", "-L", "-d", "-s"],
  proxychains: ["-f"], proxychains4: ["-f"], nohup: [], time: [], exec: [], eval: [],
  if: [], then: [], else: [], elif: [], do: [], while: [], until: [], "!": [], "{": [],
};
const SCRIPT_NOT_A_FILE = /^(?:python[\d.]*|perl|ruby|node|php|java)$/;
const baseName = (word: string) => word.slice(word.lastIndexOf("/") + 1);
// Quita las marcas de comillas/paréntesis de los bordes de una palabra. En bucle y no con una regex de `^[marcas]+|[marcas]+$`:
// esa es cuadrática con una palabra de comillas repetidas y colgaba el handler ~7 s con 100 kB (REQ-BRK-010, rendimiento).
const stripEdgeMarks = (word: string): string => {
  let start = 0, end = word.length;
  while (start < end && "'\"`($".includes(word[start])) start++;
  while (end > start && "'\"`)".includes(word[end - 1])) end--;
  return word.slice(start, end);
};
export function scriptRefs(hay: string): string[] {
  const refs: string[] = [];
  for (const segment of hay.split(/[;&|\n\r]+/)) {
    const words = segment.split(/\s+/).filter(Boolean).map(stripEdgeMarks);
    let i = 0, valued: string[] = [];
    while (i < words.length) {
      if (Object.hasOwn(SCRIPT_WRAPPERS, baseName(words[i]))) valued = SCRIPT_WRAPPERS[baseName(words[i++])];
      else if (valued.includes(words[i])) i += 2;
      else if (/^-|^\d+[smhd]?$|^\w+=/.test(words[i])) i++;
      else break;
    }
    const command = words[i];
    if (!command) continue;
    const name = baseName(command);
    if (SCRIPT_SHELLS.has(name)) {
      let j = i + 1;
      while (words[j]?.startsWith("-")) { if (/^-[a-z]*c[a-z]*$/.test(words[j])) { j = -1; break; } j += /^-[oO]$/.test(words[j]) ? 2 : 1; }
      if (j > 0 && words[j]) refs.push(words[j]);
    } else if (command === "source" || command === ".") {
      if (words[i + 1]) refs.push(words[i + 1]);
    } else if (command.includes("/") && !SCRIPT_NOT_A_FILE.test(name)) {
      refs.push(command);
    }
  }
  return refs;
}
export function classifyChange(hay: string): ChangeClass { return classifyChanges(hay)[0] ?? "other"; }

// A compound / multi-line / opaque command wrapping an unknown tool is NOT attributable to a
// single target+action, so AGGRESSIVE never auto-approves it (plan §3). It can still be confirmed
// by the operator — it just loses the confirmation skip. Newlines count: a multi-line string
// bundles separate commands and must never read as one attributable action. La sustitución de
// proceso `>(…)` / `<(…)` también lanza otro comando (GAP-60).
const COMPOUND_RE = /(?:[;&|]{1,2}|[\n\r]|\$\(|`|[<>]\(|\bxargs\b|\beval\b|\b(?:ba)?sh\s+-c\b|\|\s*(?:sh|bash)\b)/;
export function isAttributable(hay: string): boolean { return !COMPOUND_RE.test(hay); }

// The target is extracted from the COMMAND ONLY (not cwd/filenames/other fields), and only when
// it is UNAMBIGUOUS: zero or several distinct IPv4s → not attributable, so a stray authorized IP
// in an unrelated field can never satisfy attribution. Shares the 3A extractors (dot-prefixed host,
// hyphenated host, short dotted inet_aton) so encoded second targets break single-IP attribution.
export function targetIp(cmd: string): string | null {
  const legacy = [...new Set([...cmd.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)].map((m) => m[1]))];
  if (legacy.length !== 1) return null;
  const uniq = new Set<string>();
  let ambiguous = false;
  const addParsed = (r: { lo: number; hi: number } | "octal" | null) => {
    if (r === null) return;
    if (r === "octal" || r.lo !== r.hi) { ambiguous = true; return; }
    uniq.add(ipIntToDotted(r.lo));
  };
  for (const m of [...cmd.matchAll(TARGET_RE), ...listMatches(cmd)]) {
    const isUrl = cmd.slice(Math.max(0, m.index - 3), m.index) === "://";
    const bits = m[2] !== undefined && !isUrl ? Number(m[2]) : undefined;
    addParsed(parseTarget(m[1], bits));
  }
  for (const m of cmd.matchAll(PREFIXED_HOST_IP_RE)) addParsed(parseTarget(m[1]));
  for (const m of cmd.matchAll(HYPHEN_HOST_IP_RE)) addParsed(parseTarget(`${m[1]}.${m[2]}.${m[3]}.${m[4]}`));
  for (const s of shortIpv4Matches(cmd)) addParsed(s.parsed);
  return !ambiguous && uniq.size === 1 && uniq.has(legacy[0]) ? legacy[0] : null;
}
// Authorization is operator-provided (or client contract/window); never inferred from the model,
// target output, GEKKO_ALLOW_DESTRUCTIVE or the mode itself (plan §3). `target:"*"` is a deliberate
// operator choice (any target for that action); a specific target must match the command's single IP.
export function authorizedFor(auth: Authorization[], cmd: string, cls: ChangeClass, now: number): boolean {
  const tgt = isAttributable(cmd) ? targetIp(cmd) : null; // compuesto ⇒ sin objetivo único: sólo lo cubre una autorización "*" (GAP-60)
  return auth.some((a) => a.action === cls && a.until > now && (a.target === "*" || (tgt !== null && a.target === tgt)));
}
