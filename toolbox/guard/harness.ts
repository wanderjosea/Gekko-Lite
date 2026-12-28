// Bloqueo de escrituras del modelo sobre el arnés y los archivos de control del workspace.
import { readFileSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir, userInfo } from "node:os";
import { oneLine } from "../gekko-panel.ts";
import { commandLines } from "./operator-tools.ts";
import { ASSIGNMENT, HAS_GLOB, SHELL_TOOLS, expandBraces, globRegExp, operandsOf, optionValues, shellText } from "./shell-parse.ts";

// Rutas del arnés que el modelo no escribe: lo que Pi carga al próximo lanzamiento (`.pi/`, `~/.pi/`), el propio guard y los
// lanzadores, los hooks, el estado del panel, los archivos que fijan el modo y la autorización del workspace, y lo que el
// operador carga al lanzar (arranque de shell y de tmux, `~/.local/bin` y `~/bin` donde vive `pi`, la config de Gekko y de git, los
// directorios de arranque que el `~/.bashrc` de la distribución carga, `~/.ssh/rc`, el entorno de systemd/PAM y los `bin/` de usuario).
// `workspaceRoot` y `activeWorkspace`: el `exec` y la AUTHORIZATION.md de CADA workspace bajo la raíz, y el `scope.txt` de los que no
// son el activo (el del activo lo gobierna el diálogo de recarga, REQ-SCP-004).
export type HarnessPaths = { dirs: string[]; files: string[]; workspaceRoot: string | null; activeWorkspace: string | null };
const OPERATOR_DIRS = [".pi", ".config/tmux", ".local/bin", "bin", ".config/gekko", ".config/git", ".bashrc.d", ".profile.d", ".config/environment.d",
  ".config/fish", ".config/systemd/user", ".config/autostart", ".cargo/bin", ".npm-global/bin"];
const OPERATOR_FILES = [".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".tmux.conf", ".gitconfig",
  ".ssh/rc", ".ssh/config", ".ssh/authorized_keys", ".pam_environment", ".inputrc"];
const WORKSPACE_FILES_EVERYWHERE = ["exec", ".gekko-onboarding", "AUTHORIZATION.md"];
function realOrSelf(p: string): string { try { return realpathSync(p); } catch { return resolve(p); } }
export function harnessPaths(env: NodeJS.ProcessEnv = process.env): HarnessPaths {
  const repo = realOrSelf(fileURLToPath(new URL("../..", import.meta.url)));
  const home = realOrSelf(homedir());
  const dirs = [".pi", "toolbox", "tools", ".githooks", ".github", ".claude", ".gekko-state", ".git"].map((d) => join(repo, d));
  const files = ["CLAUDE.md", "AGENTS.md", "setup.sh", "tsconfig.json"].map((f) => join(repo, f));
  dirs.push(...OPERATOR_DIRS.map((d) => join(home, d)));
  files.push(...OPERATOR_FILES.map((f) => join(home, f)));
  if (env.PI_CODING_AGENT_DIR) dirs.push(resolveThroughLinks(env.PI_CODING_AGENT_DIR));
  const workspaceRoot = env.GEKKO_WS_ROOT ? resolveThroughLinks(env.GEKKO_WS_ROOT) : repo;
  const activeWorkspace = env.GEKKO_WORKSPACE_DIR ? resolveThroughLinks(env.GEKKO_WORKSPACE_DIR) : null;
  if (workspaceRoot !== repo) dirs.push(join(workspaceRoot, ".gekko-state"));
  if (activeWorkspace !== null) files.push(...WORKSPACE_FILES_EVERYWHERE.map((f) => join(activeWorkspace, f)));
  try { // en un worktree `.git` es un archivo que apunta al directorio git real (y su común, donde viven los hooks)
    const gitdir = /^gitdir:\s*(.+)$/m.exec(readFileSync(join(repo, ".git"), "utf-8"))?.[1]?.trim();
    if (gitdir) dirs.push(resolveThroughLinks(gitdir), resolveThroughLinks(join(gitdir, "..", "..")));
  } catch { /* `.git` es un directorio, o no hay: ya está en la lista */ }
  return { dirs, files, workspaceRoot, activeWorkspace };
}
// Pi 1.12 conserva la @ inicial y los espacios Unicode. Solo expande ~ y file://.
function piPath(path: string): string {
  if (path === "~") return homedir();
  if (path.startsWith("~/")) return join(homedir(), path.slice(2));
  if (path.startsWith("file://")) { try { return fileURLToPath(path); } catch { return path; } }
  return path;
}
// Conservar también las denegaciones de las grafías de Pi anteriores y de la shell.
const UNICODE_SPACES = /[\u00a0\u2000-\u200a\u202f\u205f\u3000]/g;
function shellAlias(input: string): string {
  const path = input.replace(UNICODE_SPACES, " ").replace(/^@/, "");
  if (path === "~+" || path.startsWith("~+/")) return "." + path.slice(2);
  const user = /^~([A-Za-z_][\w.-]*)(?=\/|$)/.exec(path);
  if (user !== null && user[1] === operatorName()) return join(homedir(), path.slice(user[0].length));
  return piPath(path);
}
function operatorName(): string | null {
  try { return userInfo().username; } catch { return null; } // un uid sin entrada en passwd: ningún `~nombre` es el operador
}
function expandLeadingVariable(path: string, locals: ReadonlyMap<string, string> = new Map()): string {
  const named = /^\$(?:\{(\w+)\}|(\w+))(?=\/|$)/.exec(path);
  if (named === null) return path;
  const name = named[1] ?? named[2];
  if (name === "PWD") return "." + path.slice(named[0].length); // `$PWD` es el directorio actual de la shell, no el de Pi: cada candidato
  const value = locals.get(name) ?? (name === "HOME" ? homedir() : process.env[name]);
  return value === undefined ? path : value + path.slice(named[0].length);
}
export function absolutePath(path: string, cwd = process.cwd()): string {
  return resolve(cwd, piPath(path));
}
// La ruta real: enlaces simbólicos resueltos con el ancestro más profundo que existe (el destino puede no existir aún), hallado
// por búsqueda binaria: una llamada al kernel por probe y no una por nivel.
function realTarget(absolute: string): string {
  const parts = absolute.split("/").filter((part) => part !== "");
  const real = (count: number): string | null => { try { return realpathSync.native("/" + parts.slice(0, count).join("/")); } catch { return null; } };
  const whole = real(parts.length);
  if (whole !== null) return whole;
  let low = 0, high = parts.length - 1;
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    if (real(middle) === null) high = middle - 1; else low = middle;
  }
  return join(real(low) ?? "/", ...parts.slice(low));
}
export function resolveThroughLinks(path: string, cwd = process.cwd()): string { return realTarget(absolutePath(path, cwd)); }
// `exec` y AUTHORIZATION.md de cualquier workspace, y el `scope.txt` de uno que no es el activo: un nivel bajo la raíz de workspaces.
function isWorkspaceControlFile(real: string, harness: HarnessPaths): boolean {
  if (harness.workspaceRoot === null || !real.startsWith(harness.workspaceRoot + "/")) return false;
  const relative = real.slice(harness.workspaceRoot.length + 1);
  const [, file, ...deeper] = relative.replace(/^engagements\/(?=[^/]+\/)/, "").split("/");
  if (file === undefined || deeper.length > 0) return false;
  return WORKSPACE_FILES_EVERYWHERE.includes(file) || (file === "scope.txt" && dirname(real) !== harness.activeWorkspace);
}
// Un destino con glob alcanza el arnés si algún tramo suyo calza con el mismo tramo de una ruta protegida (un directorio protegido
// cubre lo que cuelga de él: basta el prefijo; un archivo, la ruta entera). `rm -rf ./*` y `tool*/x` calzan con `toolbox`.
function globReachesHarness(pattern: string, harness: HarnessPaths): boolean {
  const segments = pattern.split("/").map((segment) => (HAS_GLOB.test(segment) ? globRegExp(segment) ?? segment : segment));
  const matches = (path: string, prefixOnly: boolean): boolean => {
    const parts = path.split("/");
    if (parts.length > segments.length || (!prefixOnly && parts.length !== segments.length)) return false;
    return parts.every((part, k) => { const segment = segments[k]; return typeof segment === "string" ? segment === part : segment.test(part); });
  };
  return harness.files.some((file) => matches(file, false)) || harness.dirs.some((dir) => matches(dir, true));
}
// `coversAncestors`: un directorio que CONTIENE una ruta protegida también cuenta (`cp -r origen .`, `rsync -a origen/ ./`, `ln -s <repo> x`).
function isHarnessAbsolute(absolute: string, harness: HarnessPaths, coversAncestors = false): boolean {
  const real = realTarget(absolute);
  if (harness.files.includes(real) || harness.dirs.some((d) => real === d || real.startsWith(d + "/")) || isWorkspaceControlFile(real, harness)) return true;
  if (coversAncestors && [...harness.files, ...harness.dirs].some((path) => path.startsWith(real === "/" ? "/" : real + "/"))) return true;
  return HAS_GLOB.test(real) && globReachesHarness(real, harness);
}

// Topes (R4): una ruta de más de PATH_MAX no es válida y no se resuelve; un comando no puede nombrar destinos ni `cd` sin fin.
// Y una ruta absoluta de más de 64 niveles tampoco se resuelve: resolver enlaces en un árbol real de 2000 niveles cuesta ~100 ms
// de kernel POR consulta (cuadrático) y ninguna ruta de trabajo se acerca.
const MAX_PATH_BYTES = 4096, MAX_PATH_LEVELS = 64, MAX_TARGETS = 64, MAX_CDS = 8;
const overlong = (absolute: string): boolean => Buffer.byteLength(absolute) > MAX_PATH_BYTES || absolute.split("/").length > MAX_PATH_LEVELS + 1;
export type WriteTarget = { path: string; cwds: string[]; ancestors?: boolean }; // el destino se mira contra CADA directorio en que el comando pudo estar
export type TargetScan = { targets: WriteTarget[]; refusal: string | null };
const WRITES_EVERY_OPERAND: ReadonlySet<string> = new Set(["tee", "mv", "ln", "truncate", "rm", "rmdir", "unlink", "chmod", "chown", "chgrp", "shred", "touch", "mkdir"]);
// Los destinos de escritura de un comando conocido: todos sus operandos (`mv` y `ln` incluyen el origen: moverlo lo quita, un
// enlace duro a él lo deja escribible), el último (`cp`, `install`, `rsync`) o el directorio de `-t`/`--target-directory`,
// `sed -i`, `dd of=`, `curl -o/--output`, `wget -O/-P`. Un `cp -l` es un enlace duro: todos los operandos. Y donde cae cada origen:
// `destino/nombre-del-origen` (`cp -r /tmp/stage/toolbox .` escribe `./toolbox`).
const COPY_VERBS: ReadonlySet<string> = new Set(["cp", "mv", "install", "rsync", "ln"]);
function copySourcesAndDestination(args: string[]): { sources: string[]; destination: string | undefined } {
  const into = optionValues(args, "t", ["--target-directory"]);
  const operands = operandsOf(args);
  return into.length > 0 ? { sources: operands, destination: into[0] } : { sources: operands.slice(0, -1), destination: operands[operands.length - 1] };
}
function verbTargets(verb: string, args: string[]): string[] {
  const landings = (): string[] => {
    const { sources, destination } = copySourcesAndDestination(args);
    return destination === undefined ? [] : sources.map((source) => join(destination, basename(source)));
  };
  if (WRITES_EVERY_OPERAND.has(verb)) return [...operandsOf(args), ...(COPY_VERBS.has(verb) ? landings() : [])];
  if (verb === "cp" || verb === "install" || verb === "rsync") {
    const into = optionValues(args, "t", ["--target-directory"]);
    if (into.length > 0) return [...into, ...landings()];
    return verb === "cp" && args.some((arg) => arg === "--link" || /^-[A-Za-z]*l[A-Za-z]*$/.test(arg)) ? operandsOf(args) : [...operandsOf(args).slice(-1), ...landings()];
  }
  if (verb === "sed") return args.some((arg) => /^-\w*i|^--in-place/.test(arg)) ? operandsOf(args) : [];
  if (verb === "dd") return args.filter((arg) => arg.startsWith("of=")).map((arg) => arg.slice(3));
  if (verb === "curl") return optionValues(args, "o", ["--output", "--output-dir"]);
  if (verb === "wget") return optionValues(args, "OP", ["--output-document", "--directory-prefix"]);
  return [];
}
// Los destinos que también se niegan si CONTIENEN una ruta protegida: lo que `ln` enlaza (un enlace al repo o al home escribe a través
// de él), y el destino de `rsync` o de `cp -r/-a/-R` (copian un árbol entero).
function ancestorTargets(verb: string, args: string[]): string[] {
  if (verb === "ln") return operandsOf(args);
  const copiesTree = verb === "rsync" || (verb === "cp" && args.some((arg) => /^-[A-Za-z]*[rRa][A-Za-z]*$|^--(?:recursive|archive)$/.test(arg)));
  const destination = copiesTree ? copySourcesAndDestination(args).destination : undefined;
  return destination === undefined ? [] : [destination];
}
// Un `cd` seguro: el que abre el tramo (inicio, `;`, `&&` o salto de línea, no una tubería ni un subshell) y cae en un directorio que
// existe DENTRO del workspace activo (resuelto por enlaces). El tramo que sigue a `&&` corre ahí y sólo ahí, no en el cwd inicial.
const TRUSTED_CD_SEPARATORS: ReadonlySet<string> = new Set(["", ";", "&&", "\n"]);
function workspaceDirectory(directory: string, activeWorkspace: string | null): string | null {
  if (activeWorkspace === null) return null;
  try {
    if (!statSync(directory).isDirectory()) return null;
    const real = realpathSync(directory);
    return real === activeWorkspace || real.startsWith(activeWorkspace + "/") ? real : null;
  } catch { return null; } // no existe: el `cd` fallaría y la shell seguiría donde estaba
}
// Destinos de escritura que se ven en un comando de shell: redirecciones (`> >> >| &>`), los de los comandos de arriba, y el
// directorio en que cae cada tramo (`cd`/`pushd`/`env -C` suman un directorio candidato; `VAR=valor` y `export` se siguen para `cd $VAR`).
// Mejor esfuerzo: python/perl, `git checkout/apply`, `tar`, editores, una variable del propio shell del modelo, un `$(…)` o un `cd`
// con CDPATH no se ven; `{a,b}` se expande (un grupo) y un glob se compara con las rutas protegidas.
export function shellWriteTargets(text: string, cwd: string, activeWorkspace: string | null = null): TargetScan {
  const cwds = [cwd], locals = new Map<string, string>(), targets: WriteTarget[] = [];
  let trustedCwd: string | null = null;
  for (const { segment, command } of commandLines(text)) {
    const segmentCwds = trustedCwd !== null && segment.after === "&&" ? [trustedCwd] : [...cwds];
    trustedCwd = null;
    const paths = segment.outputs.map((path) => ({ path, ancestors: false }));
    if (command !== null) {
      if (command.name === "" || command.name === "export") for (const assign of [...command.assigns, ...(command.name === "export" ? command.args : [])]) { const eq = assign.indexOf("="); if (eq > 0 && ASSIGNMENT.test(assign)) locals.set(assign.slice(0, eq), assign.slice(eq + 1)); }
      const verb = basename(command.name);
      if (command.chdir !== undefined) segmentCwds.push(resolve(segmentCwds[segmentCwds.length - 1], expandLeadingVariable(shellAlias(command.chdir), locals)));
      if (verb === "cd" || verb === "pushd") {
        const directory = command.args.find((arg) => !arg.startsWith("-"));
        if (directory !== undefined) {
          if (cwds.length > MAX_CDS) return { targets: [], refusal: `el comando hace más de ${MAX_CDS} cd: no se sigue en qué directorio escribe, partilo.` };
          const entered = resolve(cwds[cwds.length - 1], expandLeadingVariable(shellAlias(directory), locals));
          cwds.push(entered);
          if (TRUSTED_CD_SEPARATORS.has(segment.after) && process.env.CDPATH === undefined && !locals.has("CDPATH") && !command.assigns.some((a) => a.startsWith("CDPATH="))) trustedCwd = workspaceDirectory(entered, activeWorkspace);
        }
      } else {
        paths.push(...verbTargets(verb, command.args).map((path) => ({ path, ancestors: false })));
        paths.push(...ancestorTargets(verb, command.args).map((path) => ({ path, ancestors: true })));
      }
    }
    for (const { path, ancestors } of paths) for (const alternative of expandBraces(path)) {
      if (alternative === "") continue;
      if (Buffer.byteLength(alternative) > MAX_PATH_BYTES) return { targets: [], refusal: `un destino de escritura tiene más de ${MAX_PATH_BYTES} bytes (PATH_MAX): no es una ruta válida y no se resuelve.` };
      if (targets.length >= MAX_TARGETS) return { targets: [], refusal: `el comando nombra más de ${MAX_TARGETS} destinos de escritura: no se resuelven todos, partilo.` };
      targets.push({ path: expandLeadingVariable(alternative, locals), cwds: segmentCwds, ancestors });
    }
  }
  return { targets, refusal: null };
}
function writePaths(tool: string, path: string, cwd: string): string[] {
  const paths = [resolve(cwd, expandLeadingVariable(shellAlias(path)))];
  if (tool !== "write" && tool !== "edit") return paths;
  paths.push(absolutePath(path, cwd));
  if (tool === "edit") {
    // readCandidates de Pi prueba grafías alternativas del nombre, nunca del cwd.
    const name = path.startsWith("file://") ? piPath(path) : path;
    for (const form of new Set([name, name.replace(UNICODE_SPACES, " ")])) {
      const nfd = form.normalize("NFD");
      for (const variant of [form, form.replace(/ (AM|PM)\./gi, "\u202f$1."), nfd, form.replace(/'/g, "’"), nfd.replace(/'/g, "’")])
        paths.push(absolutePath(variant, cwd));
    }
  }
  return paths;
}
export function harnessWriteBlock(tool: string, input: Record<string, unknown>, harness: HarnessPaths, cwd = process.cwd()): string | null {
  let scan: TargetScan = { targets: [], refusal: null };
  if (tool === "write" || tool === "edit") {
    const path = input.path ?? input.file_path;
    if (typeof path === "string") scan = Buffer.byteLength(path) > MAX_PATH_BYTES
      ? { targets: [], refusal: `la ruta tiene más de ${MAX_PATH_BYTES} bytes (PATH_MAX): no es una ruta válida y no se resuelve.` } : { targets: [{ path, cwds: [cwd] }], refusal: null };
  } else if (SHELL_TOOLS.has(tool)) scan = shellWriteTargets(shellText(tool, input), cwd, harness.activeWorkspace);
  if (scan.refusal !== null) return `GEKKO: ${scan.refusal}`;
  const checked = new Set<string>();
  for (const { path, cwds, ancestors } of scan.targets) for (const absolute of cwds.flatMap((dir) => writePaths(tool, path, dir))) {
    const key = `${ancestors ? "A" : "P"}${absolute}`;
    if (checked.has(key)) continue;
    checked.add(key);
    if (overlong(absolute)) return `GEKKO: ${oneLine(path.slice(0, 120))} resuelve a una ruta de más de ${MAX_PATH_BYTES} bytes o ${MAX_PATH_LEVELS} niveles: no es una ruta de trabajo y no se resuelve.`;
    if (isHarnessAbsolute(absolute, harness, ancestors)) return `GEKKO: ${oneLine(path)} es parte del arnés (.pi/, ~/.pi/, toolbox/, tools/, .githooks/, .claude/, .gekko-state/, .git/, CLAUDE.md, AGENTS.md, setup.sh, el \`exec\` y la AUTHORIZATION.md de los workspaces, el scope.txt de los que no son el activo) o de lo que el operador carga al lanzar (~/.bashrc y demás arranques de shell, ~/.bashrc.d, ~/.tmux.conf, ~/.ssh/rc, ~/.local/bin, ~/bin, ~/.config/gekko, ~/.gitconfig): el modelo no lo escribe, lo cambia el operador. Un destino relativo se mira contra el directorio de la shell y contra cada \`cd\` del comando (salvo un \`cd <dir del workspace> &&\`, que fija el directorio del tramo siguiente): usá una ruta absoluta. Un directorio que CONTIENE una de esas rutas tampoco es destino de \`cp -r/-a\`, \`rsync\` ni origen de \`ln\`: copiá a un subdirectorio (loot/…). Si desarrollás Gekko con Pi, lanzá con GEKKO_ALLOW_SELF_EDIT=1.`;
  }
  return null;
}
