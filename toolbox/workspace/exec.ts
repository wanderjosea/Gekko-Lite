// Modo de ejecución (spec 013): dónde nacen las shells del modelo; nombres de contenedor, sockets y órdenes de tmux.
import { basename, dirname, join, sep } from "node:path";
import { closeSync, constants, fstatSync, ftruncateSync, openSync, realpathSync, fsyncSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { CliError, readRegularFile } from "./base.ts";

export type ExecMode = "os" | "toolbox";
export const EXEC_FILE = "exec"; // engagements/<ws>/exec: una palabra; sin archivo = toolbox (spec 097)

export function parseExecMode(text: string | null): ExecMode | null {
  if (text === null) return null; // fail-closed: sin variable explícita no se asume 'os' (spec 097)
  const word = text.trim();
  return word === "os" || word === "toolbox" ? word : null;
}

// Guarda el modo EN EL LUGAR: el contenedor monta `exec` por inodo (REQ-TBX-007), un renombre lo dejaría viendo el viejo.
// Sin seguir enlaces: O_EXCL al crear, O_NOFOLLOW al abrir uno existente (una FIFO sin lector da ENXIO, no bloquea).
export function writeExecMode(dir: string, mode: ExecMode): void {
  if (mode !== "os" && mode !== "toolbox") throw new Error(`modo inválido '${String(mode)}': debe ser 'os' o 'toolbox'`);
  const path = join(dir, EXEC_FILE);
  const text = mode + "\n";
  let fd: number;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o644);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    try {
      fd = openSync(path, constants.O_WRONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch (e2) {
      const code = (e2 as NodeJS.ErrnoException).code;
      if (code === "ELOOP" || code === "ENXIO") throw new Error(`'${path}' no es un archivo regular: no se escribe el modo`);
      throw e2;
    }
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1) throw new Error(`'${path}' no es un archivo regular sin enlaces: no se escribe el modo`);
    writeFileSync(fd, text);
    ftruncateSync(fd, text.length);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function tmuxCommand(mode: ExecMode, container: string | undefined, args: string[]): { file: string; args: string[] } {
  if (mode === "os") return { file: "tmux", args };
  if (!container) throw new Error("modo toolbox sin nombre de contenedor: no se invoca tmux");
  return { file: "docker", args: ["exec", container, "tmux", ...args] };
}

// Excepción dentro de una regla de seguridad (el guard deja pasar un `bash` que nombra un host del scope sólo si es
// esto): lista blanca estricta, nada de metacaracteres de shell. `.` no cruza saltos de línea; además se rechazan.
export function ledgerCliOnly(command: string, root: string): boolean {
  if (/[;&|$`<>\\\x00-\x1f\x7f]/.test(command)) return false;
  const escapedRoot = root.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^(?:python3 )?(?:\\./|${escapedRoot}/)?\\.claude/tools/findings\\.py (?:add|set|list|render)(?: .*)?$`).test(command);
}

export const OVPN_DEST = "/vpn/target.ovpn";

export function toolboxName(ws: string): string {
  return "gekko-tb-" + ws;
}

// Dentro del workspace (escritura) el contenedor ve tres archivos que deciden modo, scope y autorización en SOLO LECTURA,
// sobre sí mismos, y el almacén de sesiones de Pi enmascarado por un tmpfs vacío.
export const SESSIONS_DIR = ".pi-sessions";
export const GUARDED_FILES = ["exec", "scope.txt", "AUTHORIZATION.md"] as const;
export const SESSIONS_TMPFS_OPTIONS = "tmpfs-size=1048576,tmpfs-mode=0700"; // --mount (no --tmpfs): sólo así docker inspect lo lista en Mounts

export function guardedFiles(authorization: boolean): string[] {
  return GUARDED_FILES.filter((file) => authorization || file !== "AUTHORIZATION.md");
}

// Spec 030: el contenedor del modelo NO lleva NET_ADMIN ni /dev/net/tun ni el .ovpn, y no tiene red propia: se une a la
// del lateral `net` (su ID), que es quien carga el filtro de salida y corre la VPN.
export function toolboxRunArgs(o: { name: string; image: string; root: string; wsDir: string; net: string; authorization?: boolean }): string[] {
  const tools = `${o.root}/.claude/tools`;
  for (const path of [o.wsDir, tools]) {
    if (path.includes(":")) throw new Error(`la ruta '${path}' contiene ':' y no se puede montar`);
  }
  if (o.wsDir.includes(",")) throw new Error(`la ruta '${o.wsDir}' contiene ',' y no se puede montar (--mount)`);
  return ["run", "-d", "--init", "--name", o.name, "--network", `container:${o.net}`, "--cap-drop=MKNOD",
    "-v", `${o.wsDir}:${o.wsDir}`,
    ...guardedFiles(o.authorization === true).flatMap((file) => ["-v", `${o.wsDir}/${file}:${o.wsDir}/${file}:ro`]),
    "--mount", `type=tmpfs,destination=${o.wsDir}/${SESSIONS_DIR},${SESSIONS_TMPFS_OPTIONS}`,
    "-v", `${tools}:${tools}:ro`,
    "-w", o.wsDir, o.image, "sleep", "infinity"];
}

// El lateral gekko-net-<ws> es el dueño de la red del workspace: bridge propio, NET_ADMIN, el filtro nftables y la VPN.
// No monta nada del workspace y el modelo no tiene shells en él.
export function netName(ws: string): string {
  return "gekko-net-" + ws;
}

// Nombre de sesión que se imprime en un comando de attach copiable: sólo la etiqueta de socket, sin espacios ni metacaracteres.
export const SHELL_NAME_RE = /^[A-Za-z0-9_@][A-Za-z0-9_@-]{0,63}$/;

// Ruta real aunque el último tramo aún no exista: se resuelve por el padre existente más cercano.
export function realPathOrParent(path: string, realpath: (p: string) => string): string {
  try {
    return realpath(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT" || dirname(path) === path) throw e;
    return join(realPathOrParent(dirname(path), realpath), basename(path));
  }
}

// Directorio de sockets tmux, según DÓNDE nace la shell. Toolbox: siempre <ws>/.gekko-sockets (un GEKKO_TMUX_DIR heredado
// es del host y el contenedor no lo monta). OS: el heredado o <tmp>/gekko-sockets, pero NUNCA dentro del workspace
// (por ruta real): ese directorio se monta escribible en el contenedor, y con el servidor tmux del host ahí el contenedor
// ejecutaría en el host (`tmux -S <sock> run-shell`). Sin sitio seguro lanza: quien llama rehúsa el socket con etiqueta.
export function socketDir(
  env: { GEKKO_TMUX_DIR?: string; GEKKO_EXEC?: string; GEKKO_WORKSPACE_DIR?: string },
  tmp: string,
  place: ExecMode = env.GEKKO_EXEC === "toolbox" ? "toolbox" : "os",
  realpath: (p: string) => string = realpathSync,
): string {
  const wsDir = env.GEKKO_WORKSPACE_DIR;
  if (place === "toolbox") return wsDir ? join(wsDir, ".gekko-sockets") : join(tmp, "gekko-sockets");
  const wsReal = wsDir ? realPathOrParent(wsDir, realpath) : undefined;
  const outside = (dir: string) => wsReal === undefined || !(realPathOrParent(dir, realpath) + sep).startsWith(wsReal + sep);
  const candidates = [env.GEKKO_TMUX_DIR, join(tmp, "gekko-sockets")].filter((dir): dir is string => !!dir);
  const safe = candidates.find(outside);
  if (safe === undefined) throw new Error("ningún directorio de sockets queda fuera del workspace: no se crea una shell con socket propio");
  return safe;
}

export function newSessionArgs(name: string, wsDir: string | undefined): string[] {
  // IGNOREEOF=10: un Ctrl+D por reflejo en el prompt no cierra la shell (sólo bash lo lee).
  // TMOUT=0 (spec 058): bash no se cierra solo por inactividad. Límite: no pisa un `readonly TMOUT` de /etc/profile ni los timeouts remotos de ssh/evil-winrm.
  const base = ["new-session", "-d", "-s", name, "-x", "220", "-y", "50", "-e", "IGNOREEOF=10", "-e", "TMOUT=0"];
  return wsDir === undefined ? base : [...base, "-c", wsDir];
}

// Comillas simples POSIX: dentro de '…' sólo `'` necesita salida (`'\''`).
export function posixQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

// Spec 058: el comando que el operador copia para entrar a una shell de `os` (función pura, sin I/O). Siempre por NOMBRE validado
// (SHELL_NAME_RE; nunca `-t $N`: `$N` lo expandiría la shell del operador) y con coincidencia EXACTA `-t '=<name>'`: el `=` de tmux pide
// igualdad, así que `shell` no casa por prefijo con `shell1` ni el target se confunde con el id de ventana `@N`; las comillas simples son
// para que zsh no expanda `=<name>` (EQUALS: la ruta del comando). Con socket propio: `TMUX= tmux -S '<sock>' attach -t '=<name>'`
// (ruta absoluta, sin controles, entre comillas POSIX). Sin socket (servidor por defecto): `switch-client` si Pi corre dentro de tmux,
// `attach` si no. Nombre o socket que no pasan → null: no se imprime un comando que pudiera inyectar.
export function osAttachCommand(name: string, socketPath: string | undefined, inTmux: boolean): string | null {
  if (typeof name !== "string" || !SHELL_NAME_RE.test(name)) return null;
  const target = `'=${name}'`; // el `=`, dentro de las comillas: la shell no lo ve, tmux sí
  if (socketPath !== undefined) {
    // eslint-disable-next-line no-control-regex
    if (typeof socketPath !== "string" || !socketPath.startsWith("/") || /[\x00-\x1f\x7f]/.test(socketPath)) return null;
    return `TMUX= tmux -S ${posixQuote(socketPath)} attach -t ${target}`;
  }
  return inTmux ? `tmux switch-client -t ${target}` : `tmux attach -t ${target}`;
}

export function cwdVerdict(wsDirReal: string | undefined, paneCurrentPath: string): { ok: boolean; note: string } {
  if (wsDirReal === undefined || paneCurrentPath === wsDirReal) return { ok: true, note: "" };
  return { ok: false, note: `la shell arrancó en ${paneCurrentPath} y no en el workspace ${wsDirReal}` };
}

// Spec 059 (REQ-TBX-005 en `os`): ¿hay `tmux` en el host? Sin él no hay shells `session_*` posibles y el modo `os` no enruta el `bash`
// (dejó al modelo sin vía al objetivo). Sonda acotada, sin shell: `tmux -V` responde o no existe (ENOENT).
export function hostHasTmux(): boolean {
  try { execFileSync("tmux", ["-V"], { timeout: 3000, stdio: "ignore" }); return true; } catch { return false; }
}

// Falla si el archivo `exec` existe y no se entiende; sin archivo = toolbox (spec 097).
export function readExecMode(dir: string): ExecMode {
  const raw = readRegularFile(join(dir, EXEC_FILE));
  if (raw === null) return "toolbox";
  const mode = parseExecMode(raw);
  if (mode === null) throw new CliError(`el archivo '${join(dir, EXEC_FILE)}' no se entiende: debe contener 'os' o 'toolbox'`);
  return mode;
}

export function opName(ws: string): string {
  return "gekko-op-" + ws;
}
