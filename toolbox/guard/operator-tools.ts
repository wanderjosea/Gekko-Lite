// Bloqueo del runtime de contenedores, de las herramientas del operador y del entorno del lanzador.
import { basename } from "node:path";
import {
  COPIES_FILES, type Command, DASH_C_CARRIER, HAS_GLOB, HOST_SHELL_TOOLS, IFS_EXPANSION, MAX_NESTING, SHELL_NAME, type ShellSegment,
  commandOf, dashCScript, expandBraces, globRegExp, operandsOf, optionValues, shellSegments, shellText, tmuxShellText, tmuxSubcommand,
} from "./shell-parse.ts";

export function* commandLines(text: string, depth = 0): Generator<{ segment: ShellSegment; command: Command | null }> {
  for (const segment of shellSegments(text, depth)) {
    const command = commandOf(segment.words);
    yield { segment, command };
    if (command === null || command.name === "" || depth >= MAX_NESTING) continue;
    const name = basename(command.name);
    const spaced = command.name.replace(IFS_EXPANSION, " ");
    let nested: string[] = [];
    if (SHELL_NAME.test(name)) nested = [dashCScript(command.args), ...segment.hereStrings].filter((script) => script !== undefined);
    else if (DASH_C_CARRIER.test(name)) nested = [dashCScript(command.args) ?? (name === "sg" ? command.args[1] : undefined)].filter((script) => script !== undefined);
    else if (name === "tmux") nested = [tmuxShellText(tmuxSubcommand(command.args))].filter((script) => script !== null);
    else if (/\s/.test(spaced)) nested = [spaced]; // `eval "docker ps"`, `watch 'nft list ruleset'`, `env -S 'docker ps'`, `docker${IFS}ps`
    const enteredDirectory = command.chdir === undefined ? "" : `cd '${command.chdir.replace(/'/g, "'\\''")}' && `; // `env -C dir sh -c '…'`: lo de adentro corre en `dir`
    for (const script of nested) yield* commandLines(enteredDirectory + script, depth + 1);
  }
}

// Comandos que manejan el runtime de contenedores o el filtro de paquetes DEL HOST: con el grupo docker del operador el `bash`
// del modelo podría vaciar el filtro de salida de la toolbox (REQ-EGR-002, límite). Se mira el comando de cada tramo (nunca un
// dato) y el socket sólo como argumento de `--unix-socket` o en `DOCKER_HOST=`/`CONTAINER_HOST=`.
const RUNTIME_WORDS = ["docker", "podman", "nerdctl", "ctr", "nft", "iptables", "ip6tables", "nsenter", "unshare"];
const RUNTIME_CMD = new RegExp(`^(${RUNTIME_WORDS.join("|")})(?:-[\\w-]+)?$`);
const RUNTIME_SOCKET = /(?:docker|podman|containerd)\.sock\b/;
const SOCKET_LABEL = "el socket del runtime de contenedores";
const HOST_VARIABLE = /^(?:DOCKER|CONTAINER)_HOST=/;
function runtimeNameOf(commandName: string, withGlob = true): string | null {
  for (const candidate of expandBraces(commandName)) {
    const name = basename(candidate);
    const hit = RUNTIME_CMD.exec(name);
    if (hit) return hit[1];
    if (withGlob && name.length <= 64 && HAS_GLOB.test(name) && name.replace(/[?*[\]]/g, "").length >= 2) { // `d?cker`, `dock[e]r`, `doc*`
      const pattern = globRegExp(name);
      const word = pattern === null ? undefined : RUNTIME_WORDS.find((w) => pattern.test(w));
      if (word !== undefined) return word;
    }
  }
  return null;
}
function runtimeWord(text: string): string | null {
  for (const { command } of commandLines(text)) {
    if (command === null) continue;
    const named = runtimeNameOf(command.name);
    if (named !== null) return named;
    if (command.assigns.some((a) => HOST_VARIABLE.test(a)) || (command.name === "export" && command.args.some((a) => HOST_VARIABLE.test(a)))) return SOCKET_LABEL;
    const { args } = command;
    if (args.some((arg, k) => (arg === "--unix-socket" && RUNTIME_SOCKET.test(args[k + 1] ?? "")) || (arg.startsWith("--unix-socket=") && RUNTIME_SOCKET.test(arg)))) return SOCKET_LABEL;
    if (COPIES_FILES.has(basename(command.name))) { // copiar o enlazar el binario con otro nombre lo esquivaría: el ORIGEN es el comando
      const sources = operandsOf(args).slice(0, optionValues(args, "t", ["--target-directory"]).length > 0 ? undefined : -1);
      const copied = sources.map((source) => runtimeNameOf(source, false)).find((word) => word !== null);
      if (copied !== undefined) return copied;
    }
  }
  return null;
}
// Mejor esfuerzo, por patrón: pasan un script en disco, un alias, `d""ocker`, `python3 -c 'import docker'`, `find -exec`, `flock`,
// `busybox nft`, `ssh -o ProxyCommand=…`, un anidado de más de 5 niveles y el socket con otro cliente (`socat`, `nc -U`).
export function containerRuntimeBlock(tool: string, input: Record<string, unknown>): string | null {
  if (!HOST_SHELL_TOOLS.has(tool)) return null;
  const word = runtimeWord(shellText(tool, input));
  return word === null ? null : `GEKKO: \`${word}\` — el modelo no maneja el runtime de contenedores ni el filtro de paquetes del host (podría vaciar el filtro de salida de la toolbox, GAP-79). Lo hace el operador. Para escribir un archivo usa la tool write.`;
}

// Herramientas de acceso del operador (spec 051/098, REQ-OP-006): corren docker desde el host y dan acceso a la shell CLI o al
// puente SOCKS5/HTTP CONNECT del operador; el modelo no las invoca ni copia desde `bash`/`session_new` (escribirlas ya se niega en REQ-BRK-010).
const OPERATOR_SCRIPTS = [
  "gekko-op.sh", "gekko-op-bin.sh", "gekko-op", "coord.py",
  "gekko-endpoint.sh", "gekko-endpoint-cli.ts", "setup_profile.py", "setup_onboarding.py",
];
const OPERATOR_COPY_SOURCES = [...OPERATOR_SCRIPTS, "gekko-workspace.ts"];
const OPERATOR_EXEC_CARRIERS = /^(?:bash|sh|dash|zsh|ksh|fish|source|\.|python|python3(?:\.\d+)?|node|nodejs|go|env|sudo|timeout|nohup|nice|exec|eval|xargs|find|stdbuf|setsid|script)$/;
const WORKSPACE_OP_SUBCMDS: ReadonlySet<string> = new Set(["op", "toolbox", "new", "pick", "launch-prepare"]);
const OP_GO_DIR = "gekko-op-go";
function hasOpGoPath(word: string): boolean {
  for (const candidate of expandBraces(word)) {
    for (const seg of candidate.split("/")) {
      if (seg === "") continue;
      if (seg === OP_GO_DIR) return true;
      if (seg.length <= 64 && HAS_GLOB.test(seg) && seg.replace(/[?*[\]]/g, "").length >= 2) {
        const pattern = globRegExp(seg);
        if (pattern !== null && pattern.test(OP_GO_DIR)) return true;
      }
    }
  }
  return false;
}
function matchesScriptList(word: string, list: readonly string[], withGlob = true): string | null {
  for (const candidate of expandBraces(word)) {
    const name = basename(candidate);
    const direct = list.find((s) => s === name);
    if (direct !== undefined) return direct;
    if (withGlob && name.length <= 64 && HAS_GLOB.test(name) && name.replace(/[?*[\]]/g, "").length >= 2) {
      const pattern = globRegExp(name);
      const hit = pattern === null ? undefined : list.find((s) => pattern.test(s));
      if (hit !== undefined) return hit;
    }
  }
  return null;
}
function operatorToolHit(text: string): string | null {
  for (const { segment, command } of commandLines(text)) {
    if (command === null) continue;
    const direct = matchesScriptList(command.name, OPERATOR_SCRIPTS);
    if (direct !== null) return direct;
    if (hasOpGoPath(command.name)) return "gekko-op-go";
    const verb = basename(command.name);
    if (verb === "cd" || verb === "pushd") {
      if (command.args.some((arg) => hasOpGoPath(arg))) return "gekko-op-go";
    }
    if (OPERATOR_EXEC_CARRIERS.test(verb)) {
      for (const arg of [...command.args, ...segment.inputs]) {
        const hit = matchesScriptList(arg, OPERATOR_SCRIPTS);
        if (hit !== null) return hit;
        if (hasOpGoPath(arg)) return "gekko-op-go";
      }
      const wsAt = command.args.findIndex((arg) => matchesScriptList(arg, ["gekko-workspace.ts"]) !== null);
      if (wsAt >= 0) {
        for (const arg of command.args.slice(wsAt + 1)) {
          if (arg.startsWith("-")) continue;
          const expanded = expandBraces(arg).find((sub) => WORKSPACE_OP_SUBCMDS.has(sub));
          if (expanded !== undefined) return `gekko-workspace.ts ${expanded}`;
        }
      }
    }
    if (COPIES_FILES.has(verb) || verb === "mv" || verb === "rsync") {
      const sources = operandsOf(command.args).slice(0, optionValues(command.args, "t", ["--target-directory"]).length > 0 ? undefined : -1);
      const copied = sources.map((source) => matchesScriptList(source, OPERATOR_COPY_SOURCES, true)).find((hit) => hit !== null);
      if (copied !== null && copied !== undefined) return copied;
      if (sources.some((source) => hasOpGoPath(source))) return "gekko-op-go";
    }
  }
  return null;
}
export function operatorToolBlock(tool: string, input: Record<string, unknown>): string | null {
  if (!HOST_SHELL_TOOLS.has(tool)) return null;
  const hit = operatorToolHit(shellText(tool, input));
  return hit === null ? null : `GEKKO: \`${hit}\` — herramienta de acceso del operador (REQ-OP-006): el modelo no la invoca ni la copia desde el host; sólo la usa el operador.`;
}

// El entorno del PRÓXIMO lanzamiento: lo que `tmux` guarda en el servidor del operador y un `tmux` o shell nuevo hereda. Se niega todo
// `set-environment`/`setenv` (cualquier variable: `BASH_ENV`, `PATH`, `HOME`…), las opciones `update-environment`, `default-command`
// y `default-shell`, y todo `set-hook` (corre comandos tmux), sin mirar el nombre ni el valor. Los interruptores de este proceso ya
// están leídos (REQ-BRK-008).
const TMUX_ENVIRONMENT_COMMANDS: ReadonlySet<string> = new Set(["set-environment", "setenv", "set-hook"]);
const TMUX_OPTION_COMMANDS: ReadonlySet<string> = new Set(["set-option", "set", "set-window-option", "setw"]);
const TMUX_LAUNCH_OPTIONS: ReadonlySet<string> = new Set(["update-environment", "default-command", "default-shell"]);
function seedsLaunchEnvironment(text: string): boolean {
  for (const { command } of commandLines(text)) {
    if (command === null || basename(command.name) !== "tmux") continue;
    const { name, rest } = tmuxSubcommand(command.args);
    if (TMUX_ENVIRONMENT_COMMANDS.has(name)) return true;
    if (TMUX_OPTION_COMMANDS.has(name) && rest.some((arg) => TMUX_LAUNCH_OPTIONS.has(arg))) return true;
  }
  return false;
}
export function launchEnvironmentBlock(tool: string, input: Record<string, unknown>): string | null {
  if (!HOST_SHELL_TOOLS.has(tool) || !seedsLaunchEnvironment(shellText(tool, input))) return null;
  return "GEKKO: `tmux set-environment`, `set-hook` y las opciones update-environment/default-command/default-shell siembran el entorno o el comando del próximo lanzamiento (REQ-BRK-008): el modelo no lo hace, lo decide el operador al lanzar.";
}

// Variables de entorno de coordinación que el modelo no puede alterar ni borrar desde bash/session_new (spec 073A, REQ-CRD-004).
const COORD_ENV_VARS: ReadonlySet<string> = new Set(["GEKKO_COORD_STATE", "GEKKO_SESSION_ID", "GEKKO_PYTHON"]);
const COORD_ENV_BUILTINS: ReadonlySet<string> = new Set(["export", "unset", "declare", "typeset", "local", "readonly"]);
function coordEnvHit(text: string): string | null {
  for (const { segment, command } of commandLines(text)) {
    if (command !== null) {
      for (const assign of command.assigns) {
        const eq = assign.indexOf("=");
        const name = eq >= 0 ? assign.slice(0, eq) : assign;
        if (COORD_ENV_VARS.has(name)) return name;
      }
      const verb = basename(command.name);
      if (COORD_ENV_BUILTINS.has(verb)) {
        for (const arg of command.args) {
          if (arg === "--" || arg.startsWith("-")) continue;
          const eq = arg.indexOf("=");
          const name = eq >= 0 ? arg.slice(0, eq) : arg;
          if (COORD_ENV_VARS.has(name)) return name;
        }
      }
    }
    const words = segment.words;
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      if (basename(w) === "env") {
        for (let j = i + 1; j < words.length; j++) {
          const opt = words[j];
          if (opt === "--") break;
          if (opt === "-u" || opt === "--unset") {
            const target = words[j + 1];
            if (target !== undefined && COORD_ENV_VARS.has(target)) return target;
            j += 1;
            continue;
          }
          if (opt.startsWith("--unset=")) {
            const target = opt.slice("--unset=".length);
            if (COORD_ENV_VARS.has(target)) return target;
            continue;
          }
          if (opt.startsWith("-u") && opt.length > 2) {
            const target = opt.slice(2);
            if (COORD_ENV_VARS.has(target)) return target;
            continue;
          }
          if (opt.includes("=")) {
            const name = opt.slice(0, opt.indexOf("="));
            if (COORD_ENV_VARS.has(name)) return name;
            continue;
          }
          if (opt.startsWith("-")) {
            if (opt === "-C" || opt === "-S" || opt === "--chdir" || opt === "--split-string") j += 1;
            continue;
          }
          break;
        }
      }
    }
  }
  return null;
}
export function coordEnvBlock(tool: string, input: Record<string, unknown>): string | null {
  if (!HOST_SHELL_TOOLS.has(tool)) return null;
  const hit = coordEnvHit(shellText(tool, input));
  return hit === null ? null : `GEKKO: \`${hit}\` — variable de entorno de coordinación protegida (REQ-CRD-004): el modelo no puede asignarla, exportarla ni borrarla.`;
}
