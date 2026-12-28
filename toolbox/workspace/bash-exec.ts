// Ejecución contenida de `bash` y `!comando` dentro de gekko-tb-<ws>, más excepción cerrada ledgerCliOnly (spec 097).
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { constants as osConstants } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import { CONTAINER_ID_RE } from "../panel/shells.ts";
import { resolvePythonBin } from "./coord.ts";
import { resolveRealPath } from "./local-bounds.ts";

export type LedgerParsed =
  | { kind: "ok"; file: string; args: string[]; subcommand: string }
  | { kind: "reject"; reason: string };

const LEDGER_METACHARS = /[;&|$`<>\\\x00-\x1f\x7f]/;
const FINDING_PATH_FLAGS: ReadonlySet<string> = new Set([
  "--artifact", "--command-file", "--output-file", "--quote-file", "--corroboration-file", "--borrador",
  "--screenshot", "--screenshot-caption-file",
]);
const REPEATABLE_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  add: new Set(["--repro", "--kb", "--reference", "--screenshot", "--screenshot-caption", "--screenshot-caption-file"]),
  set: new Set(["--reference", "--screenshot", "--screenshot-caption", "--screenshot-caption-file"]),
  list: new Set([]),
  render: new Set([]),
};
const BOOL_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  add: new Set([]),
  set: new Set([]),
  list: new Set(["--expect"]),
  render: new Set(["--all"]),
};
const VALUE_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  add: new Set([
    "--request-id", "--ledger", "--title", "--severity", "--status", "--target", "--command",
    "--artifact", "--quote", "--output", "--command-file", "--output-file", "--quote-file",
    "--repro", "--kb", "--summary", "--impact", "--remediation", "--cvss", "--cwe",
    "--cvss-justification", "--cve", "--cvss-vector", "--derived-from", "--technique",
    "--reference", "--remediation-term", "--screenshot", "--screenshot-caption", "--screenshot-caption-file",
  ]),
  set: new Set([
    "--request-id", "--ledger", "--id", "--expect", "--status", "--artifact", "--quote",
    "--corroboration", "--blocker", "--retest", "--refutation", "--quote-file",
    "--corroboration-file", "--summary", "--impact", "--remediation", "--cvss", "--cwe",
    "--cvss-justification", "--cve", "--cvss-vector", "--derived-from", "--technique",
    "--reference", "--remediation-term", "--screenshot", "--screenshot-caption", "--screenshot-caption-file",
  ]),
  list: new Set(["--ledger", "--status"]),
  render: new Set(["--ledger", "--lang", "--tipo", "--workspace", "--borrador"]),
};

function realThroughParent(p: string): string {
  return resolveRealPath(p, "/");
}

function insideReal(target: string, root: string): boolean {
  return target === root || target.startsWith(root + "/");
}

// Tokenizador cerrado sin shell ni escapes: sólo comillas simples o dobles balanceadas.
function tokenizeClosed(line: string): string[] | null {
  const out: string[] = [];
  let cur = "", inQ: "'" | '"' | null = null, hasTok = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQ) {
      if (ch === inQ) inQ = null;
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') { inQ = ch; hasTok = true; continue; }
    if (ch === " " || ch === "\t") {
      if (hasTok) { out.push(cur); cur = ""; hasTok = false; }
      continue;
    }
    cur += ch;
    hasTok = true;
  }
  if (inQ !== null) return null;
  if (hasTok) out.push(cur);
  return out;
}

// Devuelve null si el comando NO nombra findings.py (va al contenedor).
// Si nombra findings.py, devuelve ok (argv validado para execFile host con rutas relativas a wsDir para
// --artifact/--*-file/--borrador y --ledger absoluto exacto) o reject (bloqueo fail-closed).
export function parseLedgerCliArgv(command: string, cwd: string, wsDir: string, repoRoot: string): LedgerParsed | null {
  if (!command.includes("findings.py")) return null;
  if (LEDGER_METACHARS.test(command)) {
    return { kind: "reject", reason: "GEKKO: llamada a findings.py rechazada — contiene metacaracteres de shell o saltos de línea (sin excepción host ni fallback)." };
  }
  const tokens = tokenizeClosed(command.trim());
  if (!tokens || tokens.length < 2) {
    return { kind: "reject", reason: "GEKKO: llamada a findings.py rechazada — comillas desbalanceadas o argumentos incompletos." };
  }
  let idx = 0;
  if (tokens[0] === "python3") idx = 1;
  const scriptTok = tokens[idx];
  let expectedScript: string;
  let resolvedScript: string;
  let realWs: string;
  try {
    expectedScript = realThroughParent(join(repoRoot, ".claude", "tools", "findings.py"));
    if (!scriptTok || !/(?:^|\/)\.claude\/tools\/findings\.py$/.test(scriptTok)) {
      return { kind: "reject", reason: "GEKKO: llamada a findings.py rechazada — ruta del script no es .claude/tools/findings.py." };
    }
    resolvedScript = realThroughParent(isAbsolute(scriptTok) ? scriptTok : resolve(cwd, scriptTok));
    realWs = realThroughParent(wsDir);
  } catch (e) {
    return { kind: "reject", reason: `GEKKO: no se pudo resolver la ruta en findings.py (${(e as NodeJS.ErrnoException).code ?? "invalid_path"}).` };
  }
  if (resolvedScript !== expectedScript) {
    return { kind: "reject", reason: "GEKKO: llamada a findings.py rechazada — la ruta no resuelve al findings.py real del repo." };
  }
  const sub = tokens[idx + 1];
  if (!sub || !Object.hasOwn(VALUE_FLAGS, sub)) {
    return { kind: "reject", reason: `GEKKO: subcomando '${sub ?? ""}' de findings.py no permitido en la excepción host (sólo add, set, list, render).` };
  }
  const expectedLedger = join(realWs, "findings.jsonl");
  const allowedVal = VALUE_FLAGS[sub], allowedBool = BOOL_FLAGS[sub], repeatable = REPEATABLE_FLAGS[sub];
  const seen = new Set<string>();
  const validated: string[] = [sub];
  let sawLedger = false;

  for (let i = idx + 2; i < tokens.length; i++) {
    const tok = tokens[i];
    if (!tok.startsWith("--")) {
      return { kind: "reject", reason: `GEKKO: argumento posicional inesperado '${tok}' en findings.py ${sub}.` };
    }
    const eq = tok.indexOf("=");
    const flag = eq >= 0 ? tok.slice(0, eq) : tok;
    if (allowedBool.has(flag)) {
      if (eq >= 0) return { kind: "reject", reason: `GEKKO: flag booleano '${flag}' no acepta valor en findings.py ${sub}.` };
      if (seen.has(flag)) return { kind: "reject", reason: `GEKKO: flag '${flag}' repetido en findings.py ${sub}.` };
      seen.add(flag);
      validated.push(flag);
      continue;
    }
    if (!allowedVal.has(flag)) {
      return { kind: "reject", reason: `GEKKO: flag '${flag}' no permitido en findings.py ${sub}.` };
    }
    if (!repeatable.has(flag) && seen.has(flag)) {
      return { kind: "reject", reason: `GEKKO: flag '${flag}' repetido (no repetible) en findings.py ${sub}.` };
    }
    seen.add(flag);
    const val = eq >= 0 ? tok.slice(eq + 1) : tokens[++i];
    if (val === undefined) {
      return { kind: "reject", reason: `GEKKO: falta el valor para '${flag}' en findings.py ${sub}.` };
    }
    if (flag === "--ledger") {
      let viaCwd: string, viaWs: string;
      try {
        viaCwd = realThroughParent(isAbsolute(val) ? val : resolve(cwd, val));
        viaWs = realThroughParent(isAbsolute(val) ? val : resolve(realWs, val));
      } catch (e) {
        return { kind: "reject", reason: `GEKKO: --ledger inválido (${(e as NodeJS.ErrnoException).code ?? "invalid_path"}).` };
      }
      if (viaCwd !== expectedLedger && viaWs !== expectedLedger) {
        return { kind: "reject", reason: "GEKKO: --ledger sólo puede apuntar exactamente al findings.jsonl del workspace activo." };
      }
      sawLedger = true;
      validated.push(flag, expectedLedger);
      continue;
    }
    if (FINDING_PATH_FLAGS.has(flag)) {
      // findings.py rechaza rutas absolutas en --artifact y --*-file (ledger.py:648,804):
      // resolver relativo contra realWs, rechazar escapes/symlinks colgantes y pasar relative(realWs, realPath).
      let realPath: string;
      try { realPath = resolveRealPath(val, realWs); }
      catch (e) { return { kind: "reject", reason: `GEKKO: '${flag}' inválido (${(e as NodeJS.ErrnoException).code ?? "invalid_path"}).` }; }
      if (!insideReal(realPath, realWs) || realPath === realWs) {
        return { kind: "reject", reason: `GEKKO: '${flag}' apunta fuera del workspace activo (no permitido en excepción host).` };
      }
      validated.push(flag, relative(realWs, realPath));
      continue;
    }
    validated.push(flag, val);
  }

  if (!sawLedger) validated.push("--ledger", expectedLedger);
  return { kind: "ok", file: resolvePythonBin(), args: ["-I", expectedScript, ...validated], subcommand: sub };
}

// Allowlist mínima para el cliente `docker` en host: preserva localizadores del daemon Docker
// pero excluye secretos LLM, sockets PG, PI_* y SSH_AUTH_SOCK. Nunca se pasa `-e` a `docker exec`.
const DOCKER_CLIENT_ENV_KEYS = [
  "PATH", "HOME", "USER", "XDG_RUNTIME_DIR", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT",
  "TMPDIR", "TERM", "LANG", "LC_ALL",
] as const;

export function minimalContainerEnv(hostEnv: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {
    PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    HOME: "/root",
    TERM: "xterm-256color",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
  };
  for (const key of DOCKER_CLIENT_ENV_KEYS) {
    const val = hostEnv[key];
    if (typeof val === "string" && val !== "") out[key] = val;
  }
  return out;
}

export type ExecOptions = {
  onData: (data: Buffer) => void;
  signal?: AbortSignal;
  timeout?: number;
  env?: NodeJS.ProcessEnv;
};

export type ToolboxBashDeps = {
  mode: () => "os" | "toolbox" | null;
  skipContainment: () => boolean;
  execState: () => "lista" | "caída" | null;
  containerId: () => string | undefined;
  wsDir: () => string | undefined;
  repoRoot: () => string;
  hostEnv?: () => NodeJS.ProcessEnv;
  spawnFn?: typeof spawn;
  execFileFn?: typeof execFile;
};

// pi-hitl.sh corre `cd repoRoot`, así que Pi pasa cwd=repoRoot: en modo toolbox se traduce a realWs (igual que session_*).
export function validContainerCwd(cwd: string, wsDir: string | undefined, repoRoot: string): string | null {
  let realCwd: string, toolsDir: string, realRepo: string, realWs: string | null;
  try {
    realCwd = realThroughParent(cwd);
    realRepo = realThroughParent(repoRoot);
    toolsDir = realThroughParent(join(repoRoot, ".claude", "tools"));
    realWs = wsDir ? realThroughParent(wsDir) : null;
  } catch {
    return null;
  }
  if (realWs && insideReal(realCwd, realWs)) return realCwd;
  if (insideReal(realCwd, toolsDir)) return realCwd;
  if (realWs && insideReal(realCwd, realRepo)) return realWs;
  return null;
}

function exitCodeFromSignal(signal: NodeJS.Signals | null): number | null {
  if (!signal) return null;
  const sigNum = (osConstants.signals as Record<string, number>)[signal];
  return typeof sigNum === "number" ? 128 + sigNum : 1;
}

export function createToolboxBashOperations(deps: ToolboxBashDeps): {
  exec: (command: string, cwd: string, options: ExecOptions) => Promise<{ exitCode: number | null }>;
} {
  const doSpawn = deps.spawnFn ?? spawn;
  const doExecFile = deps.execFileFn ?? execFile;

  return {
    async exec(command: string, cwd: string, options: ExecOptions): Promise<{ exitCode: number | null }> {
      if (process.env.GEKKO_ONBOARDING_READY || process.env.GEKKO_EXEC === "pending") {
        options.onData(Buffer.from("GEKKO: Configuración pendiente; ejecución bloqueada (fail-closed).\n", "utf-8"));
        return { exitCode: 1 };
      }
      const mode = deps.mode();
      const wsDir = deps.wsDir();
      const repoRoot = deps.repoRoot();

      // Excepción ledgerCliOnly en host sin shell (también en toolbox).
      if (wsDir && command.includes("findings.py")) {
        const parsed = parseLedgerCliArgv(command, cwd, wsDir, repoRoot);
        if (parsed?.kind === "reject") {
          options.onData(Buffer.from(parsed.reason + "\n", "utf-8"));
          return { exitCode: 1 };
        }
        if (parsed?.kind === "ok") {
          return await new Promise<{ exitCode: number | null }>((resolvePromise) => {
            doExecFile(
              parsed.file,
              parsed.args,
              {
                cwd: realThroughParent(wsDir),
                env: deps.hostEnv ? deps.hostEnv() : process.env,
                timeout: options.timeout ? options.timeout * 1000 : undefined,
                signal: options.signal,
                maxBuffer: 8 * 1024 * 1024,
              },
              (err, stdout, stderr) => {
                if (stdout) options.onData(Buffer.from(stdout, "utf-8"));
                if (stderr) options.onData(Buffer.from(stderr, "utf-8"));
                if (!err) resolvePromise({ exitCode: 0 });
                else {
                  const code = typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : 1;
                  resolvePromise({ exitCode: code });
                }
              },
            );
          });
        }
      }

      // Escape explícito --dangerously-skip-containment: corre en host (fail-closed ante modo nulo).
      if (mode === "os" && deps.skipContainment()) {
        return await new Promise<{ exitCode: number | null }>((resolvePromise) => {
          const child = doSpawn("bash", ["-c", command], {
            cwd,
            env: options.env ?? process.env,
            stdio: ["ignore", "pipe", "pipe"],
          });
          let done = false;
          const finish = (code: number | null) => { if (!done) { done = true; resolvePromise({ exitCode: code }); } };
          let timer: NodeJS.Timeout | undefined;
          if (options.timeout && options.timeout > 0) timer = setTimeout(() => { child.kill("SIGKILL"); }, options.timeout * 1000);
          const onAbort = () => child.kill("SIGKILL");
          options.signal?.addEventListener("abort", onAbort, { once: true });
          child.stdout?.on("data", (d: Buffer) => options.onData(d));
          child.stderr?.on("data", (d: Buffer) => options.onData(d));
          child.on("error", (err) => { options.onData(Buffer.from(String(err) + "\n", "utf-8")); finish(1); });
          child.on("close", (code, sig) => {
            if (timer) clearTimeout(timer);
            options.signal?.removeEventListener("abort", onAbort);
            finish(code ?? exitCodeFromSignal(sig));
          });
        });
      }

      // Modo toolbox (default): SIEMPRE dentro de gekko-tb-<ws>. Cero fallback al host.
      if (mode !== "toolbox") {
        options.onData(Buffer.from("GEKKO: modo de ejecución inválido o sin --dangerously-skip-containment; ejecución bloqueada (fail-closed).\n", "utf-8"));
        return { exitCode: 1 };
      }
      if (deps.execState() !== "lista") {
        options.onData(Buffer.from("GEKKO: toolbox no está en estado 'lista'; ejecución bloqueada sin fallback al host.\n", "utf-8"));
        return { exitCode: 1 };
      }
      const id = deps.containerId();
      if (!id || !CONTAINER_ID_RE.test(id)) {
        options.onData(Buffer.from("GEKKO: GEKKO_TOOLBOX no es un ID de contenedor válido (64 hex); ejecución bloqueada.\n", "utf-8"));
        return { exitCode: 1 };
      }
      const realCwd = validContainerCwd(cwd, wsDir, repoRoot);
      if (!realCwd) {
        options.onData(Buffer.from(`GEKKO: cwd '${cwd}' está fuera de los montajes permitidos del contenedor (<ws_dir> o .claude/tools); ejecución bloqueada.\n`, "utf-8"));
        return { exitCode: 1 };
      }

      const clientEnv = minimalContainerEnv(deps.hostEnv ? deps.hostEnv() : process.env);
      const marker = `/tmp/.gekko-exec-${randomBytes(8).toString("hex")}.pid`;
      // setsid -w espera al proceso líder y preserva su exit code; sin exec delante de bash -c para que trap EXIT limpie .pid.
      const inner = 'printf "%s\\n" "$$" > "$1"; trap "rm -f \\"$1\\"" EXIT; bash -c "$2"';
      const killContainerGroup = () => {
        try {
          doExecFile(
            "docker",
            ["exec", id, "sh", "-c", `p=$(cat ${marker} 2>/dev/null); [ -n "$p" ] && kill -KILL -- "-$p" 2>/dev/null; rm -f ${marker}`],
            { env: clientEnv, timeout: 3000 },
            () => { /* best-effort */ },
          );
        } catch { /* best-effort */ }
      };

      return await new Promise<{ exitCode: number | null }>((resolvePromise) => {
        // Allowlist mínima del cliente docker: ignoramos por completo options.env y nunca pasamos `-e`.
        const child = doSpawn("docker", ["exec", "-i", "-w", realCwd, id, "setsid", "-w", "sh", "-c", inner, "_", marker, command], {
          env: clientEnv,
          stdio: ["ignore", "pipe", "pipe"],
        });
        let done = false;
        const finish = (code: number | null) => { if (!done) { done = true; resolvePromise({ exitCode: code }); } };
        const abortAndKill = () => { killContainerGroup(); child.kill("SIGKILL"); };
        let timer: NodeJS.Timeout | undefined;
        if (options.timeout && options.timeout > 0) timer = setTimeout(abortAndKill, options.timeout * 1000);
        options.signal?.addEventListener("abort", abortAndKill, { once: true });
        child.stdout?.on("data", (d: Buffer) => options.onData(d));
        child.stderr?.on("data", (d: Buffer) => options.onData(d));
        child.on("error", (err) => { options.onData(Buffer.from(`GEKKO: fallo al ejecutar docker exec: ${String(err)}\n`, "utf-8")); finish(1); });
        child.on("close", (code, sig) => {
          if (timer) clearTimeout(timer);
          options.signal?.removeEventListener("abort", abortAndKill);
          finish(code ?? exitCodeFromSignal(sig));
        });
      });
    },
  };
}
