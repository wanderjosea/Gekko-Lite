// Coordinación multimodelo (spec 073A).
import { fileURLToPath } from "node:url";
import { dirname, isAbsolute, join } from "node:path";
import { accessSync, constants, mkdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { spawnSync } from "node:child_process";
import { CliError, WS_NONE, rootDir, validWorkspaceName } from "./base.ts";
import { writePrivateRegularFile } from "./egress.ts";

export const COORD_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const COORD_MIGRATION_HINT = "PostgreSQL pendiente. Revisá ./setup.sh --postgres-status y el espacio en Alt+W. Tras activarlo, usá /gekko-coord replace-session y /gekko-coord status para verificar active.";
const COORD_REASON_RE = /^[a-z0-9_]{1,48}$/;
const CTRL_RE = /[\x00-\x1f\x7f]/g;

function isExecutableFile(p: string): boolean {
  if (!p || !isAbsolute(p) || /[\x00-\x1f\x7f]/.test(p)) return false;
  try {
    if (!statSync(p).isFile()) return false;
    accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function resolvePythonBin(env: NodeJS.ProcessEnv = process.env, isExec: (p: string) => boolean = isExecutableFile): string {
  const override = env.GEKKO_PYTHON;
  if (typeof override === "string" && override !== "" && isExec(override)) return override;
  const home = typeof env.HOME === "string" && env.HOME !== "" ? env.HOME : homedir();
  const venvPy = join(home, ".local", "share", "gekko", "venv", "bin", "python3");
  if (isExec(venvPy)) return venvPy;
  return "python3";
}

export function writeCoordStateFile(stateFile: string, obj: Record<string, unknown>): void {
  mkdirSync(dirname(stateFile), { recursive: true, mode: 0o700 });
  writePrivateRegularFile(stateFile, JSON.stringify(obj) + "\n", "el estado de coordinación");
}

function cleanCoordText(raw: string, maxLen = 128): string {
  return raw.replace(CTRL_RE, "").trim().slice(0, maxLen);
}

export type CoordLaunchResult =
  | { exitCode: 0; warnings: string[] }
  | { exitCode: 1; error: string };

export function parseCoordLaunchReply(
  raw: string,
  opts: { workspace: string; requestedName?: string | null; model: string },
): { result: CoordLaunchResult; fallbackState?: Record<string, unknown> } {
  const safeWs = opts.workspace === WS_NONE || validWorkspaceName(opts.workspace) ? opts.workspace : "?";
  const reqName = typeof opts.requestedName === "string" && COORD_NAME_RE.test(opts.requestedName) ? opts.requestedName : null;
  const safeModel = cleanCoordText(opts.model, 128) || "?";
  const fallback = (reason: string) => ({
    result: { exitCode: 0 as const, warnings: [`coordinación no disponible: ${reason}`] },
    fallbackState: { v: 1, state: "degraded", workspace: safeWs, reason, requested_name: reqName },
  });

  let parsed: unknown;
  try {
    const trimmed = raw.trim();
    if (!trimmed) return fallback("unavailable");
    parsed = JSON.parse(trimmed);
  } catch {
    return fallback("unavailable");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return fallback("unavailable");
  const obj = parsed as Record<string, unknown>;

  if (obj.ok === false) {
    const code = typeof obj.code === "string" && COORD_REASON_RE.test(obj.code) ? obj.code : "unavailable";
    if (code === "name_taken") {
      return {
        result: {
          exitCode: 1,
          error: `error: ya hay una sesión viva con el nombre '${reqName ?? "?"}' en el workspace '${safeWs}'; Pi no arranca.`,
        },
      };
    }
    if (code === "invalid_name") {
      return {
        result: {
          exitCode: 1,
          error: "error: GEKKO_SESSION_NAME inválido (debe cumplir [a-z0-9][a-z0-9_-]{0,31}); Pi no arranca.",
        },
      };
    }
    return fallback(code);
  }

  if (obj.ok === true) {
    if (obj.state === "not_configured") return { result: { exitCode: 0, warnings: [] } };
    if (obj.state === "degraded") {
      const reason = typeof obj.reason === "string" && COORD_REASON_RE.test(obj.reason) ? obj.reason : "unavailable";
      return {
        result: {
          exitCode: 0,
          warnings: [reason === "migration_pending"
            ? COORD_MIGRATION_HINT
            : `coordinación no disponible: ${reason} (tablero y escrituras bloqueados hasta /gekko-coord replace-session)`],
        },
      };
    }
    if (obj.state === "active") {
      const warnings: string[] = [];
      if (Array.isArray(obj.other_provider_models)) {
        const others = obj.other_provider_models
          .filter((m): m is string => typeof m === "string")
          .map((m) => cleanCoordText(m, 128))
          .filter((m) => m.length > 0);
        if (others.length > 0) {
          warnings.push(`Provider con otro modelo activo (${others.join(", ")}; esta sesión usa ${safeModel}) — posible recarga en el servidor`);
        }
      }
      return { result: { exitCode: 0, warnings } };
    }
  }

  return fallback("unavailable");
}

function parseFlagArgs(argv: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (!tok.startsWith("--")) throw new CliError(`argumento inesperado: ${tok}`);
    const key = tok.slice(2);
    const val = argv[i + 1];
    if (val === undefined) throw new CliError(`falta valor para --${key}`);
    out[key] = val;
    i += 1;
  }
  return out;
}

export type CoordCliRunner = (file: string, args: string[]) => { code: number | null; out: string };
const coordCli = fileURLToPath(new URL("../../.claude/tools/coord.py", import.meta.url));
const defaultCoordCliRunner: CoordCliRunner = (file, args) => {
  const r = spawnSync(file, args, { encoding: "utf-8", timeout: 10000, maxBuffer: 65536 });
  return { code: r.status, out: r.stdout ?? "" };
};

export function coordLaunch(
  opts: { root: string; workspace: string; name?: string; provider: string; model: string; llmUrl: string; modelsFile: string; stateFile: string },
  run: CoordCliRunner = defaultCoordCliRunner,
  writeState: (p: string, obj: Record<string, unknown>) => void = writeCoordStateFile,
): CoordLaunchResult {
  if (opts.name !== undefined && opts.name !== "" && !COORD_NAME_RE.test(opts.name)) {
    return {
      exitCode: 1,
      error: "error: GEKKO_SESSION_NAME inválido (debe cumplir [a-z0-9][a-z0-9_-]{0,31}); Pi no arranca.",
    };
  }
  const pyArgs = [
    "-I", "-B", coordCli, "session-start",
    "--root", opts.root,
    "--workspace", opts.workspace,
    ...(opts.name ? ["--name", opts.name] : []),
    "--provider", opts.provider,
    "--model", opts.model,
    "--llm-url", opts.llmUrl,
    "--models-file", opts.modelsFile,
    "--state-file", opts.stateFile,
  ];
  let out = "";
  try {
    const r = run(resolvePythonBin(), pyArgs);
    out = r.out;
  } catch {
    out = "";
  }
  const { result, fallbackState } = parseCoordLaunchReply(out, {
    workspace: opts.workspace,
    requestedName: opts.name ?? null,
    model: opts.model,
  });
  if (fallbackState !== undefined) {
    try { writeState(opts.stateFile, fallbackState); } catch { /* fail-closed warning already emitted */ }
  }
  return result;
}

export function coordLaunchCli(argv: string[]): number {
  const f = parseFlagArgs(argv);
  const root = f.root ?? rootDir();
  const workspace = f.workspace ?? WS_NONE;
  const stateFile = f["state-file"] ?? "";
  if (!stateFile || !isAbsolute(stateFile) || /[\x00-\x1f\x7f]/.test(stateFile)) {
    throw new CliError("coord-launch requiere --state-file absoluto válido");
  }
  const res = coordLaunch({
    root,
    workspace,
    ...(f.name !== undefined && f.name !== "" ? { name: f.name } : {}),
    provider: f.provider ?? "",
    model: f.model ?? "",
    llmUrl: f["llm-url"] ?? "",
    modelsFile: f["models-file"] ?? "",
    stateFile,
  });
  if (res.exitCode !== 0) {
    process.stderr.write(`${res.error}\n`);
    return 1;
  }
  for (const w of res.warnings) process.stdout.write(`${w}\n`);
  return 0;
}

export function coordCloseCli(argv: string[]): number {
  const f = parseFlagArgs(argv);
  const root = f.root ?? rootDir();
  const stateFile = f["state-file"] ?? "";
  if (!stateFile || !isAbsolute(stateFile) || /[\x00-\x1f\x7f]/.test(stateFile)) return 0;
  try {
    defaultCoordCliRunner(resolvePythonBin(), [
      "-I", "-B", coordCli, "session-close",
      "--root", root,
      "--state-file", stateFile,
    ]);
  } catch { /* best-effort idempotent close */ }
  return 0;
}
