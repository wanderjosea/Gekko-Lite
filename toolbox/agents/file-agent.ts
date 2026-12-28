// Herramientas de los subagentes de archivos (spec 107). Cada entrada (gekko-*.ts) fija qué agente es y dónde escribe: lo
// decide el archivo que nombra el frontmatter, nunca un argumento del modelo. El hijo no carga gekko-guard: los límites,
// el cerco de las lecturas y la comprobación de escrituras se aplican acá.
import {
  createEditToolDefinition, createFindToolDefinition, createGrepToolDefinition, createLsToolDefinition,
  createReadToolDefinition, createWriteToolDefinition, type ExtensionAPI, type ExtensionContext, type ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { realpathSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { mimicryNote } from "../gekko-panel.ts";
import { processContent } from "../guard/firewall.ts";
import { fenceNote, kbVerifiedRead, kbWrap, sanitizeContent } from "../guard/kb-verified.ts";
import { resultPolicy } from "../guard/scope.ts";
import { type FileSubagent, type SubagentHost, subagentHost } from "../guard/subagents.ts";
import { checkLocalPath, resolveRealPath } from "../workspace/local-bounds.ts";
import { findTargetData, readPinnedFile, replaceFile, withPinnedPath } from "./pinned-files.ts";

export type WriteArea = "kb" | "content";
type Content = Array<{ type: string; text?: string }>;
type Input = Record<string, unknown>;

const REPO_ROOT = realpathSync(fileURLToPath(new URL("../..", import.meta.url)));
const READERS = { read: createReadToolDefinition, grep: createGrepToolDefinition, find: createFindToolDefinition, ls: createLsToolDefinition };

const isInside = (path: string, directory: string): boolean => path === directory || path.startsWith(directory + sep);

/** El guard del padre, sólo si el operador lo habilitó y, en toolbox, si ésta es la sesión hija aprobada. */
function requireHost(ctx: ExtensionContext): SubagentHost {
  const host = subagentHost();
  const isAllowed = host?.enabled() && (!host.contained()
    || (!host.run?.revoked && host.run?.childSessionId === ctx.sessionManager.getSessionId()));
  if (!host || !isAllowed) throw new Error("GEKKO: subagente no habilitado por el operador; no uses más herramientas y terminá.");
  return host;
}

/** Sólo una sesión que arranca mientras el padre espera a este tipo de agente, y sin ninguna herramienta ajena. */
function claimRun(type: FileSubagent, hasOnlyOwnTools: boolean, sessionId: string): void {
  const host = subagentHost();
  const run = host?.run;
  if (!host?.enabled() || !run || run.type !== type || run.childSessionId !== undefined || !hasOnlyOwnTools) return;
  run.childSessionId = sessionId;
}

/** El mismo saneado y cerco que gekko-guard aplica a las lecturas de la sesión principal. */
function fenceResult(host: SubagentHost, toolName: string, input: Input, content: Content, cwd: string): Content {
  const verified = kbVerifiedRead(host.kbTrust, toolName, input, content, cwd);
  if (verified !== null) return [{ type: "text", text: kbWrap(verified) }];
  const policy = resultPolicy(toolName, input, cwd);
  if (policy === "pass") return content;
  const sanitized = sanitizeContent(content, policy === "fence");
  const note = policy === "fence" && !sanitized.failed ? fenceNote(content) : null;
  if (note) sanitized.content.push({ type: "text", text: note });
  const mimicry = mimicryNote(toolName, sanitized.content);
  if (mimicry) sanitized.content.unshift({ type: "text", text: `[GEKKO] ${mimicry}` });
  return sanitized.content;
}

/** Toolbox: el archivo se fija antes de que Pi lo abra, y las rutas de /proc no llegan al modelo. */
async function runReader(toolName: keyof typeof READERS, host: SubagentHost, input: Input, ctx: ExtensionContext,
  run: (input: Input) => Promise<{ content: Content }>): Promise<{ content: Content }> {
  if (!host.contained()) return run(input);
  const options = host.bounds();
  const bound = checkLocalPath(toolName, typeof input.path === "string" && input.path !== "" ? input.path : ".", ctx.cwd, options);
  if (!bound.ok) throw new Error(bound.reason);
  const workspace = options.wsDir ? resolveRealPath(options.wsDir, "/") : null;
  const base = workspace && isInside(bound.realPath, workspace) ? workspace : resolveRealPath(options.repoRoot, "/");
  return withPinnedPath(base, bound.realPath, async (pinned) => {
    const restore = (text: string) => text.replaceAll(pinned, bound.realPath);
    try {
      const result = await run({ ...input, path: pinned });
      return { ...result, content: result.content.map((part) => part.type === "text" ? { ...part, text: restore(part.text!) } : part) };
    } catch (error) { throw new Error(restore((error as Error).message)); }
  });
}

function registerReader(pi: ExtensionAPI, toolName: keyof typeof READERS): void {
  const definition = READERS[toolName](process.cwd()) as ToolDefinition;
  pi.registerTool({
    ...definition,
    name: `gk_${toolName}`,
    async execute(id, params, signal, onUpdate, ctx) {
      const host = requireHost(ctx);
      const input = params as Input;
      const piTool = READERS[toolName](ctx.cwd) as ToolDefinition;
      // Los errores de Pi pueden traer nombres de archivos del objetivo; las negativas de Gekko salen sin cercar.
      const runPiTool = async (pinned: Input) => {
        try { return await piTool.execute(id, pinned as never, signal, onUpdate, ctx) as { content: Content }; }
        catch (error) { throw new Error(processContent((error as Error).message)); }
      };
      const result = await runReader(toolName, host, input, ctx, runPiTool);
      return { ...result, content: fenceResult(host, toolName, input, result.content, ctx.cwd), details: undefined } as never;
    },
  });
}

/** Ruta relativa al repo de un destino permitido dentro de `area`; los índices y el grafo generados de kb/ no se tocan. */
function writableTarget(area: WriteArea, path: string): string {
  const inArea = relative(join(REPO_ROOT, area), path);
  const isOutside = inArea === "" || inArea === ".." || inArea.startsWith(`..${sep}`) || isAbsolute(inArea);
  const isGenerated = area === "kb" && (inArea === "README.md" || inArea.split(sep)[0] === "_graph");
  if (isOutside || isGenerated) {
    throw new Error(`GEKKO: este subagente sólo escribe en ${area}/${area === "kb" ? " (README.md y _graph/ los mantiene la sesión principal)" : ""}.`);
  }
  return join(area, inArea);
}

function readCurrent(path: string): string {
  try { return readPinnedFile(REPO_ROOT, path).toString("utf8"); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return "";
    throw error;
  }
}

/** Sólo se comprueban las líneas que la escritura agrega: la KB ya publicada trae ejemplos que la regla marcaría. */
function writeChecked(host: SubagentHost, type: FileSubagent, area: WriteArea, path: string, content: string): void {
  const target = writableTarget(area, path);
  const published = new Set(readCurrent(path).split("\n"));
  const added = content.split("\n").filter((line) => !published.has(line));
  const found = findTargetData([target, ...added].join("\n"), {
    toolsDir: join(REPO_ROOT, ".claude", "tools"),
    root: process.env.GEKKO_WS_ROOT || REPO_ROOT,
    workspace: process.env.GEKKO_WORKSPACE ?? "",
  });
  if (found.length > 0) {
    throw new Error(`GEKKO: parece un dato de un objetivo; no se escribió nada (${found.slice(0, 5).join("; ")}). Usá descriptores genéricos y rangos de documentación.`);
  }
  replaceFile(REPO_ROOT, path, content);
  host.reportChange(type, target);
}

function registerWriters(pi: ExtensionAPI, type: FileSubagent, area: WriteArea): void {
  const definitions = (cwd: string, host: () => SubagentHost) => {
    const operations = {
      mkdir: async () => {},
      access: async (path: string) => { writableTarget(area, path); readPinnedFile(REPO_ROOT, path); },
      readFile: async (path: string) => { writableTarget(area, path); return readPinnedFile(REPO_ROOT, path); },
      writeFile: async (path: string, content: string) => writeChecked(host(), type, area, path, content),
    };
    return {
      write: createWriteToolDefinition(cwd, { operations }) as ToolDefinition,
      edit: createEditToolDefinition(cwd, { operations }) as ToolDefinition,
    };
  };
  const described = definitions(process.cwd(), () => { throw new Error("GEKKO: sin sesión"); });
  for (const toolName of ["write", "edit"] as const) {
    pi.registerTool({
      ...described[toolName],
      name: `gk_${toolName}`,
      async execute(id, params, signal, onUpdate, ctx) {
        const host = requireHost(ctx);
        const path = (params as Input).path;
        if (typeof path !== "string" || path.split(/[\\/]/).includes("..")) throw new Error("GEKKO: ruta de escritura inválida (sin '..').");
        return definitions(ctx.cwd, () => host)[toolName].execute(id, params, signal, onUpdate, ctx);
      },
    });
  }
}

export function mountFileAgent(pi: ExtensionAPI, type: FileSubagent, area: WriteArea | null): void {
  const ownTools = new Set([...Object.keys(READERS), ...(area ? ["write", "edit"] : [])].map((name) => `gk_${name}`));
  for (const toolName of Object.keys(READERS) as (keyof typeof READERS)[]) registerReader(pi, toolName);
  if (area) registerWriters(pi, type, area);
  pi.on("before_agent_start", (_event, ctx) => {
    claimRun(type, pi.getActiveTools().every((name) => ownTools.has(name)), ctx.sessionManager.getSessionId());
  });
}
