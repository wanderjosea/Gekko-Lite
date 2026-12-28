// Gestor de endpoints LLM OpenAI-compatibles (spec 099, REQ-WS-025): validadores puros, sonda de /models acotada y
// delegación de TODA escritura de perfil a tools/setup_profile.py (escritor único bajo .gekko-profile.lock).
// Sin bindings mutables exportados; ningún secreto viaja por argv (stdin JSON) ni se devuelve en resultados.
import * as http from "node:http";
import * as https from "node:https";
import { execFileSync, spawnSync } from "node:child_process";
import { closeSync, constants, fstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { LookupFunction } from "node:net";

import { t } from "../panel/i18n.ts";

export const PROVIDER_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const KEY_VAR_RE = /^GEKKO_[A-Z0-9_]{1,32}_KEY$/;
export const MODEL_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;
export const PROBE_TIMEOUT_MS = 3000;
export const PROBE_MAX_BYTES = 262144;
export const PROBE_MAX_MODELS = 200;
const JSON_FILE_MAX = 1 << 20;

export type EndpointPaths = { repoRoot: string; profileDir: string; credEnv: string; hitlEnv: string };
export type ProbeOptions = { apiKey?: string; timeoutMs?: number; maxBytes?: number; lookup?: LookupFunction };
export type ProbeResult =
  | { ok: true; status: 200; models: string[]; withheldAuth: boolean }
  | { ok: false; error: string; status?: number; withheldAuth: boolean };
export type EndpointApplyPayload = {
  provider: string; baseUrl: string; api?: string;
  models: { id: string; name?: string; contextWindow?: number; maxTokens?: number; reasoning?: boolean; input?: string[]; cost?: Record<string, number> }[];
  keyVar?: string; secret?: string | null; noAuth?: boolean; keepKeyForNewUrl?: boolean;
  setDefault?: boolean; defaultModel?: string; setSubagent?: boolean; subagentModel?: string;
};
// Un modelo que Pi ya lista, propio o integrado, con los límites que Pi informa para él.
export type EndpointSelectPayload = { provider: string; model: EndpointApplyPayload["models"][number]; setDefault?: boolean; setSubagent?: boolean };
export type EndpointRemovePayload = { provider: string; removeKey?: boolean };
export type EndpointProvider = { name: string; baseUrl: string; api: string; keyVar: string | null; keyPresent: boolean; models: string[] };
export type EndpointOverview = {
  providers: EndpointProvider[];
  defaultProvider: string | null; defaultModel: string | null;
  subagent: { provider: string; model: string } | null;
};

// ---- validadores puros ----

export function stripControl(text: unknown): string {
  return String(text ?? "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g, "")
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b[@-Z\\-_]/g, "")
    .replace(/[\t\r\n]+/g, " ")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, "")
    .slice(0, 300);
}

export function validProviderName(name: unknown): name is string {
  return typeof name === "string" && PROVIDER_RE.test(name);
}

export function validKeyVar(name: unknown): name is string {
  return typeof name === "string" && KEY_VAR_RE.test(name);
}

export function validateEndpointBaseUrl(raw: unknown): string {
  if (typeof raw !== "string" || raw.length > 2048) throw new Error(t("baseUrl inválida"));
  if (!/^https?:\/\//.test(raw)) throw new Error(t("baseUrl debe empezar por http:// o https:// literal"));
  if (/[\x00-\x20\x7f\\$]/.test(raw)) throw new Error(t("baseUrl contiene caracteres no permitidos"));
  let url: URL;
  try { url = new URL(raw); } catch { throw new Error(t("baseUrl no es una URL válida")); }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error(t("baseUrl debe ser http: o https:"));
  if (url.username || url.password || raw.includes("@") && /\/\/[^/]*@/.test(raw)) throw new Error(t("baseUrl no admite usuario:clave@"));
  if (url.search || raw.includes("?")) throw new Error(t("baseUrl no admite ?query"));
  if (url.hash || raw.includes("#")) throw new Error(t("baseUrl no admite #fragmento"));
  if (!url.hostname) throw new Error(t("baseUrl sin host"));
  return url.origin + url.pathname.replace(/\/+$/, "");
}

export function deriveKeyVar(provider: string): string {
  if (!validProviderName(provider)) throw new Error(t("nombre de proveedor inválido"));
  const key = `GEKKO_${provider.toUpperCase().replace(/-/g, "_")}_KEY`;
  if (!KEY_VAR_RE.test(key)) throw new Error(t("no se pudo derivar una variable de clave válida"));
  return key;
}

export function sanitizeModelId(id: unknown): string | null {
  if (typeof id !== "string" || !MODEL_ID_RE.test(id)) return null;
  return id.split("/").some((part) => part === "..") ? null : id;
}

// Único punto autorizado para leer o inyectar una clave de proveedor en process.env (auditado por source-contracts.ts).
export function getProviderKeyFromProcessEnv(keyVar: string): string | undefined {
  if (typeof keyVar !== "string" || !KEY_VAR_RE.test(keyVar)) return undefined;
  return process.env[keyVar];
}

export function setProviderKeyInProcessEnv(keyVar: string, secret: string): void {
  if (typeof keyVar !== "string" || !KEY_VAR_RE.test(keyVar)) throw new Error(t("variable de clave no permitida"));
  if (typeof secret !== "string" || /[\r\n\0]/.test(secret)) throw new Error(t("clave inválida"));
  process.env[keyVar] = secret;
}

// ---- sonda ----

function bearerAllowed(url: URL): boolean {
  if (url.protocol === "https:") return true;
  const host = url.hostname;
  if (host === "localhost") return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (m.slice(1).some((x) => Number(x) > 255)) return false;
  return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

export function probeOpenAiEndpoint(baseUrl: string, options: ProbeOptions = {}): Promise<ProbeResult> {
  const timeoutMs = options.timeoutMs ?? PROBE_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? PROBE_MAX_BYTES;
  let normalized: string;
  let target: URL;
  try {
    normalized = validateEndpointBaseUrl(baseUrl);
    target = new URL(`${normalized}/models`);
  } catch (e) {
    return Promise.resolve({ ok: false, error: stripControl((e as Error).message), withheldAuth: false });
  }
  const wantsAuth = typeof options.apiKey === "string" && options.apiKey.length > 0 && !/[\r\n\0]/.test(options.apiKey);
  const sendAuth = wantsAuth && bearerAllowed(target);
  const withheldAuth = wantsAuth && !sendAuth;
  const headers: Record<string, string> = { Accept: "application/json", "User-Agent": "gekko-endpoint-probe" };
  if (sendAuth) headers.Authorization = `Bearer ${options.apiKey}`;
  return new Promise<ProbeResult>((done) => {
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    const finish = (result: ProbeResult) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      done(result);
    };
    let cause = "";   // el motivo de un corte propio gana a los errores que el corte provoca (aborted/ECONNRESET)
    const fail = (error: string, status?: number) => finish({ ok: false, error: stripControl(cause || error), ...(status ? { status } : {}), withheldAuth });
    const transport = target.protocol === "https:" ? https : http;
    const req = transport.request({
      method: "GET",
      hostname: target.hostname.replace(/^\[|\]$/g, ""),
      port: target.port || undefined,
      path: target.pathname,
      headers,
      agent: false,
      lookup: options.lookup,
    }, (res) => {
      const status = res.statusCode ?? 0;
      if (status >= 300 && status <= 399) {
        res.resume();
        req.destroy();
        fail(t("redirección rechazada (HTTP {status}): no se siguen redirects; usá la URL final en baseUrl", { status }), status);
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxBytes) {
          cause = t("respuesta excede {max} bytes", { max: maxBytes });
          req.destroy(new Error(cause));
          return;
        }
        chunks.push(chunk);
      });
      res.on("error", (e) => fail(t("error de lectura: {error}", { error: e.message })));
      res.on("aborted", () => fail(t("respuesta interrumpida")));
      res.on("end", () => {
        if (status === 401 || status === 403) {
          const hint = withheldAuth
            ? t(" · no se envió Authorization: Bearer sobre http:// hacia un nombre/host no privado para evitar fuga en claro; usá https:// o la IP LAN/Tailscale literal")
            : "";
          fail(t("HTTP {status}: el endpoint exige credenciales válidas{hint}", { status, hint }), status);
          return;
        }
        if (status !== 200) { fail(`HTTP ${status}`, status); return; }
        let body: unknown;
        try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { fail(t("respuesta no es JSON válido"), status); return; }
        const list = Array.isArray(body) ? body : (body && typeof body === "object" && Array.isArray((body as { data?: unknown }).data) ? (body as { data: unknown[] }).data : null);
        if (!list) { fail(t("respuesta sin lista de modelos (se esperaba { data: [...] })"), status); return; }
        const models: string[] = [];
        for (const item of list) {
          const id = sanitizeModelId(typeof item === "string" ? item : (item as { id?: unknown } | null)?.id);
          if (id && !models.includes(id)) models.push(id);
          if (models.length >= PROBE_MAX_MODELS) break;
        }
        finish({ ok: true, status: 200, models, withheldAuth });
      });
    });
    timer = setTimeout(() => { cause = t("timeout tras {ms} ms (plazo total)", { ms: timeoutMs }); req.destroy(new Error("timeout")); }, timeoutMs);
    req.on("error", (e: NodeJS.ErrnoException) => fail(`${e.code ? `${e.code}: ` : ""}${e.message}`));
    req.end();
  });
}

// ---- perfil (delegado en setup_profile.py) ----

export function resolveEndpointPaths(env: NodeJS.ProcessEnv = process.env): EndpointPaths {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
  const wsRoot = env.GEKKO_WS_ROOT || repoRoot;
  return {
    repoRoot,
    profileDir: env.PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent"),
    credEnv: env.GEKKO_CRED_ENV || join(wsRoot, ".gekko-state", "env"),
    hitlEnv: env.GEKKO_HITL_ENV || join(wsRoot, ".gekko-state", "pi-hitl.env"),
  };
}

function readJsonNoFollow(path: string): Record<string, unknown> | null {
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new Error(t("archivo de perfil inseguro: {path}", { path: stripControl(path) }));
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > JSON_FILE_MAX) throw new Error(t("archivo de perfil inseguro: {path}", { path: stripControl(path) }));
    const parsed = JSON.parse(readFileSync(fd, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null;
  } finally { closeSync(fd); }
}

function cleanEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  for (const key of ["PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "NODE_OPTIONS", "BASH_ENV", "ENV"]) delete env[key];
  return env;
}

function parseEnvValues(paths: EndpointPaths): Map<string, string> {
  const out = execFileSync("python3", ["-I", "-B", join(paths.repoRoot, "tools", "setup_profile.py"), "parse-env", paths.hitlEnv, paths.credEnv, paths.credEnv],
    { encoding: "utf8", timeout: 15000, env: cleanEnv(), stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 20 });
  const values = new Map<string, string>();
  for (const line of out.split("\n")) {
    const parts = line.split("\t");
    if (parts[0] === "SET" && parts.length >= 3) values.set(parts[1], parts.slice(2).join("\t"));
  }
  return values;
}

// Nunca devuelve valores de claves: sólo si la variable existe (archivo o proceso).
export function readEndpointsOverview(paths: EndpointPaths): EndpointOverview {
  const models = readJsonNoFollow(join(paths.profileDir, "models.json"));
  const alias = readJsonNoFollow(join(paths.profileDir, "modealias.json"));
  let env = new Map<string, string>();
  try { env = parseEnvValues(paths); } catch { /* archivo de entorno ausente o inválido: se informa sin valores */ }
  const providers: EndpointProvider[] = [];
  const raw = models?.providers;
  if (raw && typeof raw === "object") {
    for (const [name, value] of Object.entries(raw as Record<string, unknown>)) {
      const p = (value ?? {}) as Record<string, unknown>;
      const ref = typeof p.apiKey === "string" ? /^\$\{(GEKKO_[A-Z0-9_]{1,32}_KEY)\}$/.exec(p.apiKey) : null;
      const keyVar = ref ? ref[1] : null;
      providers.push({
        name: stripControl(name),
        baseUrl: stripControl(p.baseUrl),
        api: stripControl(p.api),
        keyVar,
        keyPresent: keyVar ? env.has(keyVar) || Boolean(process.env[keyVar]) : false,
        models: Array.isArray(p.models) ? (p.models as { id?: unknown }[]).map((m) => sanitizeModelId(m?.id)).filter((x): x is string => x !== null) : [],
      });
    }
  }
  const aliases = Array.isArray(alias?.aliases) ? alias!.aliases as Record<string, unknown>[] : [];
  const sub = aliases.find((a) => a && a.id === "sub-128k");
  let subagent: EndpointOverview["subagent"] = null;
  if (sub) {
    const target = typeof sub.target === "string" ? sub.target.split("/") : [];
    const provider = typeof sub.provider === "string" ? sub.provider : target.shift() ?? "";
    const model = typeof sub.model === "string" ? sub.model : target.join("/");
    subagent = { provider: stripControl(provider), model: stripControl(model) };
  }
  return {
    providers,
    defaultProvider: env.get("GEKKO_PROVIDER") ? stripControl(env.get("GEKKO_PROVIDER")) : null,
    defaultModel: env.get("GEKKO_MODEL") ? stripControl(env.get("GEKKO_MODEL")) : null,
    subagent,
  };
}

// Modelos tal como están en models.json (campos conocidos), para reaplicar un proveedor sin perder metadatos.
export function readProviderModels(paths: EndpointPaths, provider: string): EndpointApplyPayload["models"] {
  const raw = (readJsonNoFollow(join(paths.profileDir, "models.json"))?.providers as Record<string, { models?: unknown }> | undefined)?.[provider];
  const out: EndpointApplyPayload["models"] = [];
  for (const m of Array.isArray(raw?.models) ? raw!.models as Record<string, unknown>[] : []) {
    const id = sanitizeModelId(m?.id);
    if (!id) continue;
    const item: EndpointApplyPayload["models"][number] = { id };
    if (typeof m.name === "string" && m.name) item.name = m.name;
    if (Number.isInteger(m.contextWindow)) item.contextWindow = m.contextWindow as number;
    if (Number.isInteger(m.maxTokens)) item.maxTokens = m.maxTokens as number;
    if (typeof m.reasoning === "boolean") item.reasoning = m.reasoning;
    if (Array.isArray(m.input)) item.input = m.input as string[];
    if (m.cost && typeof m.cost === "object") item.cost = m.cost as Record<string, number>;
    out.push(item);
  }
  return out;
}

function runSetupProfile(paths: EndpointPaths, op: "endpoint-apply" | "endpoint-remove", payload: unknown): Record<string, unknown> {
  try {
    const out = execFileSync("python3", ["-I", "-B", join(paths.repoRoot, "tools", "setup_profile.py"), op, paths.profileDir, paths.credEnv, paths.hitlEnv],
      { input: JSON.stringify(payload), encoding: "utf8", timeout: 30000, env: cleanEnv(), stdio: ["pipe", "pipe", "pipe"], maxBuffer: 1 << 20 });
    return JSON.parse(out.trim().split("\n").pop() ?? "{}") as Record<string, unknown>;
  } catch (e) {
    const err = e as { stderr?: string | Buffer; message?: string };
    const stderr = typeof err.stderr === "string" ? err.stderr : err.stderr?.toString("utf8") ?? "";
    if (/\bkey_url_changed\b/.test(stderr)) throw new Error(t("la URL del proveedor cambia y su clave actual no se envía a otro destino sin confirmarlo: confirmalo en /gekko-endpoint, o pasá --prompt-key o --no-key"));
    if (/\blogin_name_taken\b/.test(stderr)) throw new Error(t("ese nombre es de un proveedor de Pi con credencial guardada por /login, y Pi enviaría esa clave a la URL nueva: elegí otro nombre"));
    if (/\bauth_unreadable\b/.test(stderr)) throw new Error(t("no se pudo leer auth.json del perfil de Pi para comprobar que el nombre esté libre: revisá ese archivo antes de agregar un proveedor"));
    throw new Error(stripControl(stderr.trim() || t("setup_profile.py falló")));
  }
}

export function applyEndpointConfig(paths: EndpointPaths, payload: EndpointApplyPayload): { ok: true; provider: string; keyVar: string; modelsCount: number } {
  return runSetupProfile(paths, "endpoint-apply", payload) as { ok: true; provider: string; keyVar: string; modelsCount: number };
}

// Sólo el predeterminado (pi-hitl.env) o el alias de subagentes: models.json y las claves quedan como están.
export function selectModelConfig(paths: EndpointPaths, { provider, model, setDefault, setSubagent }: EndpointSelectPayload): void {
  runSetupProfile(paths, "endpoint-apply", { provider, select: true, models: [model], setDefault, defaultModel: model.id, setSubagent, subagentModel: model.id });
}

export function removeEndpointConfig(paths: EndpointPaths, payload: EndpointRemovePayload): { ok: true; provider: string; removedKey: boolean } {
  return runSetupProfile(paths, "endpoint-remove", payload) as { ok: true; provider: string; removedKey: boolean };
}

// ---- selftest (REQ-WS-025) ----

export async function runEndpointsSelftest(req: (id: string) => void, ok: (c: boolean, m: string) => void): Promise<void> {
  req("REQ-WS-025");
  // validadores
  ok(validProviderName("basalt") && validProviderName("a_b-c") && !validProviderName("Basalt") && !validProviderName("-x") && !validProviderName("a".repeat(33)), "REQ-WS-025: validProviderName acota nombres");
  let rejected = 0;
  for (const bad of ["ftp://x/v1", "$HOST/v1", "http://u:p@h/v1", "http://h/v1?x=1", "http://h/v1#f", "http://h/\x07v1", "http://h/v1\\x", "file:///etc"]) {
    try { validateEndpointBaseUrl(bad); } catch { rejected++; }
  }
  ok(rejected === 8 && validateEndpointBaseUrl("http://192.0.2.27:8081/v1/") === "http://192.0.2.27:8081/v1" && validateEndpointBaseUrl("https://h.example") === "https://h.example", "REQ-WS-025: validateEndpointBaseUrl rechaza userinfo/query/fragmento/control/$ y normaliza la barra final");
  ok(deriveKeyVar("foo-bar") === "GEKKO_FOO_BAR_KEY" && deriveKeyVar("foo_bar") === "GEKKO_FOO_BAR_KEY", "REQ-WS-025: deriveKeyVar normaliza (la colisión foo-bar/foo_bar la rechaza setup_profile.py)");
  ok(sanitizeModelId("a/b:c.d") === "a/b:c.d" && sanitizeModelId("../x") === null && sanitizeModelId("a b") === null && sanitizeModelId("\x1b[31mx") === null && sanitizeModelId("a/../b") === null, "REQ-WS-025: sanitizeModelId filtra ANSI, '..' y espacios");
  ok(!/[\x1b\x00-\x08]/.test(stripControl("\x1b[31mrojo\x1b[0m\x07 \x1b]0;t\x07fin")), "REQ-WS-025: stripControl elimina secuencias ANSI/control");
  const savedKey = process.env.GEKKO_SELFTEST_ZZ_KEY;
  let envRejected = 0;
  for (const bad of ["PATH", "NODE_OPTIONS", "GEKKO_EXEC", "GEKKO_x_KEY", "GEKKO__KEY"]) { try { setProviderKeyInProcessEnv(bad, "v"); } catch { envRejected++; } }
  setProviderKeyInProcessEnv("GEKKO_SELFTEST_ZZ_KEY", "test-token-alpha-1");
  ok(envRejected === 5 && process.env.GEKKO_SELFTEST_ZZ_KEY === "test-token-alpha-1", "REQ-WS-025: setProviderKeyInProcessEnv sólo acepta ^GEKKO_[A-Z0-9_]{1,32}_KEY$");
  if (savedKey === undefined) delete process.env.GEKKO_SELFTEST_ZZ_KEY; else process.env.GEKKO_SELFTEST_ZZ_KEY = savedKey;

  // servidor local hostil
  const seen: { path: string; auth: string | undefined }[] = [];
  const server = http.createServer((rq, rs) => {
    seen.push({ path: rq.url ?? "", auth: rq.headers.authorization });
    const url = rq.url ?? "";
    if (url === "/ok/models") {
      rs.setHeader("content-type", "application/json");
      rs.end(JSON.stringify({ data: [{ id: "good-model" }, { id: "\x1b[31mred" }, { id: "../etc" }, { id: "has space" }, { id: "a/b:c.d" }, { id: "good-model" }] }));
    } else if (url === "/auth/models") { rs.statusCode = 401; rs.end("no"); }
    else if (url === "/redir/models") { rs.statusCode = 302; rs.setHeader("location", "/target/models"); rs.end(); }
    else if (url === "/big/models") { rs.write("x".repeat(400 * 1024)); rs.end("y".repeat(1024)); }
    else if (url === "/slow/models") {
      rs.writeHead(200, { "content-type": "application/json" });
      const t = setInterval(() => { if (!rs.write(" ")) return; }, 50);
      rs.on("close", () => clearInterval(t));
    } else { rs.statusCode = 404; rs.end(); }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const good = await probeOpenAiEndpoint(`${base}/ok`, { apiKey: "test-token-alpha-1" });
    ok(good.ok && good.models.join(",") === "good-model,a/b:c.d" && seen.some((s) => s.path === "/ok/models" && s.auth === "Bearer test-token-alpha-1"), "REQ-WS-025: sonda 200 filtra IDs con ANSI/../espacios y envía Bearer a IP privada");
    const lookup: LookupFunction = (_h, o, cb) => (o as { all?: boolean }).all
      ? (cb as unknown as (e: null, a: { address: string; family: number }[]) => void)(null, [{ address: "127.0.0.1", family: 4 }])
      : (cb as (e: null, a: string, f: number) => void)(null, "127.0.0.1", 4);
    seen.length = 0;
    const denied = await probeOpenAiEndpoint(`http://nombre.local:${port}/auth`, { apiKey: "test-token-alpha-1", lookup });
    ok(!denied.ok && denied.withheldAuth && /Bearer/.test(denied.error) && /https/.test(denied.error) && seen.length === 1 && seen[0].auth === undefined, "REQ-WS-025: 401 sobre http://nombre no envía Bearer y el diagnóstico lo explica");
    seen.length = 0;
    const redirect = await probeOpenAiEndpoint(`${base}/redir`);
    ok(!redirect.ok && /redirecci/.test(redirect.error) && seen.length === 1, "REQ-WS-025: redirect 302 se rechaza sin seguir Location");
    const big = await probeOpenAiEndpoint(`${base}/big`);
    ok(!big.ok && /excede/.test(big.error), "REQ-WS-025: respuesta > 256 KiB se corta");
    const started = Date.now();
    const slow = await probeOpenAiEndpoint(`${base}/slow`, { timeoutMs: 300 });
    ok(!slow.ok && /timeout/.test(slow.error) && Date.now() - started < 2500, "REQ-WS-025: slowloris se corta por plazo de pared");
  } finally { await new Promise<void>((r) => server.close(() => r())); }
  const dead = await probeOpenAiEndpoint(`http://127.0.0.1:${port}/x`);
  ok(!dead.ok && /ECONNREFUSED/.test(dead.error), "REQ-WS-025: ECONNREFUSED devuelve diagnóstico sin lanzar");

  // roundtrip apply/remove/doctor sobre un perfil aislado
  const tmp = mkdtempSync(join(tmpdir(), "gekko-endpoints-"));
  try {
    const profileDir = join(tmp, "agent"), stateDir = join(tmp, "state");
    mkdirSync(profileDir, { mode: 0o700 }); mkdirSync(stateDir, { mode: 0o700 });
    const paths: EndpointPaths = { ...resolveEndpointPaths({}), profileDir, credEnv: join(stateDir, "env"), hitlEnv: join(stateDir, "pi-hitl.env") };
    writeFileSync(join(profileDir, "models.json"), JSON.stringify({ providers: { primary: { api: "openai-completions", baseUrl: "http://127.0.0.1:9/v1", apiKey: "${GEKKO_LLM_KEY}", models: [{ id: "m0" }] } } }), { mode: 0o600 });
    writeFileSync(join(profileDir, "modealias.json"), JSON.stringify({ aliases: [{ id: "sub-128k", target: "primary/m0" }] }), { mode: 0o600 });
    writeFileSync(join(profileDir, "subagents.json"), JSON.stringify({ maxConcurrent: 1, maxConcurrentForeground: 1, maxSubagentDepth: 0, backgroundByDefault: false }), { mode: 0o600 });
    writeFileSync(paths.credEnv, "GEKKO_LLM_URL=http://127.0.0.1:9/v1\nGEKKO_LLM_KEY=primary-token-1\n", { mode: 0o600 });
    const applied = applyEndpointConfig(paths, { provider: "basalt", baseUrl: "http://192.0.2.27:8081/v1", models: [{ id: "qwen3-32b" }], secret: "tok$1_2", setDefault: true, defaultModel: "qwen3-32b", setSubagent: true });
    const modelsText = readFileSync(join(profileDir, "models.json"), "utf8");
    ok(applied.ok && applied.keyVar === "GEKKO_BASALT_KEY" && modelsText.includes("${GEKKO_BASALT_KEY}") && !modelsText.includes("tok$1_2") && (statSync(paths.credEnv).mode & 0o777) === 0o600 && readFileSync(paths.credEnv, "utf8").includes("GEKKO_LLM_KEY=primary-token-1"), "REQ-WS-025: apply deja ${KEY_VAR} en models.json, la clave sólo en cred_env 0600 y conserva GEKKO_LLM_*");
    const overview = readEndpointsOverview(paths);
    ok(overview.providers.length === 2 && overview.defaultProvider === "basalt" && overview.defaultModel === "qwen3-32b" && overview.subagent?.provider === "basalt" && overview.providers.find((p) => p.name === "basalt")?.keyPresent === true && !JSON.stringify(overview).includes("tok$1_2"), "REQ-WS-025: overview refleja proveedores/defaults sin exponer secretos");
    const doctor = spawnSync("python3", ["-I", "-B", join(paths.repoRoot, "tools", "setup_profile.py"), "doctor", "0.0.0", paths.repoRoot, profileDir, paths.hitlEnv, paths.credEnv, paths.credEnv], { encoding: "utf8", env: { ...cleanEnv(), GEKKO_WS_ROOT: tmp }, timeout: 60000 });
    ok(/\[OK\] models\.json válido/.test(doctor.stdout) && /\[OK\] archivos de entorno declarativos válidos/.test(doctor.stdout) && /\[OK\] modealias\.json contiene sub-128k/.test(doctor.stdout), "REQ-WS-025: doctor valida el perfil mutado (models.json, entorno, sub-128k)");
    const removed = removeEndpointConfig(paths, { provider: "basalt", removeKey: true });
    ok(removed.ok && removed.removedKey && !readFileSync(join(profileDir, "models.json"), "utf8").includes("basalt") && !readFileSync(paths.credEnv, "utf8").includes("GEKKO_BASALT_KEY"), "REQ-WS-025: remove elimina proveedor y su clave sin tocar GEKKO_LLM_*");
    let leaked = false;
    try { applyEndpointConfig(paths, { provider: "otro", baseUrl: "http://h/v1", models: [{ id: "m" }], keyVar: "GEKKO_LLM_KEY", secret: "test-token-beta-2" }); } catch (e) { leaked = !/reserved_key_var/.test((e as Error).message) || /test-token-beta-2/.test((e as Error).message); }
    ok(!leaked, "REQ-WS-025: keyVar reservada se rechaza sin filtrar el secreto");
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}
