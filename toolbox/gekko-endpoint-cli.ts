// CLI del operador para endpoints LLM (spec 099, REQ-WS-025). Lo lanza tools/gekko-endpoint.sh.
// La clave NUNCA llega por argv: el wrapper la pasa por el FD 3 (--key-fd3). Toda escritura la hace setup_profile.py.
import { readFileSync } from "node:fs";
import {
  applyEndpointConfig, deriveKeyVar, getProviderKeyFromProcessEnv, probeOpenAiEndpoint, readEndpointsOverview, readProviderModels, removeEndpointConfig,
  resolveEndpointPaths, sanitizeModelId, stripControl, validKeyVar, validProviderName, validateEndpointBaseUrl,
  type EndpointApplyPayload, type EndpointOverview,
} from "./workspace/endpoints.ts";

const USAGE = `uso:
  gekko-endpoint.sh list [--json]
  gekko-endpoint.sh probe <proveedor|url>
  gekko-endpoint.sh set <proveedor> --url <baseUrl> [--models m1,m2] [--key-var GEKKO_X_KEY] [--prompt-key|--no-key] [--default [modelo]] [--subagent [modelo]]
  gekko-endpoint.sh default <proveedor>/<modelo> [--subagent]
  gekko-endpoint.sh remove <proveedor> [--remove-key]`;

class UsageError extends Error {}

function die(message: string, code = 1): never {
  process.stderr.write(`error: ${stripControl(message)}\n`);
  process.exit(code);
}

function readKeyFd3(): string {
  try {
    const raw = readFileSync(3, "utf8");
    const key = raw.replace(/\r?\n$/, "");
    if (!key || /[\r\n\0]/.test(key)) throw new UsageError("clave vacía o con saltos de línea");
    return key;
  } catch (e) {
    if (e instanceof UsageError) throw e;
    throw new UsageError("--prompt-key requiere la clave por FD 3 (usá tools/gekko-endpoint.sh)");
  }
}

function describe(o: EndpointOverview): string {
  const lines = o.providers.map((p) => `${p.name}\t${p.baseUrl}\t${p.models.join(",")}\t${p.keyVar ?? "-"}:${p.keyPresent ? "definida" : "sin-definir"}`);
  lines.push(`default\t${o.defaultProvider ?? "-"}/${o.defaultModel ?? "-"}`);
  lines.push(`sub-128k\t${o.subagent ? `${o.subagent.provider}/${o.subagent.model}` : "-"}`);
  return lines.join("\n");
}

async function main(argv: string[]): Promise<void> {
  const paths = resolveEndpointPaths(process.env);
  const [cmd, ...rest] = argv;
  const flags = new Map<string, string | true>();
  const positional: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (!a.startsWith("--")) { positional.push(a); continue; }
    if (a.includes("=")) { const [k, ...v] = a.slice(2).split("="); flags.set(k, v.join("=")); continue; }
    const optionalValue = a === "--default" || a === "--subagent";
    const takesValue = ["--url", "--models", "--key-var"].includes(a) || optionalValue;
    const next = rest[i + 1];
    if (takesValue && next !== undefined && !next.startsWith("--")) { flags.set(a.slice(2), next); i++; }
    else if (takesValue && !optionalValue) throw new UsageError(`${a} requiere un valor`);
    else flags.set(a.slice(2), true);
  }
  if (flags.has("api-key")) throw new UsageError("no pases secretos por argv; usa --prompt-key");

  if (cmd === "list") {
    const overview = readEndpointsOverview(paths);
    console.log(flags.has("json") ? JSON.stringify(overview) : describe(overview));
    return;
  }
  if (cmd === "probe") {
    const target = positional[0];
    if (!target) throw new UsageError("probe requiere <proveedor|url>");
    const known = readEndpointsOverview(paths).providers.find((p) => p.name === target);
    const key = flags.has("key-fd3") ? readKeyFd3() : known?.keyVar ? getProviderKeyFromProcessEnv(known.keyVar) : undefined;
    const res = await probeOpenAiEndpoint(known ? known.baseUrl : target, { apiKey: key });
    if (!res.ok) die(res.error, 1);
    console.log(res.models.join("\n"));
    return;
  }
  if (cmd === "set") {
    const provider = positional[0];
    if (!validProviderName(provider)) throw new UsageError("proveedor inválido (^[a-z0-9][a-z0-9_-]{0,31}$)");
    const known = readEndpointsOverview(paths).providers.find((p) => p.name === provider);
    const urlFlag = flags.get("url");
    const baseUrl = validateEndpointBaseUrl(typeof urlFlag === "string" ? urlFlag : known?.baseUrl);
    const keyVarFlag = flags.get("key-var");
    const keyVar = typeof keyVarFlag === "string" ? keyVarFlag : known?.keyVar ?? deriveKeyVar(provider);
    if (!validKeyVar(keyVar)) throw new UsageError("--key-var debe cumplir ^GEKKO_[A-Z0-9_]{1,32}_KEY$");
    if (flags.has("no-key") && flags.has("key-fd3")) throw new UsageError("--no-key y --prompt-key son excluyentes");
    const secret = flags.has("key-fd3") ? readKeyFd3() : null;
    if (secret === null && !flags.has("no-key") && !readEndpointsOverview(paths).providers.some((p) => p.keyVar === keyVar && p.keyPresent)) {
      throw new UsageError(`proveedor nuevo sin clave: ${keyVar} no está definida en .gekko-state/env; pasá --prompt-key (clave por stdin/FD 3) o --no-key (motor local sin clave)`);
    }
    let ids: string[];
    const modelsFlag = flags.get("models");
    if (typeof modelsFlag === "string") {
      ids = modelsFlag.split(",").map((m) => sanitizeModelId(m.trim())).filter((m): m is string => m !== null);
      if (!ids.length || ids.length !== modelsFlag.split(",").length) throw new UsageError("--models contiene IDs inválidos");
    } else {
      const res = await probeOpenAiEndpoint(baseUrl, { apiKey: secret ?? undefined });
      if (!res.ok) die(`no se pudieron descubrir modelos (${res.error}); indicá --models m1,m2`, 1);
      if (!res.models.length) die("el endpoint no devolvió modelos válidos; indicá --models m1,m2", 1);
      ids = res.models;
    }
    const defFlag = flags.get("default"), subFlag = flags.get("subagent");
    const pick = (v: string | true | undefined) => typeof v === "string" ? v : ids[0];
    const payload: EndpointApplyPayload = {
      provider, baseUrl, models: ids.map((id) => ({ id })), keyVar, secret, noAuth: flags.has("no-key"),
      setDefault: defFlag !== undefined, defaultModel: pick(defFlag),
      setSubagent: subFlag !== undefined, subagentModel: pick(subFlag ?? defFlag),
    };
    const out = applyEndpointConfig(paths, payload);
    console.log(JSON.stringify({ ok: out.ok, provider: out.provider, keyVar: out.keyVar, modelsCount: out.modelsCount }));
    console.error("Ejecutá /reload y luego /model en Pi para aplicar el cambio.");
    return;
  }
  if (cmd === "default") {
    const [provider, ...modelParts] = (positional[0] ?? "").split("/");
    const model = modelParts.join("/");
    if (!validProviderName(provider) || !sanitizeModelId(model)) throw new UsageError("default requiere <proveedor>/<modelo>");
    const known = readEndpointsOverview(paths).providers.find((p) => p.name === provider);
    if (!known || !known.models.includes(model)) die("proveedor o modelo no registrado en models.json (usá `set` primero)", 1);
    const out = applyEndpointConfig(paths, {
      provider, baseUrl: known.baseUrl, api: known.api || undefined, models: readProviderModels(paths, provider),
      keyVar: known.keyVar ?? undefined, secret: null, setDefault: true, defaultModel: model, setSubagent: flags.has("subagent"), subagentModel: model,
    });
    console.log(JSON.stringify({ ok: out.ok, provider: out.provider, keyVar: out.keyVar, modelsCount: out.modelsCount }));
    return;
  }
  if (cmd === "remove") {
    const provider = positional[0];
    if (!validProviderName(provider)) throw new UsageError("remove requiere <proveedor> válido");
    console.log(JSON.stringify(removeEndpointConfig(paths, { provider, removeKey: flags.has("remove-key") })));
    return;
  }
  throw new UsageError(USAGE);
}

main(process.argv.slice(2)).catch((e) => {
  if (e instanceof UsageError) { process.stderr.write(`error: ${stripControl(e.message)}\n`); if (!e.message.startsWith("uso:")) process.stderr.write(USAGE + "\n"); process.exit(2); }
  die((e as Error).message, 1);
});
