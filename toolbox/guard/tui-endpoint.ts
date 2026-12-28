import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
  applyEndpointConfig, deriveKeyVar, getProviderKeyFromProcessEnv, probeOpenAiEndpoint, readEndpointsOverview, removeEndpointConfig, resolveEndpointPaths,
  sanitizeModelId, selectModelConfig, setProviderKeyInProcessEnv, stripControl, validProviderName, validateEndpointBaseUrl,
  type EndpointApplyPayload, type EndpointOverview,
} from "../workspace/endpoints.ts";
import { t } from "../panel/i18n.ts";

export type EndpointCommandDeps = {
  idle: () => boolean;
  pending: () => boolean;
  configuring: () => boolean;
};

type Level = "info" | "warning" | "error";
const MENU = ["Proveedores y modelos", "Agregar o editar proveedor propio", "Probar proveedores propios", "Eliminar proveedor propio", "Salir"];
const KEY_ENTER = "Ingresar clave", KEY_NONE = "Sin clave (motor local)", KEY_KEEP = "Conservar clave actual";
const ACTIONS = ["Usar en esta sesión", "Dejar como predeterminado (al abrir Gekko)", "Usar para subagentes (sub-128k)", "Listo"];
const MODELS_DIRECT = 10, MODELS_SHOWN = 30;   // ui.select de Pi muestra 10 filas y no filtra: más que eso se busca por texto
const ALIAS_PROVIDER = "modealias";            // el alias sub-128k figura en el registro como proveedor; no es un destino elegible

// Lo que esta pantalla lee de un modelo del registro de Pi (ctx.modelRegistry).
type ListedModel = { provider: string; id: string; name?: string; contextWindow?: number; maxTokens?: number; reasoning?: boolean; input?: string[]; cost?: { input?: number; output?: number } };

const compact = (n: number): string => n >= 1e6 ? `${+(n / 1e6).toFixed(1)}M` : `${Math.round(n / 1000)}k`;

// Contexto y precio sólo cuando Pi los informa: un 0 es «sin dato», no un valor.
function modelRow(m: ListedModel): string {
  const context = m.contextWindow! > 0 ? ` · ${compact(m.contextWindow!)}` : "";
  const price = m.cost && (m.cost.input! > 0 || m.cost.output! > 0) ? ` · $${m.cost.input ?? 0}/$${m.cost.output ?? 0}` : "";
  return `${stripControl(m.id)}${context}${price}`;
}

function describe(o: EndpointOverview): string {
  if (!o.providers.length) return t("GEKKO: sin proveedores en models.json");
  const noKey = t("sin clave"), defaultLabel = t("predeterminado");
  const lines = o.providers.map((p) => `• ${p.name} ${p.baseUrl} [${p.models.slice(0, 4).join(", ")}${p.models.length > 4 ? ", …" : ""}] ${p.keyVar ? `${p.keyVar}: ${p.keyPresent ? t("definida") : t("sin definir")}` : noKey}`);
  lines.push(`${defaultLabel}: ${o.defaultProvider ?? "—"}/${o.defaultModel ?? "—"} · sub-128k: ${o.subagent ? `${o.subagent.provider}/${o.subagent.model}` : "—"}`);
  return lines.join("\n");
}

// Operador (specs 099 y 103, REQ-WS-025): proveedores y modelos en un solo lugar. Sólo TUI, con el agente inactivo.
// La lista sale del registro de Pi; un proveedor integrado se conecta con /login de Pi y Gekko nunca ve su clave.
// Toda escritura pasa por tools/setup_profile.py; la clave de un proveedor propio sólo vive en memoria de este
// proceso (setProviderKeyInProcessEnv) y en cred_env.
export function registerEndpointCommand(pi: ExtensionAPI, deps: EndpointCommandDeps): void {
  pi.registerCommand("gekko-endpoint", {
    description: t("GEKKO: proveedores y modelos: conectar, elegir y fijar (list | probe [proveedor|url] | menú); sólo TUI"),
    handler: async (args, ctx) => {
      const say = (text: string, level: Level = "info") => { if (ctx.hasUI) ctx.ui.notify(text, level); };
      if (ctx.mode !== "tui" || !ctx.hasUI) { say(t("GEKKO: /gekko-endpoint sólo funciona en la TUI de Pi: la configuración de endpoints es del operador"), "warning"); return; }
      if (deps.pending() || deps.configuring() || !deps.idle()) { say(t("GEKKO: esperá a que termine el turno o la configuración antes de usar /gekko-endpoint"), "warning"); return; }
      const paths = resolveEndpointPaths(process.env);
      const fail = (e: unknown) => say(t("GEKKO: /gekko-endpoint falló: {error}", { error: stripControl((e as Error)?.message ?? e) }), "error");
      const probeProvider = async (target: string, apiKey?: string) => {
        const overview = readEndpointsOverview(paths);
        const known = overview.providers.find((p) => p.name === target);
        const url = known ? known.baseUrl : target;
        const key = apiKey ?? (known?.keyVar ? getProviderKeyFromProcessEnv(known.keyVar) : undefined);
        const res = await probeOpenAiEndpoint(url, { apiKey: key });
        say(res.ok ? t("GEKKO: {url} responde ({count} modelos): {models}", { url: stripControl(url), count: res.models.length, models: res.models.slice(0, 8).join(", ") }) : `GEKKO: ${stripControl(url)} — ${res.error}`, res.ok ? "info" : "warning");
        return res;
      };
      const registry = ctx.modelRegistry;
      const refresh = () => registry.refresh({ allowNetwork: false });   // relee models.json y el estado de las credenciales
      // Un modelo ya elegido: cada acción es independiente (D-3: el predeterminado nunca mueve el modelo de subagentes).
      const modelActions = async (m: ListedModel) => {
        const ref = { provider: stripControl(m.provider), model: stripControl(m.id) };
        const actions = ACTIONS.map((label) => t(label));
        for (;;) {
          const action = await ctx.ui.select(`${ref.provider}/${ref.model}`, actions);
          if (!action || action === actions[3]) return;
          if (action === actions[0]) {
            const switched = await pi.setModel(m as never);
            say(switched ? t("GEKKO: esta sesión usa {provider}/{model}", ref) : t("GEKKO: Pi no cambió a {provider}/{model}: ese proveedor no tiene credencial", ref), switched ? "info" : "warning");
            continue;
          }
          if (!sanitizeModelId(m.id)) { say(t("GEKKO: el id «{model}» lleva caracteres que Gekko no guarda en su configuración: sólo se puede usar en esta sesión", ref), "warning"); continue; }
          if (action === actions[1]) {
            selectModelConfig(paths, { provider: m.provider, model: { id: m.id }, setDefault: true });
            say(t("GEKKO: {provider}/{model} queda como predeterminado al abrir Gekko; esta sesión no cambia", ref));
          } else {
            if (!(m.contextWindow! > 0)) { say(t("GEKKO: Pi no informa el contexto de {provider}/{model}: no se asigna a subagentes, para no prometer un contexto que el modelo quizá no tiene", ref), "warning"); continue; }
            // El alias toma los límites que Pi informa para ese modelo: modealias los antepone a los del destino.
            selectModelConfig(paths, { provider: m.provider, setSubagent: true, model: { id: m.id, contextWindow: m.contextWindow, maxTokens: m.maxTokens, reasoning: m.reasoning, input: m.input } });
            say(t("GEKKO: los subagentes usarán {provider}/{model} (contexto {context}) tras /reload; el modelo principal no cambia", { ...ref, context: compact(m.contextWindow!) }));
          }
        }
      };
      const chooseModel = async (overview: EndpointOverview) => {
        const own = new Set(overview.providers.map((p) => p.name)), byProvider = new Map<string, ListedModel[]>();
        for (const m of registry.getAll() as ListedModel[]) {
          if (m.provider === ALIAS_PROVIDER) continue;
          if (!byProvider.has(m.provider)) byProvider.set(m.provider, []);
          byProvider.get(m.provider)!.push(m);
        }
        // source «stored»: Pi usa la credencial de /login para ese nombre; en un proveedor propio, esa clave va a su URL.
        const providers = [...byProvider.keys()].map((name) => ({ name, status: registry.getProviderAuthStatus(name) }))
          .map(({ name, status }) => ({ name, connected: status.configured, stored: status.source === "stored" }))
          .sort((a, b) => Number(b.connected) - Number(a.connected) || a.name.localeCompare(b.name));
        const rows = new Map(providers.map((p) => [`${stripControl(p.name)} · ${p.connected ? t("conectado") : t("sin credencial")} · ${!own.has(p.name) ? t("integrado") : p.stored ? t("propio con la clave de /login de Pi") : t("propio")} · ${t("modelos: {count}", { count: byProvider.get(p.name)!.length })}`, p]));
        const provider = rows.get(await ctx.ui.select(t("Proveedor ({connected} conectados de {total})", { connected: providers.filter((p) => p.connected).length, total: providers.length }), [...rows.keys()]) ?? "");
        if (!provider) return;
        const name = stripControl(provider.name);
        if (!provider.connected && own.has(provider.name)) { say(t("GEKKO: «{provider}» no tiene credencial: cargá su clave en «Agregar o editar proveedor propio»", { provider: name }), "warning"); return; }
        if (!provider.connected) {
          // Una extensión no puede abrir /login (lo atiende el editor de Pi): se deja escrito para que el operador lo envíe.
          ctx.ui.setEditorText(`/login ${name}`);
          say(t("GEKKO: «{provider}» no tiene credencial. Queda escrito «/login {provider}» en el editor: pulsá Enter y Pi pide la clave o la suscripción. También sirve su variable de entorno («pi --help» las lista). Gekko no pide ni guarda esa clave. Después volvé a /gekko-endpoint.", { provider: name }));
          return;
        }
        const all = byProvider.get(provider.name)!, again = t("Buscar de nuevo");
        for (;;) {
          let found = all;
          if (all.length > MODELS_DIRECT) {
            const query = await ctx.ui.input(t("Buscar entre los {count} modelos de {provider} (vacío: todos)", { count: all.length, provider: name }), "");
            if (query === undefined) return;
            const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
            found = all.filter((m) => terms.every((term) => `${m.id} ${m.name ?? ""}`.toLowerCase().includes(term)));
            if (!found.length) { say(t("GEKKO: ningún modelo de {provider} contiene «{query}»", { provider: name, query: stripControl(query) }), "warning"); continue; }
          }
          const listed = new Map(found.slice(0, MODELS_SHOWN).map((m) => [modelRow(m), m]));
          const count = { provider: name, shown: listed.size, total: found.length };
          const title = found.length > listed.size ? t("Modelos de {provider}: {shown} de {total} (afiná la búsqueda para ver el resto)", count) : t("Modelos de {provider}: {shown}", count);
          const picked = await ctx.ui.select(`${title}\n${t("id · contexto · USD por millón de tokens (entrada/salida)")}`, all.length > MODELS_DIRECT ? [again, ...listed.keys()] : [...listed.keys()]);
          if (!picked) return;
          if (picked !== again) return modelActions(listed.get(picked)!);
        }
      };
      try {
        const [sub, ...rest] = args.trim().split(/\s+/).filter(Boolean);
        if (sub === "list") { say(describe(readEndpointsOverview(paths))); return; }
        if (sub === "probe") {
          const target = rest[0];
          if (target) { await probeProvider(target); return; }
          for (const p of readEndpointsOverview(paths).providers) await probeProvider(p.name);
          return;
        }
        if (sub) { say(t("GEKKO: uso: /gekko-endpoint [list | probe [proveedor|url]]"), "warning"); return; }

        await refresh();
        const overview = readEndpointsOverview(paths);
        const or = (provider?: string | null, model?: string | null) => provider && model ? stripControl(`${provider}/${model}`) : "—";
        const menu = MENU.map((label) => t(label));
        const choice = await ctx.ui.select([
          "GEKKO · /gekko-endpoint",
          t("En esta sesión: {model}", { model: or(ctx.model?.provider, ctx.model?.id) }),
          t("Al abrir Gekko: {model}", { model: or(overview.defaultProvider, overview.defaultModel) }),
          t("Subagentes: {model}", { model: or(overview.subagent?.provider, overview.subagent?.model) }),
        ].join("\n"), menu);
        if (!choice || choice === menu[4]) return;
        if (choice === menu[0]) { await chooseModel(overview); return; }
        if (choice === menu[2]) {
          say(describe(overview));
          for (const p of overview.providers) await probeProvider(p.name);
          return;
        }
        if (choice === menu[3]) {
          const name = await ctx.ui.select(t("Proveedor a eliminar"), overview.providers.map((p) => p.name));
          if (!name) return;
          // Un solo diálogo: Esc o «Cancelar» no borran nada (un confirm no distingue «no» de cancelar).
          const onlyProvider = t("Eliminar sólo el proveedor (conserva su clave)"), withKey = t("Eliminar el proveedor y su clave de .gekko-state/env (si nadie más la usa)");
          const how = await ctx.ui.select(t("¿Eliminar '{name}' de models.json?", { name }), [t("Cancelar"), onlyProvider, withKey]);
          if (how !== onlyProvider && how !== withKey) return;
          removeEndpointConfig(paths, { provider: name, removeKey: how === withKey });
          say(t("GEKKO: proveedor '{name}' eliminado. Ejecutá /reload y luego /model.", { name }));
          return;
        }

        // Agregar o editar
        const nameRaw = (await ctx.ui.input(t("Nombre del proveedor (a-z, 0-9, _ -)"), overview.providers[0]?.name ?? "basalt"))?.trim();
        if (!nameRaw) return;
        if (!validProviderName(nameRaw)) { say(t("GEKKO: nombre de proveedor inválido (^[a-z0-9][a-z0-9_-]{0,31}$)"), "error"); return; }
        const existing = overview.providers.find((p) => p.name === nameRaw);
        // Con el nombre de un proveedor de Pi, Pi enviaría a la URL propia la clave que guarda /login para ese nombre.
        if (!existing && (registry.getAll() as ListedModel[]).some((m) => m.provider === nameRaw)) { say(t("GEKKO: «{name}» es el nombre de un proveedor de Pi: elegí otro nombre para tu proveedor propio", { name: nameRaw }), "warning"); return; }
        const urlRaw = (await ctx.ui.input(t("baseUrl OpenAI-compatible (http(s)://host:puerto/v1)"), existing?.baseUrl ?? "http://192.0.2.27:8081/v1"))?.trim();
        if (!urlRaw) return;
        const baseUrl = validateEndpointBaseUrl(urlRaw);
        const keyEnter = t(KEY_ENTER), keyNone = t(KEY_NONE), keyKeep = t(KEY_KEEP);
        const mode = await ctx.ui.select(t("Clave de API"), existing?.keyPresent ? [keyKeep, keyEnter, keyNone] : [keyEnter, keyNone]);
        if (!mode) return;
        let secret: string | null = null;
        if (mode === keyEnter) {
          const typed = await ctx.ui.input(t("Clave de API (se guarda sólo en .gekko-state/env, modo 0600)"), "");
          if (!typed) return;
          secret = typed;
        }
        // La clave conservada iría a quien responda en la URL nueva (también en la sonda): se confirma antes de cualquier petición.
        const keepKeyForNewUrl = mode === keyKeep && existing!.baseUrl.replace(/\/+$/, "") !== baseUrl;
        if (keepKeyForNewUrl && !await ctx.ui.confirm(t("GEKKO · clave hacia otra URL"), t("«{name}» apunta hoy a {old}. Si conservás su clave, se enviará a {next}. ¿Continuar?", { name: nameRaw, old: existing!.baseUrl, next: baseUrl }))) return;
        const keyVar = existing?.keyVar ?? deriveKeyVar(nameRaw);
        const probeKey = secret ?? (mode === keyKeep && existing?.keyVar ? getProviderKeyFromProcessEnv(existing.keyVar) : undefined);
        const res = await probeProvider(baseUrl, probeKey);
        let ids: string[] = [];
        if (res.ok && res.models.length) {
          const other = t("Otro (manual)");
          const picked = await ctx.ui.select(t("Modelo (o «Otro» para escribir uno)"), [...res.models, other]);
          if (!picked) return;
          ids = picked === other ? [] : [picked];
        } else {
          const why = res.ok ? t("Sin modelos") : res.error, question = t("¿Guardar igualmente con un ID de modelo manual?");
          if (!await ctx.ui.confirm(t("GEKKO · sonda fallida"), `${why}\n${question}`)) return;
        }
        if (!ids.length) {
          const typed = await ctx.ui.input(t("ID de modelo"), existing?.models[0] ?? "");
          if (typed === undefined) return;
          const manual = sanitizeModelId(typed.trim());
          if (!manual) { say(t("GEKKO: ID de modelo inválido"), "error"); return; }
          ids = [manual];
        }
        const payload: EndpointApplyPayload = { provider: nameRaw, baseUrl, models: ids.map((id) => ({ id })), keyVar, secret, noAuth: mode === keyNone, keepKeyForNewUrl };
        const applied = applyEndpointConfig(paths, payload);
        const effective = mode === keyNone ? "local" : secret;
        if (effective) setProviderKeyInProcessEnv(applied.keyVar, effective);
        await refresh();
        // Guardado el proveedor, su modelo se usa, se fija o se asigna a subagentes desde el mismo menú que cualquier otro.
        const saved = registry.find(nameRaw, ids[0]) as ListedModel | undefined;
        if (!saved) { say(t("GEKKO: proveedor '{name}' guardado ({keyVar}). Ejecutá /reload y luego /model.", { name: nameRaw, keyVar: applied.keyVar })); return; }
        say(t("GEKKO: proveedor '{name}' guardado ({keyVar})", { name: nameRaw, keyVar: applied.keyVar }));
        await modelActions(saved);
      } catch (e) { fail(e); }
    },
  });
}
