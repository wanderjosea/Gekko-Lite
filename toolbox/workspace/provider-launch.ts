import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

export {};

type AuthReply = { status?: unknown; reason?: unknown };
type ProviderConfig = { baseUrl?: unknown; apiKey?: unknown; models?: unknown };

function fail(message: string, action: string): never {
  process.stderr.write(`error: ${message}\n       ${action}\n       Para cambiar el predeterminado sin abrir Pi: tools/gekko-endpoint.sh default <proveedor>/<modelo>\n`);
  process.exit(1);
}

function pi(args: string[]): { status: number | null; stdout: string } {
  // Pi no arranca si la carpeta actual fue borrada; un servidor tmux antiguo puede heredar una así.
  const result = spawnSync("pi", args, { encoding: "utf8", timeout: 15_000, cwd: import.meta.dirname, maxBuffer: 4 * 1024 * 1024, env: { ...process.env, PI_OFFLINE: "1" } });
  if (result.status === null) fail("no se pudo consultar el catálogo local de Pi.", "Comprobá `pi --version` y volvé a intentar.");
  return { status: result.status, stdout: result.stdout ?? "" };
}

function modelRows(output: string): Array<{ provider: string; model: string }> {
  const rows: Array<{ provider: string; model: string }> = [];
  for (const line of output.split(/\r?\n/u).slice(1)) {
    const fields = line.trim().split(/\s+/u);
    if (fields.length >= 2) rows.push({ provider: fields[0], model: fields[1] });
  }
  return rows;
}

function providerConfig(path: string, provider: string): ProviderConfig | null {
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as { providers?: unknown };
    if (typeof parsed !== "object" || parsed === null || typeof parsed.providers !== "object" || parsed.providers === null || Array.isArray(parsed.providers)) {
      fail(`${path} no tiene un objeto providers válido.`, "Corregilo o conectá el proveedor desde /gekko-endpoint.");
    }
    const selected = (parsed.providers as Record<string, unknown>)[provider];
    if (selected === undefined) return null;
    if (typeof selected !== "object" || selected === null || Array.isArray(selected)) {
      fail(`${path} contiene una definición inválida para '${provider}'.`, "Corregila o volvé a crearla desde /gekko-endpoint.");
    }
    return selected as ProviderConfig;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    if (error instanceof SyntaxError) fail(`${path} no es JSON válido.`, "Corregilo o conectá el proveedor desde /gekko-endpoint.");
    throw error;
  }
}

const [provider, model, modelsPath, selection] = process.argv.slice(2);
if (!provider && !model && modelsPath && selection === "default") {
  process.stdout.write("EMPTY\n");
  process.exit(0);
}
if (!provider || !model || !modelsPath || /[\x00-\x1f\x7f-\x9f]/u.test(provider + model + modelsPath)) {
  fail("proveedor, modelo o ruta de models.json inválidos.", "Elegí el proveedor y el modelo otra vez.");
}

const configured = providerConfig(modelsPath, provider);
// El destino se muestra en el banner: ni credenciales en la URL ni controles de terminal (C0 y C1).
if (typeof configured?.baseUrl === "string" && (configured.baseUrl.startsWith("$") || /[\x00-\x1f\x7f-\x9f]|\/\/[^/?#]*@/u.test(configured.baseUrl))) {
  fail(`${modelsPath} tiene un baseUrl inválido para '${provider}'.`, "Guardá la URL otra vez desde /gekko-endpoint.");
}

const catalog = pi(["--list-models"]);
if (catalog.status !== 0) fail("Pi no pudo cargar su catálogo local de modelos.", "Ejecutá `pi --list-models --offline` y corregí el error indicado.");
const exact = modelRows(catalog.stdout).some((row) => row.provider === provider && row.model === model);
if (exact) {
  const destination = typeof configured?.baseUrl === "string" ? configured.baseUrl : "";
  process.stdout.write(`READY\t${provider}\t${model}\t${destination}\n`);
  process.exit(0);
}
if (selection !== "explicit" && configured === null) {
  process.stdout.write("EMPTY\n");
  process.exit(0);
}

const authResult = pi(["auth", "check", "--provider", provider, "--no-refresh", "--json"]);
let auth: AuthReply;
try { auth = JSON.parse(authResult.stdout) as AuthReply; }
catch { fail(`Pi no pudo comprobar la credencial de '${provider}'.`, `Ejecutá \`pi auth check --provider ${provider} --no-refresh\`.`); }
if (auth.status !== "ready") {
  if (auth.reason === "provider_not_found") fail(`el proveedor '${provider}' no existe en el catálogo de Pi.`, "Elegí otro con `pi --list-models` o agregalo desde /gekko-endpoint.");
  fail(`el proveedor '${provider}' no tiene una credencial disponible.`, `Ejecutá \`pi auth login ${provider}\` o configurá su variable de entorno y reintentá. Si la clave sólo está exportada en la terminal, un servidor tmux ya activo no la ve: usá /login o lanzá desde dentro de tmux.`);
}
fail(`el modelo '${provider}/${model}' no está registrado o disponible.`, `Revisá \`pi --list-models ${provider}\` y elegí exactamente uno de esos modelos.`);
