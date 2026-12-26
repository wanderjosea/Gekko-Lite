// El perfil de prueba y el ejecutable de Pi pueden vivir en prefijos distintos.
import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

export const piVersion = readFileSync(new URL("../setup.sh", import.meta.url), "utf8")
  .match(/^pi_version_required="(\d+\.\d+\.\d+)"$/m)?.[1];

export function piCoreDir(executable = execFileSync("/bin/sh", ["-c", "command -v pi"], { encoding: "utf8" }).trimEnd()): string {
  if (!piVersion) throw new Error("Falta la versión exacta de Pi en setup.sh");
  const version = execFileSync(executable, ["--version"], { encoding: "utf8", timeout: 10000 }).replace(/\r?\n$/, "");
  if (version !== piVersion) throw new Error(`Se requiere Pi ${piVersion} en PATH`);

  let cli = realpathSync(executable);
  if (cli.endsWith("/bin/pi")) {
    const install = join(dirname(cli), "..", "install");
    const current = readFileSync(join(install, "current-version"), "utf8").replace(/\r?\n$/, "");
    if (current !== version) throw new Error("El lanzador gestionado de Pi apunta a otra versión");
    cli = realpathSync(join(install, "releases", current, "node_modules", ".bin", "pi"));
  }

  const root = resolve(dirname(cli), "../..");
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  if (pkg.name !== "@earendil-works/pi-coding-agent" || pkg.version !== version || !pkg.bin?.pi || resolve(root, pkg.bin.pi) !== cli)
    throw new Error(`El paquete de Pi no corresponde al ejecutable ${version}`);
  const core = join(root, "dist", "core");
  for (const file of ["messages.js", "session-manager.js"]) {
    const path = join(core, file);
    if (realpathSync(path) !== path || !statSync(path).isFile()) throw new Error(`Módulo de Pi inválido: ${file}`);
  }
  return core;
}
