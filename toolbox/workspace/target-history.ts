// Objetivos que este workspace ya no tiene en scope.txt. En <raíz>/.gekko-state/targets/<ws>, fuera de la carpeta montada.
import { join } from "node:path";
import { readRegularFile, requireName } from "./base.ts";
import { checkStateSubdir, writePrivateRegularFile } from "./egress.ts";

/** Recuerda los objetivos vistos y devuelve los que salieron del scope; `fresh` dice si alguno salió desde la última vez. */
export function retiredTargets(root: string, ws: string, current: readonly string[]): { retired: string[]; fresh: boolean } {
  const path = join(root, ".gekko-state", "targets", requireName(ws));
  checkStateSubdir(root, "targets", true);
  const lines = (readRegularFile(path) ?? "").split("\n").filter(Boolean);
  const seen = lines.map(line => line.replace(/^-/, "")), known = lines.filter(line => line.startsWith("-")).map(line => line.slice(1));
  const retired = seen.filter(host => !current.includes(host));
  // Un scope vacío suele ser un archivo a medio editar: no retira nada.
  if (!current.length) return { retired: known, fresh: false };
  const next = [...retired.map(host => "-" + host), ...current].join("\n") + "\n";
  if (next !== lines.join("\n") + "\n") writePrivateRegularFile(path, next, "los objetivos anteriores");
  return { retired, fresh: retired.some(host => !known.includes(host)) };
}

export function retiredTargetsPrompt(retired: readonly string[]): string {
  return `## Target changed

This workspace used to point at ${retired.slice(-5).join(", ")}, no longer in \`scope.txt\`. Flags, tickets, hashes, sessions, \`/etc/hosts\` entries, notes and artifacts obtained from there are historical: re-validate each one against the current scope before using or reporting it, and record in \`notes.md\` what you re-validated.`;
}
