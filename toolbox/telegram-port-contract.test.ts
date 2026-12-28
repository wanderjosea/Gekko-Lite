import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const spec = readFileSync(join(root, "specs", "SECURITY-GUARDRAILS-SPEC.md"), "utf8");
const telegram = readFileSync(join(root, "specs", "guardrails", "telegram.md"), "utf8");
const hook = readFileSync(join(root, ".githooks", "pre-commit"), "utf8");
const trust = readFileSync(join(root, ".githooks", "trust-boundary.txt"), "utf8");

const telegramBoundaryPaths = [
  "toolbox/gekko-notify.ts",
  "toolbox/gekko-notify.test.ts",
  "toolbox/gekko-status.ts",
  "toolbox/gekko-approval.ts",
  "toolbox/gekko-approval.test.ts",
  "toolbox/gekko-approval-client.ts",
  "toolbox/gekko-approval-client.test.ts",
  "toolbox/gekko-workspace.ts",
  "toolbox/gekko-workspace.test.ts",
  "toolbox/gekko-telegram-ui.test.ts",
  "toolbox/gekko-telegram-approval.ts",
  "toolbox/gekko-telegram-approval.test.ts",
  "toolbox/gekko-telegram-approval-e2e.test.ts",
  "toolbox/telegram-port-contract.test.ts",
];

const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// §1 is the trust-boundary file list; REQ bodies also cite paths, so match inside §1 only.
function trustBoundary(): string {
  const sectionOne = spec.indexOf("\n## 1."), sectionTwo = spec.indexOf("\n## 2.");
  assert.ok(sectionOne >= 0, "§1 heading must exist");
  assert.ok(sectionTwo >= 0, "§2 heading must exist");
  assert.ok(sectionOne < sectionTwo, "§1 must precede §2");
  return spec.slice(sectionOne, sectionTwo);
}
const req = (id: string) => {
  const start = telegram.indexOf(`### ${id} `);
  assert.ok(start >= 0, `${id} must exist`);
  const next = telegram.indexOf("\n### ", start + 1);
  return telegram.slice(start, next < 0 ? undefined : next);
};

test("Telegram trust-boundary paths are listed in §1 and in the canonical hook input", () => {
  const boundary = trustBoundary();
  assert.match(hook, /trust-boundary\.txt/, "pre-commit must load the canonical boundary file");
  for (const path of telegramBoundaryPaths) {
    assert.match(boundary, new RegExp(`\\x60${escape(path)}\\x60`), `${path} must be in §1`);
    assert.match(trust, new RegExp(`^${escape(path)}$`, "m"), `${path} must be in trust-boundary.txt`);
  }
});

test("each REQ-TG keeps its own safety clauses", () => {
  const required: Record<string, string[]> = {
    "REQ-TG-001": ["getMe", "24 h", "variables de entorno", "un `vpn_down`, `needs_decision` o `gekko_status` nuevo del mismo lanzamiento", "`nextStep` MUST ser `null`", "{step:\"token\"|\"link\"|\"pin\",hint}"],
    "REQ-TG-002": ["6 dígitos", "reactivate"],
    "REQ-TG-003": ["variables de entorno", "API_TIMEOUT"],
    "REQ-TG-004": ["on\\n", "off\\n", "limpiar el temporal ante fallo de escritura o renombre", "raíz relativa", "PATH, HOME", "forma CLI",
      "{ok:true,running:false,reason:\"inactive\"}", "conservar su resolución o vencimiento normal", "el socket privado acepta una conexión"],
  };
  for (const [id, clauses] of Object.entries(required)) {
    const body = req(id);
    for (const clause of clauses) assert.ok(body.includes(clause), `${id} is missing required clause: ${clause}`);
  }
});
