/**
 * Structured node:test suite for the GEKKO workspace CLI (toolbox/gekko-workspace.ts)
 * and declarative .env / setup.sh --doctor read-only checks.
 *
 * Run: node --experimental-strip-types --test tools/ws-cli-structured.test.ts
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const WS_CLI = join(REPO_ROOT, "toolbox", "gekko-workspace.ts");
const SETUP_SH = join(REPO_ROOT, "setup.sh");

function runWsCli(wsRoot: string, args: string[], extraEnv: Record<string, string> = {}) {
  return spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", WS_CLI, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf-8",
    timeout: 15000,
    env: {
      ...process.env,
      GEKKO_WS_ROOT: wsRoot,
      ...extraEnv,
    },
  });
}

function parseTsv(stdout: string): { fields: Record<string, string>; warnings: string[] } {
  const fields: Record<string, string> = {};
  const warnings: string[] = [];
  for (const line of stdout.split("\n").filter(Boolean)) {
    const tab = line.indexOf("\t");
    assert.ok(tab > 0, `expected key\\tvalue TSV line, got: ${JSON.stringify(line)}`);
    const key = line.slice(0, tab);
    const val = line.slice(tab + 1);
    if (key === "WARN") warnings.push(val);
    else fields[key] = val;
  }
  return { fields, warnings };
}

test("1. new + check + scope + name validation + symlink escape rejection", (t) => {
  const wsRoot = mkdtempSync(join(tmpdir(), "gekko-ws-cli-1-"));
  const outside = mkdtempSync(join(tmpdir(), "gekko-ws-out-1-"));
  t.after(() => {
    rmSync(wsRoot, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });

  // Create a valid workspace with multiple targets
  const created = runWsCli(wsRoot, ["new", "alpha", "192.0.2.10", "198.51.100.0/24"]);
  assert.equal(created.status, 0, created.stderr);
  const wsDir = created.stdout.trim();
  assert.equal(wsDir, join(wsRoot, "engagements", "alpha"));
  assert.ok(existsSync(join(wsDir, "scope.txt")));

  // check + scope + mode + egress
  const chk = runWsCli(wsRoot, ["check", "alpha"]);
  assert.equal(chk.status, 0, chk.stderr);
  assert.equal(chk.stdout.trim(), wsDir);

  const sc = runWsCli(wsRoot, ["scope", "alpha"]);
  assert.equal(sc.status, 0, sc.stderr);
  assert.deepEqual(sc.stdout.trim().split("\n"), ["192.0.2.10", "198.51.100.0/24"]);

  const md = runWsCli(wsRoot, ["mode", "alpha"]);
  assert.equal(md.status, 0);
  assert.equal(md.stdout.trim(), "toolbox");

  const eg = runWsCli(wsRoot, ["egress", "alpha"]);
  assert.equal(eg.status, 0);
  assert.equal(eg.stdout.trim(), "scope");

  // Reject invalid workspace names
  for (const badName of ["../escape", "bad name", "none", ".hidden", "a/b"]) {
    const res = runWsCli(wsRoot, ["new", badName, "192.0.2.10"]);
    assert.notEqual(res.status, 0, `expected invalid name '${badName}' to fail`);
  }

  // Reject symlink workspace escaping engagements/
  writeFileSync(join(outside, "scope.txt"), "192.0.2.99\n", "utf-8");
  symlinkSync(outside, join(wsRoot, "engagements", "escaped"));
  const escCheck = runWsCli(wsRoot, ["check", "escaped"]);
  assert.notEqual(escCheck.status, 0, "symlink escaping engagements/ must be rejected");
});

test("2. toolbox + internet mode creation, metadata queries and prompt block", (t) => {
  const wsRoot = mkdtempSync(join(tmpdir(), "gekko-ws-cli-2-"));
  t.after(() => rmSync(wsRoot, { recursive: true, force: true }));

  const created = runWsCli(wsRoot, ["new", "boxed", "--exec", "toolbox", "--egress", "internet", "192.0.2.20"]);
  assert.equal(created.status, 0, created.stderr);

  assert.equal(runWsCli(wsRoot, ["mode", "boxed"]).stdout.trim(), "toolbox");
  assert.equal(runWsCli(wsRoot, ["egress", "boxed"]).stdout.trim(), "internet");
  assert.equal(runWsCli(wsRoot, ["scope", "boxed"]).stdout.trim(), "192.0.2.20");

  const prompt = runWsCli(wsRoot, ["prompt", "boxed", "toolbox", "internet"]);
  assert.equal(prompt.status, 0, prompt.stderr);
  assert.match(prompt.stdout, /boxed/);
  assert.match(prompt.stdout, /toolbox/i);

  // Special `none` workspace fallback
  assert.equal(runWsCli(wsRoot, ["mode", "none"]).stdout.trim(), "os");
  assert.equal(runWsCli(wsRoot, ["egress", "none"]).stdout.trim(), "scope");
  assert.equal(runWsCli(wsRoot, ["prompt", "none"]).status, 0);
});

test("3. launch-prepare single-pass contract, prompt generation and error rejection", (t) => {
  const wsRoot = mkdtempSync(join(tmpdir(), "gekko-ws-cli-3-"));
  t.after(() => rmSync(wsRoot, { recursive: true, force: true }));

  const created = runWsCli(wsRoot, ["new", "op1", "--exec", "os", "192.0.2.10", "198.51.100.5"]);
  assert.equal(created.status, 0, created.stderr);

  const promptBase = join(wsRoot, "prompt-base.md");
  const promptOut = join(wsRoot, "prompt-out.md");
  const coordState = join(wsRoot, "coord-state.json");
  const modelsFile = join(wsRoot, "models.json");
  const hitlEnv = join(wsRoot, "pi-hitl.env");

  writeFileSync(promptBase, "# Base Prompt\nOperator rules.\n", "utf-8");
  writeFileSync(modelsFile, JSON.stringify({ providers: {} }), "utf-8");
  writeFileSync(hitlEnv, "", "utf-8");

  const prepArgs = [
    "launch-prepare",
    "--workspace", "op1",
    "--repo-root", REPO_ROOT,
    "--prompt-base", promptBase,
    "--prompt-out", promptOut,
    "--coord-state", coordState,
    "--provider", "primary",
    "--model", "test-model",
    "--llm-url", "http://127.0.0.1:8080/v1",
    "--models-file", modelsFile,
    "--hitl-env", hitlEnv,
    "--ovpn-from-env-file", "0",
  ];
  const refused = runWsCli(wsRoot, prepArgs);
  assert.notEqual(refused.status, 0, "os launch-prepare without explicit containment escape must fail");
  assert.match(refused.stderr, /dangerously-skip-containment/);

  const prep = runWsCli(wsRoot, [...prepArgs, "--skip-containment", "1"]);
  assert.equal(prep.status, 0, prep.stderr);

  const { fields } = parseTsv(prep.stdout);
  assert.equal(fields.OK, "1");
  assert.equal(fields.ws_dir, join(wsRoot, "engagements", "op1"));
  assert.equal(fields.exec_mode, "os");
  assert.equal(fields.skip_containment, "1");
  assert.equal(fields.egress, "scope");
  assert.equal(fields.scope_n, "2");
  assert.match(fields.scope_desc, /192\.0\.2\.10/);
  assert.ok(existsSync(fields.session_dir), "session_dir must exist");
  assert.ok(existsSync(promptOut), "prompt-out must be generated");

  const renderedPrompt = readFileSync(promptOut, "utf-8");
  assert.match(renderedPrompt, /# Base Prompt/);
  assert.match(renderedPrompt, /op1/);

  // Nonexistent workspace must be rejected
  const missing = runWsCli(wsRoot, [
    "launch-prepare",
    "--workspace", "does-not-exist",
    "--repo-root", REPO_ROOT,
    "--prompt-base", promptBase,
    "--prompt-out", promptOut,
    "--coord-state", coordState,
    "--provider", "primary",
    "--model", "test-model",
    "--llm-url", "http://127.0.0.1:8080/v1",
    "--models-file", modelsFile,
    "--hitl-env", hitlEnv,
    "--ovpn-from-env-file", "0",
    "--skip-containment", "1",
  ]);
  assert.notEqual(missing.status, 0, "nonexistent workspace must fail launch-prepare");

  // Symlink prompt-out must be rejected (O_NOFOLLOW / ELOOP)
  const linkPrompt = join(wsRoot, "prompt-link.md");
  symlinkSync(promptBase, linkPrompt);
  const symPrep = runWsCli(wsRoot, [
    "launch-prepare",
    "--workspace", "op1",
    "--repo-root", REPO_ROOT,
    "--prompt-base", promptBase,
    "--prompt-out", linkPrompt,
    "--coord-state", coordState,
    "--provider", "primary",
    "--model", "test-model",
    "--llm-url", "http://127.0.0.1:8080/v1",
    "--models-file", modelsFile,
    "--hitl-env", hitlEnv,
    "--ovpn-from-env-file", "0",
    "--skip-containment", "1",
  ]);
  assert.notEqual(symPrep.status, 0, "symlink prompt-out must be rejected");
});

test("4. setup.sh --doctor read-only diagnostic and declarative .env parser", (t) => {
  const wsRoot = mkdtempSync(join(tmpdir(), "gekko-ws-doc-4-"));
  const cfgDir = join(wsRoot, "pi-cfg");
  const hitlEnv = join(wsRoot, "valid.env");
  const credEnv = join(wsRoot, "cred.env");
  const badEnv = join(wsRoot, "bad.env");
  mkdirSync(cfgDir, { recursive: true });
  writeFileSync(hitlEnv, "GEKKO_MODEL=test-model\n# comment\n", "utf-8");
  writeFileSync(credEnv, "", "utf-8");
  writeFileSync(badEnv, 'GEKKO_MODEL="$(id)"\n', "utf-8");
  t.after(() => rmSync(wsRoot, { recursive: true, force: true }));

  const beforeFiles = readdirSync(cfgDir);
  const docOk = spawnSync("bash", [SETUP_SH, "--doctor"], {
    cwd: REPO_ROOT,
    encoding: "utf-8",
    timeout: 15000,
    env: {
      ...process.env,
      GEKKO_WS_ROOT: wsRoot,
      PI_CODING_AGENT_DIR: cfgDir,
      GEKKO_HITL_ENV: hitlEnv,
      GEKKO_CRED_ENV: credEnv,
    },
  });
  // Read-only: must exit cleanly (0 or 1 depending on host Pi prerequisites, never a signal/crash)
  // and must not create or mutate files in cfgDir or .gekko-state.
  assert.equal(docOk.signal, null, "doctor must not terminate by signal");
  assert.ok(docOk.status === 0 || docOk.status === 1, `unexpected doctor exit status: ${docOk.status}`);
  assert.deepEqual(readdirSync(cfgDir), beforeFiles, "doctor must stay strictly read-only");
  assert.equal(existsSync(join(wsRoot, ".gekko-state")), false, "doctor must not create .gekko-state");
  const docOut = docOk.stdout + docOk.stderr;
  assert.ok(docOut.trim().length > 0, "doctor must emit structured diagnostic output");
  assert.match(docOut, /\[gekko-(?:setup|doctor)\]|pi\s+\d|perfil|entorno/i, "doctor output must contain structured diagnostic fields");

  // Declarative .env parser must reject shell expansion $(...) cleanly
  const docBad = spawnSync("bash", [SETUP_SH, "--doctor"], {
    cwd: REPO_ROOT,
    encoding: "utf-8",
    timeout: 15000,
    env: {
      ...process.env,
      GEKKO_WS_ROOT: wsRoot,
      PI_CODING_AGENT_DIR: cfgDir,
      GEKKO_HITL_ENV: badEnv,
      GEKKO_CRED_ENV: credEnv,
    },
  });
  assert.notEqual(docBad.status, 0, "shell expansion in declarative .env must be rejected");
  assert.match(docBad.stdout + docBad.stderr, /expansi[oó]n de shell|no permitida/i);
});
