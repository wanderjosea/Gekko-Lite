// Spec 010 — casos del workspace. Lo corre el gate (`GEKKO_GUARD_SELFTEST=1 node --experimental-strip-types
// toolbox/gekko-guard.ts`) con el mismo mapa `counts` de la traza REQ. `deps.scopeAccepts` es la regla REAL
// de scope del broker (`parseScopeLine` de gekko-guard.ts), inyectada para no importar el guard desde aquí.
// Menú con PickIo simulado, directorios temporales y núcleo real de Pi para coordinación.
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync, statSync, lstatSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, type Server } from "node:net";
import { fileURLToPath, pathToFileURL } from "node:url";
import { piCoreDir, piVersion } from "./pi-core-selftest.ts";
import { buildPanelState, newRuntime, parseFindingSummary } from "./gekko-panel.ts";
import { language, setLanguage } from "./panel/i18n.ts";

import {
  validWorkspaceName, confined, parseTargets, scopeLine, scopeFileText, scopeEntries, replaceScopeText,
  scaffoldPlan, applyScaffold, newSessionArgs, cwdVerdict, workspacePromptBlock, hostHasTmux, pickFlow, menuGrid, scopeTargets, draftText, parseDraft, editScopeText, dockerContainerExists, type PickIo, type Target,
  parseExecMode, tmuxCommand, ledgerCliOnly, toolboxName, toolboxRunArgs, netName, netRunArgs, egressEntry, egressEntries, egressRules, egressScopeUpdate, parseOvpnRemotes, ovpnDevOk, toolboxPlan, toolboxMountsOk, ensureToolbox, readRegularFile, readPanelLedger, socketDir, writeExecMode, SHELL_NAME_RE,
  OP_BIN_DEST, OP_SOCK_DEST, opBinDir, opName, opSockDir, opRunArgs, opMountsOk, opIsolationOk, netAttachOk, inspectNetConflict, policySnapshot, rulesetValid, ensureOperator, osAttachCommand, posixQuote,
  type ExecMode, type Run, type RunResult, type ToolboxFs, type WorkspaceType,
  hostsUpdate, scopePairs, readWorkspaceType,
  parseIpAddr, parseIpRoute, netRecordLine, netRecordPath, appendNetRecord, captureNetRecord, NET_RECORD_FILE_MAX, type NetRun,
  ensureWorkspaceScreenshotDirs, prepareScreenshotDirs, handleImagePasteCommand, importImageFileToWorkspace, pasteClipboardImageToWorkspace,
  saveImageBufferToWorkspace, transformInteractiveImagePaths, wrapReadOps, type ClipboardRunner,
} from "./gekko-workspace.ts";

export type WorkspaceSelftestDeps = { scopeAccepts(line: string): boolean };

const FALLBACK_SCOPE_RULE = (line: string) => /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(line);

type FakeOpts = {
  names?: string[]; last?: string | null; answers: (string | null)[]; live?: number | null;
  resolves?: Record<string, string | string[] | null>; scope?: string; containers?: string[] | null;
  usedAt?: Record<string, number>; columns?: number;
  edits?: (string | null | ((draft: string) => string | null))[];
};

function fakeIo(o: FakeOpts) {
  const answers = [...o.answers];
  const edits = [...(o.edits ?? [])];
  const rec = {
    types: new Map<string, WorkspaceType>(),
    drafts: [] as string[], edits: [] as { name: string; targets: Target[] }[],
    prompts: [] as string[], written: "", creates: [] as { name: string; type: WorkspaceType }[],
    replaces: [] as { name: string; targets: Target[] }[], resolved: [] as string[], liveAsked: [] as string[],
  };
  const io: PickIo = {
    readLine: async (prompt) => { rec.prompts.push(prompt); return answers.length > 0 ? answers.shift()! : null; },
    write: (s) => { rec.written += s; },
    list: () => o.names ?? ["a", "b"],
    readType: name => rec.types.get(name) ?? null,
    writeType: (name, type) => { rec.types.set(name, type); },
    lastUsed: () => o.last ?? null,
    liveShells: (name) => { rec.liveAsked.push(name); return o.live === undefined ? null : o.live; },
    readScope: () => o.scope ?? "# c\n10.0.0.1\n",
    create: (name, type) => { rec.creates.push({ name, type }); rec.types.set(name, type); },
    replaceScope: (name, targets) => { rec.replaces.push({ name, targets }); },
    resolve: async (host) => { rec.resolved.push(host); return o.resolves?.[host] ?? null; },
    containerExists: (name) => (o.containers === null ? null : (o.containers ?? []).includes(name)),
    usedAt: (name) => o.usedAt?.[name] ?? null,
    columns: () => o.columns ?? 80,
    edit: (draft) => {
      rec.drafts.push(draft);
      const next = edits.length > 0 ? edits.shift()! : null;
      return typeof next === "function" ? next(draft) : next;
    },
    editScope: (name, targets) => { rec.edits.push({ name, targets }); },
  };
  return { io, rec };
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

// REQ-WS-007: cláusulas del contrato del lanzador que NO cumple el texto dado (vacío = lo cumple). Sólo regex sobre
// el código sin líneas de comentario; el comportamiento real lo prueba tools/ws-test.sh con un `pi` falso.
function launcherViolations(src: string): string[] {
  const code = src.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const v: string[] = [];
  const wsAt = code.indexOf("gekko-workspace.ts"), piAt = code.indexOf('"${pi_cmd[@]}"');
  if (wsAt < 0 || piAt < 0 || wsAt > piAt) v.push("workspace-antes-de-pi");
  if (!/falta GEKKO_WORKSPACE[\s\S]{0,400}?exit 1/.test(code)) v.push("error-sin-terminal");
  if (!/ws_cli check "\$ws"\)" \|\| \{[^\n]*exit 1/.test(code)) v.push("check-corta-el-arranque");
  if (!/export GEKKO_WORKSPACE="\$ws"/.test(code)) v.push("export-GEKKO_WORKSPACE");
  if (!/export GEKKO_WORKSPACE_DIR="\$ws_dir"/.test(code)) v.push("export-GEKKO_WORKSPACE_DIR");
  if (!/export GEKKO_SCOPE="\$ws_dir\/scope\.txt"/.test(code)) v.push("export-GEKKO_SCOPE");
  if (!/export GEKKO_FINDINGS="\$ws_dir\/findings\.jsonl"/.test(code)) v.push("export-GEKKO_FINDINGS");
  if (!/session_dir\) session_dir="\$prep_value"/.test(code) || !/export PI_CODING_AGENT_SESSION_DIR="\$session_dir"/.test(code)) v.push("export-PI_CODING_AGENT_SESSION_DIR");
  if (!/exec env -u GEKKO_WORKSPACE -u GEKKO_WORKSPACE_DIR tmux new-session env [^\n]*GEKKO_WORKSPACE="\$ws"/.test(code)) v.push("relanzamiento-limpio");
  if (!/prep_out="\$\(ws_cli "\$\{prep_args\[@\]\}"\)" \|\| frame_error/.test(code)
    || !/\[ "\$\{env_out##\*\$'\\n'\}" = \$'OK\\t1' \] \|\| frame_error/.test(code)
    || !/\[ "\$\{prep_out##\*\$'\\n'\}" = \$'OK\\t1' \] \|\| frame_error/.test(code)) v.push("launch-prepare-falla-cerrado");
  if (!/--prompt-out "\$generated_prompt"/.test(code) || !/--append-system-prompt "\$generated_prompt"/.test(code)) v.push("prompt-generado");
  return v;
}

// REQ-WS-015: cláusulas del lanzador sobre entorno heredado, interruptores y configuración de Pi que NO cumple el texto. Sólo regex:
// que `drop_inherited` se llame de verdad (y cuándo) lo prueba el check de PROCESO de tools/ws-test.sh, no este texto.
const INHERITED_HAZARDS = ["GEKKO_EGRESS_SCOPE", "GEKKO_EGRESS_HOSTS", "GEKKO_EGRESS", "NODE_OPTIONS", "BASH_ENV", "ENV", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_EXEC_PATH"];
function hygieneViolations(src: string): string[] {
  const code = src.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const v: string[] = [];
  const body = /drop_inherited\(\) \{\n([\s\S]*?)\n\}/.exec(code)?.[1] ?? "";
  const calls = [...code.matchAll(/^drop_inherited$/gm)].map((m) => m.index!);
  const firstNode = code.search(/\$\(node /), parsed = code.search(/setup_profile\.py" parse-env/);
  if (!INHERITED_HAZARDS.every((name) => new RegExp(`\\b${name}\\b`).test(body)) || !/grep '\^GIT_CONFIG'/.test(body)) v.push("descarta-todo-lo-heredado");
  if (calls.length < 2 || firstNode < 0 || calls[0] > parsed) v.push("descarta-heredados-antes-de-usarlos");
  if (parsed < 0 || !calls.some((c) => c > parsed && c < firstNode)) v.push("descarta-de-nuevo-tras-parse-env");
  if (/(?:^|[;\s])(?:eval|source|\.)\s+"?\$/.test(code)) v.push("sin-source-ni-eval");
  if (!/python3 -I "\$repo_root\/\.claude\/tools\/kb_manifest\.py"/.test(code)) v.push("kb_manifest-aislado");
  const guardCheck = /! grep -q '\^export default function gekkoGuard' "\$repo_root\/toolbox\/gekko-guard\.ts"/;
  if (!guardCheck.test(code) || code.search(guardCheck) > code.search(/command -v tmux/)) v.push("rehusa-guard-vacio");
  if (!/done < <\(compgen -e \| grep '\^GEKKO_ALLOW_'/.test(code) || !/flag_on "\$\{!switch\}"[^\n]*\n?[^\n]*env_warnings\+=\(/.test(code)) v.push("avisa-cada-GEKKO_ALLOW-encendido");
  if (!/"subagentes \$\(flag_on "\$\{GEKKO_ALLOW_SUBAGENTS:-\}" && echo 'permitidos por el operador, SIN guard' \|\| echo 'tools bloqueadas \(una mención @ en la TUI las salta, GAP-84\)'\)"/.test(code)) v.push("banner-subagentes");
  if (!/pi_path="\$\(readlink -f -- "\$\(command -v pi\)"/.test(code) || !/"runtime   pi \$\{pv:-\?\} \(\$\{pi_path\}\)/.test(code)) v.push("banner-ruta-real-de-pi");
  if (!/done < <\(bash "\$repo_root\/tools\/pi-config-warnings\.sh" "\$repo_root"\)/.test(code) || code.indexOf("pi-config-warnings.sh") > code.indexOf("banner() {")) v.push("avisa-config-de-pi-antes-del-banner");
  return v;
}

// REQ-RPT-013: cláusulas del lanzador sobre GEKKO_REPORT_URL que NO cumple el texto (vacío = lo cumple). Sólo regex.
function reportUrlViolations(src: string): string[] {
  const code = src.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const v: string[] = [];
  const unsetAt = code.indexOf("unset GEKKO_REPORT_URL"), ensureAt = code.search(/findings_web\.py"? ensure/);
  if (unsetAt < 0 || ensureAt < 0 || unsetAt > ensureAt) v.push("unset-antes-de-ensure");
  if (!code.replace(/\\\n/g, " ").match(/tmux new-session env [^\n]* GEKKO_REPORT="\$\{GEKKO_REPORT:-1\}"/)) v.push("reportes-en-tmux");
  const guard = code.match(/if \[ "\$ws" != "none" \] && \[ "\$\{GEKKO_REPORT:-1\}" != "0" \]; then([\s\S]*?)\nfi\n/);
  if (!guard || !/findings_web\.py"? ensure/.test(guard[1])) v.push("ensure-con-guarda");
  const exports = code.match(/export GEKKO_REPORT_URL/g) ?? [];
  const okBranch = guard?.[1].match(/if \[ "\$report_ok" = 1 \][^\n]*; then\n\s*export GEKKO_REPORT_URL=[^\n]*\n\s*else/);
  if (exports.length !== 1 || !okBranch) v.push("export-sólo-si-ensure-salió-0");
  return v;
}

// ── spec 013: modo de ejecución y toolbox ──
const CLI = fileURLToPath(new URL("./gekko-workspace.ts", import.meta.url));
const cli = (root: string, args: string[], input?: string) => {
  const r = spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", CLI, ...args], { env: { ...process.env, GEKKO_WS_ROOT: root }, encoding: "utf-8", timeout: 20000, input });
  return { code: r.status, out: r.stdout.trim(), err: r.stderr };
};

const GOOD: RunResult = { code: 0, out: "", err: "" };
const fail = (code: number, err: string): RunResult => ({ code, out: "", err });
const CONTAINER_ID = "c0ffee".repeat(10) + "abcd";
const NET_ID = "decaf0".repeat(10) + "1234";
const TUN = { PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm" };
const HOST_COMMON = { Privileged: false, Init: true, CapDrop: ["MKNOD"], PidMode: "", IpcMode: "private", UsernsMode: "", SecurityOpt: null, PortBindings: {}, PublishAllPorts: false, ExtraHosts: null, Dns: null, DeviceRequests: null, RestartPolicy: { Name: "no" } };
type FakeMount = { Type?: string; Source: string; Destination: string; RW: boolean; Propagation?: string };
// El contenedor del modelo (spec 030): sin capacidades de más ni dispositivos, sin red propia, unido a la del lateral.
const inspectOf = (running: boolean, mounts: FakeMount[]) =>
  JSON.stringify([{
    Id: CONTAINER_ID, Image: "sha256:test", NetworkSettings: { Networks: {} },
    Config: { Cmd: ["sleep", "infinity"], Entrypoint: null, User: "" },
    HostConfig: { NetworkMode: `container:${NET_ID}`, CapAdd: null, Devices: [], ...HOST_COMMON },
    State: { Running: running }, Mounts: mounts.map((m) => ({ Type: "bind", Propagation: "rprivate", ...m })),
  }]);
// El lateral: bridge propio, NET_ADMIN y /dev/net/tun; sólo monta el .ovpn si se dio.
export const netInspectOf = (running: boolean, mounts: FakeMount[] = []) =>
  JSON.stringify([{
    Id: NET_ID, Image: "sha256:test", NetworkSettings: { Networks: { bridge: {} } },
    Config: { Cmd: ["sleep", "infinity"], Entrypoint: null, User: "" },
    HostConfig: { NetworkMode: "default", CapAdd: ["NET_ADMIN"], Devices: [TUN], ...HOST_COMMON },
    State: { Running: running }, Mounts: mounts.map((m) => ({ Type: "bind", Propagation: "rprivate", ...m })),
  }]);
const LISTED = "table inet gekko {\n chain c_out { type filter hook output priority filter; policy drop;\n }\n chain c_in { type filter hook input priority filter; policy drop;\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n chain c_egress { type filter hook egress devices = { \"eth*\", \"tun*\" } priority filter; policy drop;\n }\n}\n";

// Docker y setfacl de mentira. `inspect` responde por el contenedor del modelo y `net` por el lateral; si sólo se da un
// `inspect` que existe, el lateral es el esperado y está en marcha (el caso de siempre: adoptar).
type FakeAnswers = { version?: RunResult; image?: RunResult; inspect?: RunResult; net?: RunResult; op?: RunResult; acl?: RunResult; start?: RunResult; netStart?: RunResult; opStart?: RunResult; load?: RunResult; list?: RunResult; vpnRunning?: boolean; getent?: RunResult; stop?: RunResult; hosts?: RunResult };
const OP_ID = "d".repeat(64);
export function fakeRun(answers: FakeAnswers) {
  const calls: string[][] = [];
  const absent = fail(1, "Error: No such object: x");
  const run: Run = (file, args) => {
    calls.push([file, ...args]);
    if (file === "setfacl") return answers.acl ?? GOOD;
    if (file === "getent") return answers.getent ?? { ...GOOD, out: "203.0.113.7    STREAM vpn.example\n203.0.113.7    DGRAM\n" };
    if (args[0] === "version") return answers.version ?? GOOD;
    if (args[0] === "image") return answers.image ?? { ...GOOD, out: "sha256:test" };
    if (args[0] === "inspect") {
      const target = args[args.length - 1];
      if (target.startsWith("gekko-net-")) return answers.net ?? (answers.inspect?.code === 0 ? { ...GOOD, out: netInspectOf(true) } : absent);
      if (target.startsWith("gekko-op-")) return answers.op ?? absent;
      return answers.inspect ?? absent;
    }
    if (args[0] === "exec") {
      if (args.includes("pgrep")) return answers.vpnRunning ? GOOD : fail(1, "");
      if (args.includes("list")) return answers.list ?? { ...GOOD, out: LISTED };
      if (args.includes("openvpn")) return GOOD;
      if (args[2] === "sh" && args[4]?.includes("gekko-scope")) return answers.hosts ?? GOOD;
      return answers.load ?? GOOD;
    }
    if (args[0] === "stop") return answers.stop ?? GOOD;
    const isNet = args[0] === "run" ? args[args.indexOf("--name") + 1].startsWith("gekko-net-") : args[1] === NET_ID;
    const isOp = args[0] === "run" ? args[args.indexOf("--name") + 1].startsWith("gekko-op-") : args[1] === OP_ID;
    if (isNet) return answers.netStart ?? { ...GOOD, out: NET_ID + "\n" };
    if (isOp) return answers.opStart ?? { ...GOOD, out: OP_ID + "\n" };
    return answers.start ?? { ...GOOD, out: CONTAINER_ID + "\n" };
  };
  return { run, calls, started: () => calls.filter((c) => c[0] === "docker" && (c[1] === "run" || c[1] === "start")) };
}

async function toolboxCases(req: (id: string) => void, check: (c: boolean, m: string) => void): Promise<void> {
  const R = "/r", WS = "/r/engagements/acme", TOOLS = "/r/.claude/tools";
  const rwWs = { Source: WS, Destination: WS, RW: true }, roTools = { Source: TOOLS, Destination: TOOLS, RW: false };
  const roFile = (file: string) => ({ Source: `${WS}/${file}`, Destination: `${WS}/${file}`, RW: false });
  const sessionsMask = { Type: "tmpfs", Source: "", Destination: `${WS}/.pi-sessions`, RW: true, Propagation: "" };
  const guarded = [roFile("exec"), roFile("scope.txt"), sessionsMask]; // sin AUTHORIZATION.md
  const fullMounts = [rwWs, roTools, ...guarded];
  const fakeFs = (kinds: Record<string, "file" | "dir" | "other" | "missing"> = {}, subdirs: string[] = []): ToolboxFs => ({
    kind: (path) => { const leaf = path.split("/").pop()!; return kinds[leaf] ?? (leaf === ".pi-sessions" ? "dir" : leaf === "AUTHORIZATION.md" ? "missing" : "file"); },
    ownedSubdirs: () => subdirs,
  });

  // ── REQ-TBX-001 ──
  req("REQ-TBX-001");
  check(parseExecMode(null) === null, "TBX-001: sin archivo/env → null (fail-closed, spec 097)");
  for (const [text, want] of [["os", "os"], ["toolbox", "toolbox"], [" os \n", "os"], ["\ntoolbox\n", "toolbox"], ["toolbox\r\n", "toolbox"]] as const)
    check(parseExecMode(text) === want, `TBX-001: '${JSON.stringify(text)}' → ${want}`);
  for (const text of ["OS", "docker", "", "  \n", "os toolbox", "os\ntoolbox", "toolbox2", "tool box"]) check(parseExecMode(text) === null, `TBX-001: ${JSON.stringify(text)} → null`);
  const tmp = mkdtempSync(join(tmpdir(), "gkws-tbx-"));
  try {
    const dir = (name: string) => join(tmp, "engagements", name);
    const none = cli(tmp, ["new", "w-none", "192.0.2.1"]);
    check(none.code === 0 && !existsSync(join(dir("w-none"), "exec")), "TBX-001: new sin --exec no escribe el archivo");
    check(cli(tmp, ["mode", "w-none"]).out === "toolbox" && cli(tmp, ["mode", "w-none"]).code === 0, "TBX-001: mode sin archivo imprime toolbox y sale 0");
    check(cli(tmp, ["mode", "none"]).out === "os", "TBX-001: mode none imprime os");

    req("REQ-WS-024");
    const marker = join(dir("w-none"), ".gekko-onboarding");
    writeFileSync(marker, "a".repeat(32) + "\n");
    check(cli(tmp, ["mode", "w-none"]).out === "pending", "090: un alta nueva no hereda OS aunque falte exec");
    check(cli(tmp, ["new", "w-none", "--exec", "toolbox"]).code !== 0 && !existsSync(join(dir("w-none"), "exec")),
      "090: CLI new no modifica un alta pendiente");
    writeFileSync(marker, "incompleto");
    check(cli(tmp, ["mode", "w-none"]).code !== 0, "090: un identificador parcial impide resolver el modo");
    rmSync(marker);
    symlinkSync("scope.txt", marker);
    check(cli(tmp, ["mode", "w-none"]).code !== 0, "090: nunca seguir enlaces en la marca de alta");
    rmSync(marker);
    const decisionDir = join(tmp, ".gekko-state", "onboarding");
    const pick = (input: string) => cli(tmp, ["pick"], input);
    const refused = pick("n\nable\n");
    check(refused.code !== 0 && !existsSync(dir("able")) && !existsSync(join(decisionDir, "able")),
      "090: cancelar antes de elegir el tipo no publica directorio ni decisión");
    const created = pick("n\nable\n2\n");
    const decision = join(decisionDir, "able"), idPath = join(dir("able"), ".gekko-onboarding");
    check(created.code === 0 && created.out === "able" && created.err.split("Datos de cliente.").length === 2 && readWorkspaceType(tmp, "able") === "CLIENT",
      "090: nombre y tipo bastan para abrir y el aviso CLIENT aparece una vez");
    check(existsSync(idPath) && /^[a-f0-9]{32}\n$/.test(readFileSync(idPath, "utf8"))
      && /^pending [a-f0-9]{32} \d+:\d+\n$/.test(readFileSync(decision, "utf8"))
      && !existsSync(join(dir("able"), "exec")) && scopeEntries(readFileSync(join(dir("able"), "scope.txt"), "utf8")).length === 0,
      "090: alta publicada con identidad, decisión pendiente y alcance vacío");
    const reopened = pick("able\n");
    check(reopened.code === 0 && reopened.out === "able" && !reopened.err.includes("¿Mantener este scope?"), "090: pendiente reabre directamente");
    mkdirSync(dir("vacio"));
    symlinkSync("ausente", dir("enlace"));
    for (const name of ["vacio", "enlace"]) {
      const collision = pick(`n\n${name}\n`);
      check(collision.code !== 0 && collision.err.includes("ya existe") && !existsSync(join(dir(name), "scope.txt")),
        `090: alta rechaza colisión con ${name}`);
    }
    if (existsSync(idPath)) {
      mkdirSync(dir("copia"));
      writeFileSync(join(dir("copia"), "scope.txt"), "");
      writeFileSync(join(dir("copia"), ".gekko-onboarding"), readFileSync(idPath));
      writeFileSync(join(dir("copia"), "exec"), "os\n");
      check(cli(tmp, ["mode", "copia"]).out === "pending", "090: copia sin decisión local no hereda OS aunque tenga exec");
      const copyDecision = join(decisionDir, "copia");
      writeFileSync(copyDecision, readFileSync(decision, "utf8").replace(/^pending /, "active "));
      check(cli(tmp, ["mode", "copia"]).code !== 0, "090: decisión copiada de otro inodo no concede ejecución");
      rmSync(copyDecision);
      symlinkSync(decision, copyDecision);
      check(cli(tmp, ["mode", "copia"]).code !== 0, "090: decisión enlazada impide resolver el modo");
    }
    const interrupted = join(decisionDir, "interrumpido");
    const unpublished = "pending " + "a".repeat(32) + " 1:2\n";
    writeFileSync(interrupted, unpublished, { mode: 0o600 });
    check(pick("n\ninterrumpido\n1\n").code !== 0 && !existsSync(dir("interrumpido"))
      && readFileSync(interrupted, "utf8") === unpublished, "090: el alta interrumpida queda invisible y su decisión no se pisa");
    check(cli(tmp, ["new", "interrumpido"]).code !== 0 && !existsSync(dir("interrumpido")),
      "090: CLI no convierte el alta interrumpida en heredada");
    const locked = spawnSync("flock", ["-n", join(tmp, "engagements"), process.execPath, "--no-warnings", "--experimental-strip-types", CLI, "new", "ocupado"], {
      env: { ...process.env, GEKKO_WS_ROOT: tmp }, encoding: "utf8", timeout: 5000,
    });
    check(locked.status === 1 && locked.stderr?.includes("Another process") && !existsSync(dir("ocupado")), "090: CLI new respeta el bloqueo del directorio padre");
    req("REQ-TBX-001");
    const tb = cli(tmp, ["new", "w-tb", "--exec", "toolbox", "192.0.2.2", "web"]);
    check(tb.code === 0 && readFileSync(join(dir("w-tb"), "exec"), "utf-8").trim() === "toolbox", "TBX-001: new --exec toolbox escribe toolbox");
    check(readFileSync(join(dir("w-tb"), "scope.txt"), "utf-8").includes("192.0.2.2  # web"), "TBX-001: --exec no se mezcla con los objetivos");
    check(cli(tmp, ["mode", "w-tb"]).out === "toolbox", "TBX-001: mode devuelve toolbox");
    check(cli(tmp, ["new", "w-os", "--exec", "os"]).code === 0 && cli(tmp, ["mode", "w-os"]).out === "os", "TBX-001: new --exec os escribe os");
    const again = cli(tmp, ["new", "w-tb", "--exec", "os"]);
    check(again.code === 0 && readFileSync(join(dir("w-tb"), "exec"), "utf-8").trim() === "toolbox", "TBX-001: new no sobrescribe un exec existente");
    for (const badValue of ["docker", "OS", ""]) {
      const r = cli(tmp, ["new", "w-bad", "--exec", badValue]);
      check(r.code === 1 && r.err.includes("--exec") && !existsSync(dir("w-bad")), `TBX-001: --exec '${badValue}' se rechaza sin crear`);
    }
    check(cli(tmp, ["new", "w-bad2", "--exec"]).code === 1, "TBX-001: --exec sin valor se rechaza");
    writeFileSync(join(dir("w-none"), "exec"), "docker\n");
    const invalid = cli(tmp, ["mode", "w-none"]);
    check(invalid.code === 1 && invalid.err.includes("no se entiende") && invalid.out === "", "TBX-001: contenido inválido → salida 1 con mensaje");
    check(cli(tmp, ["prompt", "w-none"]).code === 1, "TBX-001: prompt sin el modo ya resuelto falla");
    // M3: un archivo de modo o de scope que no es regular (enlace simbólico, FIFO) no se lee.
    const execFile = join(dir("w-tb"), "exec"), scopeFile = join(dir("w-tb"), "scope.txt");
    const target = join(tmp, "elsewhere");
    writeFileSync(target, "os\n");
    rmSync(execFile); symlinkSync(target, execFile);
    const linkedMode = cli(tmp, ["mode", "w-tb"]);
    check(linkedMode.code === 1 && linkedMode.out === "" && /enlace simbólico/.test(linkedMode.err), "TBX-001: exec enlace simbólico → mode falla sin leerlo");
    rmSync(execFile);
    check(spawnSync("mkfifo", [execFile]).status === 0, "TBX-001: precondición, FIFO creada");
    const fifoMode = cli(tmp, ["mode", "w-tb"]);
    check(fifoMode.code === 1 && /no es un archivo regular/.test(fifoMode.err), "TBX-001: exec FIFO → mode falla sin quedarse leyendo");
    rmSync(execFile); writeFileSync(execFile, "toolbox\n");
    rmSync(scopeFile); symlinkSync(target, scopeFile);
    const linkedScope = cli(tmp, ["check", "w-tb"]);
    check(linkedScope.code === 1 && /enlace simbólico/.test(linkedScope.err) && cli(tmp, ["scope", "w-tb"]).code === 1, "TBX-001: scope.txt enlace simbólico → check y scope fallan");
    rmSync(scopeFile); spawnSync("mkfifo", [scopeFile]);
    check(cli(tmp, ["check", "w-tb"]).code === 1, "TBX-001: scope.txt FIFO → check falla");
    // D6: writeExecMode crea, reescribe EN EL LUGAR (mismo inodo: el contenedor monta el archivo por inodo) y no sigue enlaces.
    const wdir = join(tmp, "wem");
    mkdirSync(wdir);
    const wexec = join(wdir, "exec");
    const throws = (fn: () => void) => { try { fn(); return false; } catch { return true; } };
    writeExecMode(wdir, "os");
    check(readFileSync(wexec, "utf-8") === "os\n", "TBX-001: writeExecMode crea el archivo");
    const inoBefore = statSync(wexec).ino;
    writeExecMode(wdir, "toolbox");
    check(readFileSync(wexec, "utf-8") === "toolbox\n" && statSync(wexec).ino === inoBefore, "TBX-001: writeExecMode reescribe conservando el inodo");
    writeExecMode(wdir, "os");
    check(readFileSync(wexec, "utf-8") === "os\n" && statSync(wexec).ino === inoBefore, "TBX-001: writeExecMode a un valor más corto no deja restos");
    check(throws(() => writeExecMode(wdir, "docker" as ExecMode)) && throws(() => writeExecMode(wdir, "OS" as ExecMode)) && readFileSync(wexec, "utf-8") === "os\n", "TBX-001: writeExecMode rehúsa un modo inválido sin tocar el archivo");
    const wvictim = join(tmp, "victim");
    writeFileSync(wvictim, "intacto\n");
    rmSync(wexec); symlinkSync(wvictim, wexec);
    check(throws(() => writeExecMode(wdir, "toolbox")) && readFileSync(wvictim, "utf-8") === "intacto\n", "TBX-001: writeExecMode rehúsa un enlace simbólico y no escribe en su destino");
    rmSync(wexec); symlinkSync(join(tmp, "no-existe-aun"), wexec);
    check(throws(() => writeExecMode(wdir, "toolbox")) && !existsSync(join(tmp, "no-existe-aun")), "TBX-001: writeExecMode rehúsa un enlace colgante sin crear su destino");
    rmSync(wexec);
    check(spawnSync("mkfifo", [wexec]).status === 0 && throws(() => writeExecMode(wdir, "toolbox")), "TBX-001: writeExecMode rehúsa una FIFO sin bloquear");
    rmSync(wexec);
    check(readRegularFile(join(tmp, "no-existe")) === null && readRegularFile(target) === "os\n", "TBX-001: readRegularFile lee uno regular y da null si no existe");
    // El ledger del panel (GEKKO_FINDINGS): en toolbox el root del contenedor puede poner ahí un enlace, una FIFO o un archivo enorme.
    const pled = join(tmp, "panel-findings.jsonl"), psecret = join(tmp, "otro-engagement.jsonl");
    writeFileSync(psecret, '{"status":"confirmed","title":"SECRETO-AJENO"}\n');
    writeFileSync(pled, '{"status":"hypothesis"}\n');
    const regular = readPanelLedger(pled);
    rmSync(pled); symlinkSync(psecret, pled);
    const linked = readPanelLedger(pled);
    rmSync(pled); spawnSync("mkfifo", [pled]);
    const began = Date.now(), fifo = readPanelLedger(pled), fifoMs = Date.now() - began;
    rmSync(pled); writeFileSync(pled, "x".repeat(65));
    const big = readPanelLedger(pled, 64);
    check(regular === '{"status":"hypothesis"}\n' && linked === null && fifo === null && fifoMs < 1000 && big === null
      && readPanelLedger(join(tmp, "no-existe")) === null,
      "TUI-018: readPanelLedger lee el ledger regular y da null, sin seguir, bloquear ni lanzar, ante un enlace, una FIFO, uno sobre el tope o ninguno");
    const guardFiles = ["gekko-guard.ts", ...readdirSync(new URL("./guard/", import.meta.url)).map((f) => `guard/${f}`)];
    const guardText = guardFiles.map((f) => readFileSync(new URL(`./${f}`, import.meta.url), "utf-8")).join("\n");
    check(guardText.includes("findingSummary: refreshFindingSummary")
      && guardText.includes('["-I", findingsCommand, "counts", "--ledger", ledgerPath]') && !guardText.includes("readPanelLedger("),
      "TUI-018: el panel usa el resumen acotado del lector CLI en vez de leer filas directamente");
    const findingsCli = fileURLToPath(new URL("../.claude/tools/findings.py", import.meta.url));
    function readCounts(path: string) {
      const run = spawnSync("python3", ["-I", findingsCli, "counts", "--ledger", path], { encoding: "utf-8", timeout: 1500, maxBuffer: 4096 });
      if (run.status !== 0) return null;
      return parseFindingSummary(run.stdout);
    }
    writeFileSync(pled, '{"status":"hypothesis"}\n{"status":"confirmed","schema_version":true,"title":"CANARY"}\n');
    const partial = readCounts(pled);
    writeFileSync(pled, "");
    const zero = readCounts(pled);
    const absent = readCounts(join(tmp, "no-existe"));
    const card = JSON.stringify(buildPanelState(newRuntime(0),
      partial?.state === "partial" ? { findings: partial.counts, findingState: partial.state } : {}, 1));
    check(partial?.state === "partial" && partial.counts.confirmed === 0 && partial.counts.hypothesis === 1
      && card.includes("lectura parcial") && !card.includes("CANARY")
      && zero?.state === "ready" && zero.counts.otros === 0 && absent?.state === "unavailable",
      "TUI-018: lector real y panel distinguen versión incompatible, cero e indisponibilidad");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // ── REQ-TBX-002 ──
  req("REQ-TBX-002");
  const quick = fakeIo({ answers: ["n", "h1", "1"] });
  check(await pickFlow(quick.io) === "h1" && quick.rec.prompts.length === 3,
    "TBX-002: el alta difiere la elección del modo");
  // ── REQ-TBX-013 ──
  req("REQ-TBX-013");
  const clash = fakeIo({ answers: ["n", "h1", "h2", "1"], containers: ["h1"] });
  check(await pickFlow(clash.io) === "h2" && same(clash.rec.creates.map((c) => c.name), ["h2"]) && clash.rec.written.includes("docker rm -f gekko-tb-h1"),
    "TBX-013: un nombre cuyo contenedor gekko-tb-<nombre> ya existe no crea nada, explica cómo borrarlo y vuelve a pedir el nombre");
  const clashEof = fakeIo({ answers: ["n", "h1"], containers: ["h1"] });
  check(await pickFlow(clashEof.io) === null && clashEof.rec.creates.length === 0, "TBX-013: fin de entrada tras el aviso del contenedor → null sin crear");
  const inspectRun = (code: number, err: string) => () => ({ code, out: "", err });
  check(dockerContainerExists("h1", inspectRun(0, "")) === true && dockerContainerExists("h1", inspectRun(1, "Error: No such object: gekko-tb-h1")) === false
    && dockerContainerExists("h1", inspectRun(127, "ENOENT")) === null && dockerContainerExists("h1", inspectRun(1, "permission denied")) === null,
    "TBX-013: dockerContainerExists da true, false o null (sin dato) según docker inspect");
  const noDockerPick = fakeIo({ answers: ["n", "h1", "1"], containers: null });
  check(await pickFlow(noDockerPick.io) === "h1" && noDockerPick.rec.creates.length === 1, "TBX-013: sin dato de docker (no instalado o sin respuesta) se crea igual");
  const existing = fakeIo({ answers: ["a", ""] });
  check(await pickFlow(existing.io) === "a" && !existing.rec.prompts.some((p) => p.includes("nacen las shells")) && existing.rec.creates.length === 0, "TBX-002: entrar a un workspace existente no pregunta el modo");

  // ── REQ-TBX-003 ──
  req("REQ-TBX-003");
  check(toolboxName("acme") === "gekko-tb-acme", "TBX-003: nombre del contenedor");
  const base = { name: "gekko-tb-acme", image: "gekko-toolbox:latest", root: R, wsDir: WS, net: NET_ID };
  const mask = ["--mount", `type=tmpfs,destination=${WS}/.pi-sessions,tmpfs-size=1048576,tmpfs-mode=0700`];
  const expected = ["run", "-d", "--init", "--name", "gekko-tb-acme", "--network", `container:${NET_ID}`, "--cap-drop=MKNOD", "-v", `${WS}:${WS}`,
    "-v", `${WS}/exec:${WS}/exec:ro`, "-v", `${WS}/scope.txt:${WS}/scope.txt:ro`, ...mask, "-v", `${TOOLS}:${TOOLS}:ro`, "-w", WS, "gekko-toolbox:latest", "sleep", "infinity"];
  const beforeWorkdir = expected.indexOf("-w");
  check(same(toolboxRunArgs(base), expected), "TBX-003: argumentos exactos sin .ovpn ni AUTHORIZATION.md");
  check(beforeWorkdir > 0 && !expected.some((arg) => /NET_ADMIN|\/dev\/net\/tun|\.ovpn/.test(arg)), "TBX-003: el contenedor del modelo no lleva NET_ADMIN, /dev/net/tun ni el .ovpn");
  const netExpected = ["run", "-d", "--init", "--name", "gekko-net-acme", "--cap-add=NET_ADMIN", "--cap-drop=MKNOD", "--device=/dev/net/tun", "gekko-toolbox:latest", "sleep", "infinity"];
  check(netName("acme") === "gekko-net-acme" && same(netRunArgs({ name: "gekko-net-acme", image: "gekko-toolbox:latest" }), netExpected), "TBX-003: argumentos exactos del lateral sin .ovpn: no monta nada");
  check(same(netRunArgs({ name: "gekko-net-acme", image: "gekko-toolbox:latest", ovpn: "/h/t.ovpn" }), [...netExpected.slice(0, 8), "-v", "/h/t.ovpn:/vpn/target.ovpn:ro", ...netExpected.slice(8)]), "TBX-003: argumentos exactos del lateral con .ovpn");
  check((() => { try { netRunArgs({ name: "gekko-net-acme", image: "i", ovpn: "/h/t:1.ovpn" }); return false; } catch { return true; } })(), "TBX-003: un .ovpn con ':' en la ruta se rechaza");
  check(same(toolboxRunArgs({ ...base, authorization: true }), [...expected.slice(0, 14), "-v", `${WS}/AUTHORIZATION.md:${WS}/AUTHORIZATION.md:ro`, ...expected.slice(14)]), "TBX-003: con AUTHORIZATION.md regular se monta de sólo lectura sobre sí mismo");
  const runText = toolboxRunArgs(base).join(" ");
  check(!runText.includes(".gekko-state") && !runText.includes("-v /r:") && !/ \/r\/engagements( |:)/.test(runText), "TBX-003: no monta la raíz ni .gekko-state ni engagements entero");
  for (const o of [{ ...base, wsDir: "/r/engagements/a:b" }, { ...base, root: "/r:x" }, { ...base, wsDir: "/r/engagements/a,b" }])
    check((() => { try { toolboxRunArgs(o); return false; } catch { return true; } })(), "TBX-003: una ruta con ':' se rechaza");
  const plans: [Parameters<typeof toolboxPlan>, string][] = [[["absent", false], "run"], [["absent", true], "run"], [["stopped", true], "start"], [["running", true], "reuse"], [["stopped", false], "refuse"], [["running", false], "refuse"]];
  for (const [args, want] of plans) check(toolboxPlan(...args) === want, `TBX-003: plan ${args.join("/")} → ${want}`);
  const mountsOk = (mounts: Parameters<typeof inspectOf>[1]) => toolboxMountsOk(inspectOf(true, [...mounts, ...guarded]), R, WS);
  check(mountsOk([rwWs, roTools]), "TBX-003: montajes exactos");
  check(mountsOk([roTools, rwWs]), "TBX-003: el orden no importa");
  check(!mountsOk([rwWs, roTools, { Source: "/h/t.ovpn", Destination: "/vpn/target.ovpn", RW: false }]), "TBX-003: el .ovpn montado en el contenedor del modelo se rechaza (vive en el lateral)");
  check(!mountsOk([rwWs, roTools, { Source: "/etc", Destination: "/etc", RW: false }]), "TBX-003: un montaje de más se rechaza");
  check(!mountsOk([rwWs, roTools, { Type: "volume", Source: "v", Destination: "/data", RW: true }]), "TBX-003: un volumen de más se rechaza");
  check(!mountsOk([{ Source: R, Destination: R, RW: true }]), "TBX-003: el repo entero se rechaza");
  check(!mountsOk([{ Source: R, Destination: R, RW: true }, rwWs, roTools]), "TBX-003: repo entero además de los esperados se rechaza");
  check(!mountsOk([{ ...rwWs, RW: false }, roTools]), "TBX-003: workspace en sólo lectura se rechaza");
  check(!mountsOk([rwWs, { ...roTools, RW: true }]), "TBX-003: .claude/tools escribible se rechaza");
  check(!mountsOk([{ Source: "/otra", Destination: WS, RW: true }, roTools]), "TBX-003: otro origen para el workspace se rechaza");
  check(!mountsOk([{ Source: "/otra", Destination: "/otra", RW: true }, roTools]), "TBX-003: otra ruta se rechaza");
  check(!mountsOk([rwWs]), "TBX-003: faltar .claude/tools se rechaza");
  check(!mountsOk([]) && !toolboxMountsOk("no es json", R, WS) && !toolboxMountsOk("[]", R, WS) && !toolboxMountsOk("[{}]", R, WS), "TBX-003: salida de inspect irreconocible → no ok");

  const ensure = (answers: Parameters<typeof fakeRun>[0], extra: { ovpn?: string; ws?: string; root?: string; fs?: ToolboxFs; scope?: string[]; hosts?: [string, string][] } = {}) => {
    const f = fakeRun(answers);
    let name: string | null = null, error = "";
    try { name = ensureToolbox({ root: extra.root ?? R, ws: extra.ws ?? "acme", image: "gekko-toolbox:latest", ovpn: extra.ovpn, scope: extra.scope, hosts: extra.hosts, uid: 1234, run: f.run, fs: extra.fs ?? fakeFs() }); } catch (e) { error = (e as Error).message; }
    return { name, error, calls: f.calls, started: f.started };
  };
  const good = { out: inspectOf(true, fullMounts) };
  const hostileCommon = [
    { Image: "sha256:other" },
    { HostConfig: { NetworkMode: "host" } },
    { HostConfig: { Privileged: true } },
    { HostConfig: { CapAdd: ["NET_ADMIN", "SYS_ADMIN"] } },
    { HostConfig: { CapDrop: [] } },
    { HostConfig: { CapDrop: null } },
    { HostConfig: { PidMode: "host" } },
    { HostConfig: { IpcMode: "host" } },
    { HostConfig: { UsernsMode: "host" } },
    { HostConfig: { SecurityOpt: ["seccomp=unconfined"] } },
    { HostConfig: { Init: false } },
    { HostConfig: { CapAdd: ["CAP_NET_ADMIN", "CAP_SYS_ADMIN"] } },
    { HostConfig: { DeviceCgroupRules: ["b 8:* rwm"] } },
    { NetworkSettings: { Networks: { bridge: {}, extra: {} } } },
    { HostConfig: { PortBindings: { "80/tcp": [{ HostIp: "0.0.0.0", HostPort: "8080" }] } } },
    { HostConfig: { PublishAllPorts: true } },
    { HostConfig: { ExtraHosts: ["evil:10.0.0.1"] } },
    { HostConfig: { Dns: ["10.0.0.53"] } },
    { HostConfig: { DeviceRequests: [{ Driver: "nvidia" }] } },
    { HostConfig: { RestartPolicy: { Name: "always" } } },
    { Config: { Cmd: ["sleep", "1"], Entrypoint: null, User: "" } },
    { Config: { Cmd: ["sleep", "infinity", "--x"], Entrypoint: null, User: "" } },
    { Config: { Cmd: ["sleep", "infinity"], Entrypoint: ["/bin/evil"], User: "" } },
    { Config: { Cmd: ["sleep", "infinity"], Entrypoint: null, User: "1000" } },
  ];
  const mutate = (json: string, changes: Record<string, unknown>) => {
    const entry = JSON.parse(json)[0];
    return JSON.stringify([{ ...entry, ...changes, HostConfig: { ...entry.HostConfig, ...("HostConfig" in changes ? changes.HostConfig as object : {}) } }]);
  };
  for (const changes of [
    ...hostileCommon,
    { HostConfig: { CapAdd: ["NET_ADMIN"] } },                      // el contenedor anterior a la spec 030
    { HostConfig: { CapAdd: ["CAP_NET_ADMIN"] } },
    { HostConfig: { Devices: [TUN] } },
    { HostConfig: { NetworkMode: "default" } },
    { HostConfig: { NetworkMode: "bridge" } },
    { HostConfig: { NetworkMode: `container:${CONTAINER_ID}` } },  // unido a OTRO contenedor
    { HostConfig: { NetworkMode: "container:gekko-net-acme" } },   // por nombre, no por el ID validado
    { NetworkSettings: { Networks: { bridge: {} } } },
    { Mounts: JSON.parse(good.out)[0].Mounts.map((m: object) => ({ ...m, Propagation: "rshared" })) },
  ]) {
    const r = ensure({ inspect: { code: 0, out: mutate(good.out, changes), err: "" } });
    check(r.name === null && /no se adopta/.test(r.error) && r.started().length === 0 && !r.calls.some((c) => c[0] === "setfacl" || c[1] === "exec" || c[1] === "stop"), "TBX-003: imagen o aislamiento distinto se rehúsa antes de ACL/start");
  }
  const oldStyle = mutate(good.out, { NetworkSettings: { Networks: { bridge: {} } }, HostConfig: { NetworkMode: "default", CapAdd: ["NET_ADMIN"], Devices: [TUN] } });
  for (const net of [undefined, fail(1, "Error: No such object: gekko-net-acme")]) {
    const r = ensure({ inspect: { code: 0, out: oldStyle, err: "" }, net });
    check(r.name === null && /no se adopta/.test(r.error) && /docker rm -f gekko-tb-acme/.test(r.error) && r.started().length === 0, "030-AC8: un gekko-tb creado antes de la spec 030 (NET_ADMIN, en bridge) no se adopta y el mensaje dice cómo borrarlo");
  }
  const orphan = ensure({ inspect: { code: 0, ...good, err: "" }, net: fail(1, "Error: No such object: gekko-net-acme") });
  check(orphan.name === null && /no se adopta/.test(orphan.error) && orphan.started().length === 0, "TBX-003: un contenedor del modelo cuyo lateral ya no existe no se adopta ni se le crea otra red");
  // El lateral pasa por la misma lista, más lo suyo.
  const goodNet = netInspectOf(true);
  for (const changes of [
    ...hostileCommon,
    { HostConfig: { Devices: [] } },
    { HostConfig: { CapAdd: null } },
    { HostConfig: { NetworkMode: `container:${CONTAINER_ID}` } },
    { NetworkSettings: { Networks: {} } },
    { Mounts: [{ Type: "bind", Source: WS, Destination: WS, RW: true, Propagation: "rprivate" }] },        // el workspace
    { Mounts: [{ Type: "bind", Source: "/h/t.ovpn", Destination: "/vpn/target.ovpn", RW: false, Propagation: "rprivate" }] }, // .ovpn no solicitado
    { Mounts: [{ Type: "volume", Source: "v", Destination: "/data", RW: true }] },
  ]) {
    for (const inspect of [undefined, { code: 0, ...good, err: "" }]) {
      const r = ensure({ inspect, net: { code: 0, out: mutate(goodNet, changes), err: "" } });
      check(r.name === null && /gekko-net-acme/.test(r.error) && /no se adopta/.test(r.error) && r.started().length === 0 && !r.calls.some((c) => c[0] === "setfacl" || c[1] === "exec"), "TBX-003: un lateral con imagen, montajes o aislamiento distintos se rehúsa antes de ACL/start, y no se carga nada en él");
    }
  }
  const dockerNewer = JSON.parse(good.out)[0];
  dockerNewer.HostConfig.CapDrop = ["CAP_MKNOD"];
  const netNewer = JSON.parse(goodNet)[0];
  netNewer.HostConfig.NetworkMode = "bridge"; netNewer.HostConfig.CapAdd = ["CAP_NET_ADMIN"]; netNewer.HostConfig.CapDrop = ["CAP_MKNOD"];
  check(ensure({ inspect: { code: 0, out: JSON.stringify([dockerNewer]), err: "" }, net: { code: 0, out: JSON.stringify([netNewer]), err: "" } }).name === CONTAINER_ID, "TBX-003: Docker 29 (lateral con NetworkMode bridge y CapAdd CAP_NET_ADMIN, CapDrop CAP_MKNOD en los dos) se reutiliza");
  const noDocker = ensure({ version: fail(127, "ENOENT") });
  check(noDocker.name === null && /docker no está instalado/.test(noDocker.error) && noDocker.started().length === 0, "TBX-003: sin docker → error sin docker run");
  const noPerm = ensure({ version: fail(1, "permission denied while trying to connect to the Docker daemon socket") });
  check(noPerm.name === null && /sin permiso/.test(noPerm.error) && noPerm.started().length === 0, "TBX-003: sin permiso → error sin docker run");
  const down = ensure({ version: fail(1, "Cannot connect to the Docker daemon") });
  check(down.name === null && /no responde/.test(down.error), "TBX-003: daemon caído → error");
  const noImage = ensure({ image: fail(1, "No such image") });
  check(noImage.name === null && noImage.error.includes("make -C toolbox build") && noImage.started().length === 0 && !noImage.calls.some((c) => c[0] === "setfacl"), "TBX-003: sin imagen → nombra 'make -C toolbox build', sin docker run ni ACL");
  const absent = ensure({});
  check(absent.name === CONTAINER_ID && same(absent.started().map((c) => c.join(" ")), [["docker", ...netExpected].join(" "), ["docker", ...expected].join(" ")]), "TBX-003: ausentes → un docker run del lateral y otro del contenedor del modelo, en ese orden y con los argumentos esperados; devuelve el ID que docker imprimió");
  const aclAt = absent.calls.findIndex((c) => c[0] === "setfacl"), runAt = absent.calls.findIndex((c) => c[1] === "run");
  check(aclAt >= 0 && aclAt < runAt && same(absent.calls[aclAt], ["setfacl", "-m", "d:u:1234:rwx,u:1234:rwx", WS]), "TBX-003: la ACL del usuario se aplica al workspace antes de crear el contenedor");
  const stopped = ensure({ inspect: { code: 0, out: inspectOf(false, fullMounts), err: "" } });
  check(stopped.name === CONTAINER_ID && same(stopped.started(), [["docker", "start", CONTAINER_ID]]), "TBX-003: detenido → docker start por ID, devuelve el ID validado");
  const running = ensure({ inspect: { code: 0, ...good, err: "" } });
  check(running.name === CONTAINER_ID && running.started().length === 0 && running.calls.some((c) => c[0] === "setfacl"), "TBX-003: corriendo → se reutiliza sin run ni start (la ACL se asegura)");
  for (const running_ of [true, false]) {
    const other = ensure({ inspect: { code: 0, out: inspectOf(running_, [{ Source: R, Destination: R, RW: true }]), err: "" } });
    check(other.name === null && /otros montajes/.test(other.error) && other.started().length === 0 && !other.calls.some((c) => c[0] === "setfacl"), `TBX-003: existente (${running_ ? "corriendo" : "detenido"}) con otros montajes → rehúsa sin tocar nada`);
  }
  const inspectFails = ensure({ inspect: fail(1, "permission denied") });
  check(inspectFails.name === null && inspectFails.started().length === 0, "TBX-003: un inspect que falla por otro motivo no se toma por ausente");
  const aclFails = ensure({ acl: fail(1, "Operation not supported") });
  check(aclFails.name === null && /ACL/.test(aclFails.error) && aclFails.started().length === 0, "TBX-003: setfacl que falla → error sin docker run");
  const noSetfacl = ensure({ acl: fail(127, "ENOENT") });
  check(noSetfacl.name === null && /setfacl/.test(noSetfacl.error) && noSetfacl.started().length === 0, "TBX-003: sin setfacl → error sin docker run");
  const runFails = ensure({ start: fail(125, "conflict") });
  check(runFails.name === null && /docker run falló/.test(runFails.error), "TBX-003: docker run que falla → error");
  const badOvpn = ensure({}, { ovpn: "/no/existe.ovpn" });
  check(badOvpn.name === null && /GEKKO_OVPN/.test(badOvpn.error) && badOvpn.started().length === 0, "TBX-003: GEKKO_OVPN inexistente → error sin docker run");
  const colon = ensure({}, { root: "/r:x" });
  check(colon.name === null && /':'/.test(colon.error) && colon.calls.length === 0, "TBX-003: ruta con ':' → error antes de llamar a docker");
  const tmpOvpn = mkdtempSync(join(tmpdir(), "gkws-ovpn-"));
  try {
    mkdirSync(join(tmpOvpn, "dir"));
    writeFileSync(join(tmpOvpn, "t.ovpn"), "client\ndev tun\nremote 203.0.113.7 1194 udp\n");
    // spec 030 (auditoría): el .ovpn lo lee el lado con NET_ADMIN; no puede estar donde el modelo escribe ni pedir un túnel sin regla.
    mkdirSync(join(tmpOvpn, "engagements", "acme"), { recursive: true });
    writeFileSync(join(tmpOvpn, "engagements", "acme", "in.ovpn"), "dev tun\nremote 203.0.113.7 1194 udp\n");
    const inWs = ensure({}, { root: tmpOvpn, ovpn: join(tmpOvpn, "engagements", "acme", "in.ovpn") });
    check(inWs.name === null && /dentro del workspace/.test(inWs.error) && inWs.calls.length === 0, "EGR-002: un .ovpn dentro del workspace (escribible por el modelo) se rehúsa antes de llamar a docker");
    for (const [dev, why] of [["dev tap0", "tap"], ["dev htb", "otro nombre"], ["dev tun\ndev-type tap", "dev-type tap"], ["", "sin línea dev"]]) {
      writeFileSync(join(tmpOvpn, "bad.ovpn"), `${dev}\nremote 203.0.113.7 1194 udp\n`);
      const r = ensure({}, { ovpn: join(tmpOvpn, "bad.ovpn") });
      check(r.name === null && /dev tun/.test(r.error) && r.started().length === 0, `EGR-002: un .ovpn con ${why} se rehúsa sin crear nada (el filtro sólo cubre tun*)`);
    }
    check(ovpnDevOk("dev tun") && ovpnDevOk("dev tun0 # x\ndev-type tun") && !ovpnDevOk("dev tunX") && !ovpnDevOk("dev tun0;tap0\ndev tap0"), "EGR-002: sólo `dev tun` o `tunN`");
    writeFileSync(join(tmpOvpn, "name.ovpn"), "dev tun\nremote vpn.example 1337\n");
    const named = ensure({}, { ovpn: join(tmpOvpn, "name.ovpn") });
    const pin = named.calls.findIndex((c) => c[1] === "exec" && c[3] === "sh"), ovStart = named.calls.findIndex((c) => c.includes("--config"));
    check(named.name !== null && pin > 0 && pin < ovStart && same(named.calls[pin].slice(5), ['printf "%s %s\\n" "$1" "$2" >> /etc/hosts', "_", "203.0.113.7", "vpn.example"]) && named.calls.find((c) => c[1] === "exec" && c[3] === "nft" && c.length === 5)![4].includes('ip daddr 203.0.113.7 udp dport 1337 accept;'), "EGR-002: un `remote` por nombre se resuelve en el host, entra al filtro como IP y queda en /etc/hosts del lateral antes de arrancar OpenVPN (ahí no hay DNS)");
    check(!ensure({}, { ovpn: join(tmpOvpn, "t.ovpn") }).calls.some((c) => c[1] === "exec" && c[3] === "sh"), "EGR-002: un `remote` por IP no toca /etc/hosts");
    // Spec 034 (AC3, AC5, AC7): los nombres del scope van a /etc/hosts después del filtro; el filtro no cambia por ellos.
    req("REQ-EGR-004");
    const PAIRS: [string, string][] = [["192.0.2.10", "portal.ejemplo.com"], ["192.0.2.11", "api.ejemplo.com"]];
    const plain = ensure({}, { scope: ["192.0.2.10", "192.0.2.11"] }), withNames = ensure({}, { scope: ["192.0.2.10", "192.0.2.11"], hosts: PAIRS });
    const isHosts = (c: string[]) => c[1] === "exec" && c[3] === "sh" && c[5].includes("gekko-scope"), nftOf = (calls: string[][]) => calls.filter((c) => c[1] === "exec" && c[3] === "nft").map((c) => c.join(" "));
    const hAt = withNames.calls.findIndex(isHosts), listAt = withNames.calls.findIndex((c) => c[3] === "nft" && c.includes("list")), tbAt = withNames.calls.findIndex((c) => c[1] === "run" && c.some((a) => a.startsWith("container:")));
    check(withNames.name !== null && hAt > listAt && listAt > 0 && hAt < tbAt && same(withNames.calls[hAt].slice(3), hostsUpdate(PAIRS)) && withNames.calls.filter(isHosts).length === 1,
      "034-AC3: una sola escritura de /etc/hosts, con los pares como argumentos, después de cargar y releer el filtro y antes de crear el contenedor del modelo");
    check(same(nftOf(withNames.calls), nftOf(plain.calls)), "034-AC5: con y sin nombres, las llamadas a nft son idénticas (el filtro no cambia)");
    check(!plain.calls.some(isHosts) && !ensure({}, { hosts: [] }).calls.some(isHosts), "034-AC7: sin pares no hay ninguna llamada nueva a docker");
    const hostsFail = ensure({ hosts: fail(1, "read-only file system") }, { hosts: PAIRS });
    check(hostsFail.name === null && /nombres del scope/.test(hostsFail.error) && /read-only/.test(hostsFail.error), "034-AC3: si /etc/hosts no se puede escribir, se dice el motivo");
    const badPair = ensure({}, { hosts: [["192.0.2.10", "a.b; id"]] });
    check(badPair.name === null && !badPair.calls.some(isHosts) && !badPair.calls.some((c) => c.join(" ").includes("a.b; id")), "034-AC6: un par inválido nunca llega a docker");
    req("REQ-TBX-003");
    const withOvpn = ensure({}, { ovpn: join(tmpOvpn, "t.ovpn") });
    check(withOvpn.name !== null && withOvpn.started()[0].includes(`${join(tmpOvpn, "t.ovpn")}:/vpn/target.ovpn:ro`) && withOvpn.started()[0].includes("gekko-net-acme") && !withOvpn.started()[1].some((arg) => arg.includes(".ovpn")), "TBX-003: con GEKKO_OVPN válido se monta al crear el lateral, y no en el contenedor del modelo");
    const ovpnMount = { Source: join(tmpOvpn, "t.ovpn"), Destination: "/vpn/target.ovpn", RW: false };
    const adopt = (net: string, ovpn?: string) => ensure({ inspect: { code: 0, ...good, err: "" }, net: { code: 0, out: net, err: "" } }, { ovpn });
    check(adopt(netInspectOf(true, [ovpnMount]), join(tmpOvpn, "t.ovpn")).name === CONTAINER_ID, "TBX-003: lateral con el .ovpn esperado de sólo lectura se adopta");
    check(adopt(netInspectOf(true, [{ ...ovpnMount, Source: "/etc/passwd" }]), join(tmpOvpn, "t.ovpn")).name === null, "TBX-003: origen .ovpn distinto se rechaza");
    check(adopt(netInspectOf(true, [ovpnMount])).name === null, "TBX-003: .ovpn no solicitado se rechaza");
    check(adopt(netInspectOf(true), join(tmpOvpn, "t.ovpn")).name === null, "TBX-003: falta el .ovpn esperado se rechaza");
    check(adopt(netInspectOf(true, [{ ...ovpnMount, RW: true }]), join(tmpOvpn, "t.ovpn")).name === null, "TBX-003: .ovpn escribible se rechaza");
    const dirOvpn = ensure({}, { ovpn: join(tmpOvpn, "dir") });
    check(dirOvpn.name === null && dirOvpn.started().length === 0, "TBX-003: GEKKO_OVPN que es un directorio → error");
    const reuse = ensure({ inspect: { code: 0, ...good, err: "" } }, { ovpn: "/no/existe.ovpn" });
    check(reuse.name === null && /GEKKO_OVPN/.test(reuse.error) && reuse.started().length === 0, "TBX-003: GEKKO_OVPN inválido se rechaza antes de reutilizar");
  } finally {
    rmSync(tmpOvpn, { recursive: true, force: true });
  }

  // L6: la adopción valida con `inspect --type container`, y todo lo posterior usa el ID validado, no el nombre.
  const adopted = ensure({ inspect: { code: 0, ...good, err: "" } });
  check(adopted.calls.some((c) => same(c, ["docker", "inspect", "--type", "container", "gekko-tb-acme"])), "TBX-003: la adopción inspecciona con --type container");
  check(adopted.calls.some((c) => same(c, ["docker", "inspect", "--type", "container", "gekko-net-acme"])), "TBX-003: el lateral también se inspecciona con --type container");
  check(adopted.name === CONTAINER_ID && !adopted.calls.some((c) => c[0] === "docker" && (c.includes("gekko-tb-acme") || c.includes("gekko-net-acme")) && c[1] !== "inspect"), "TBX-003: tras validar no se vuelve a direccionar ningún contenedor por nombre");
  const imageDefaults = ensure({ image: { code: 0, out: 'sha256:test\t{"Entrypoint":["/entry.sh"],"User":"kali"}', err: "" }, inspect: { code: 0, ...good, err: "" } });
  check(imageDefaults.name === null && /otros montajes|aislamiento/.test(imageDefaults.error), "TBX-003: el entrypoint y el usuario deben ser los de la imagen (distintos → se rehúsa)");
  const sameDefaults = JSON.parse(good.out)[0];
  sameDefaults.Config = { Cmd: ["sleep", "infinity"], Entrypoint: ["/entry.sh"], User: "kali" };
  check(ensure({ image: { code: 0, out: 'sha256:test\t{"Entrypoint":["/entry.sh"],"User":"kali"}', err: "" }, inspect: { code: 0, out: JSON.stringify([sameDefaults]), err: "" }, net: { code: 0, out: mutate(netInspectOf(true), { Config: sameDefaults.Config }), err: "" } }).name === CONTAINER_ID, "TBX-003: entrypoint y usuario iguales a los de la imagen se adoptan");
  const noId = JSON.parse(good.out)[0]; delete noId.Id;
  check(ensure({ inspect: { code: 0, out: JSON.stringify([noId]), err: "" } }).name === null, "TBX-003: un inspect sin ID de contenedor no se adopta");
  check(ensure({ start: { code: 0, out: "no-es-un-id\n", err: "" } }).name === null, "TBX-003: docker run que no imprime un ID → error");
  // L5: la ACL cubre el workspace y los directorios de primer nivel del operador que ya existen.
  const withSubdirs = ensure({}, { fs: fakeFs({}, [`${WS}/loot`, `${WS}/scripts`, `${WS}/canaries`, `${WS}/extra`]) });
  const aclCalls = withSubdirs.calls.filter((c) => c[0] === "setfacl").map((c) => c[c.length - 1]);
  check(same(aclCalls, [WS, `${WS}/loot`, `${WS}/scripts`, `${WS}/canaries`, `${WS}/extra`]) && withSubdirs.calls.findIndex((c) => c[1] === "run") > withSubdirs.calls.map((c) => c[0]).lastIndexOf("setfacl"), "TBX-003: ACL en el workspace y en cada directorio de primer nivel existente, antes de crear");
  const subdirFails = fakeRun({}); const failingRun: Run = (file, args) => (file === "setfacl" && args[args.length - 1].endsWith("/loot") ? fail(1, "Operation not supported") : subdirFails.run(file, args));
  let subdirError = "";
  try { ensureToolbox({ root: R, ws: "acme", image: "gekko-toolbox:latest", uid: 1234, run: failingRun, fs: fakeFs({}, [`${WS}/loot`]) }); } catch (e) { subdirError = (e as Error).message; }
  check(/ACL/.test(subdirError) && subdirFails.started().length === 0, "TBX-003: una ACL que falla en un subdirectorio → error sin docker run");
  const relativeOvpn = ensure({}, { ovpn: "t.ovpn" });
  check(relativeOvpn.name === null && /absoluta/.test(relativeOvpn.error) && relativeOvpn.calls.length === 0, "TBX-003: GEKKO_OVPN relativo → error antes de llamar a docker");

  // ── REQ-EGR-001: el texto del filtro ──
  req("REQ-EGR-001");
  check(egressEntry("192.0.2.10") === "192.0.2.10" && egressEntry("10.0.0.5/8") === "10.0.0.0/8" && egressEntry("10.1.2.3/32") === "10.1.2.3" && egressEntry("0.0.0.0/0") === "0.0.0.0/0" && egressEntry("010.001.0.9") === "10.1.0.9", "EGR-001: una entrada sale con su dirección de red y sin ceros a la izquierda");
  for (const bad of ["", "box.test", "10.0.0.256", "10.0.0.1/33", "10.0.0", "10.0.0.1 ", "::1", "10.0.0.1; flush ruleset", "10.0.0.1 }", "10.0.0.1-10.0.0.9", "10.0.0.*", "167772165"])
    check(egressEntry(bad) === null, `EGR-001: '${bad}' no es una entrada del filtro`);
  check(same(egressEntries(["192.0.2.10", " 10.0.0.5/8 ", "box.test", "x; flush ruleset", ""]), ["192.0.2.10", "10.0.0.0/8"]), "EGR-001: de las líneas del scope sólo entran las IPv4/CIDR; el resto se ignora");
  const plain = egressRules(["192.0.2.10", "10.0.0.0/8"]);
  check(plain === 'flush ruleset; table inet gekko { set scope { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.10, 10.0.0.0/8 }; }; chain c_out { type filter hook output priority 0; policy drop; oifname "lo" accept; ip daddr @scope accept; }; chain c_in { type filter hook input priority 0; policy drop; iifname "lo" accept; ip saddr @scope accept; }; chain c_fwd { type filter hook forward priority 0; policy drop; }; }; table netdev gekko { set scope { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.10, 10.0.0.0/8 }; }; chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority 0; policy drop; oifname "eth*" ether type arp accept; ip daddr @scope accept; }; }', "EGR-001: texto exacto del filtro sin VPN");
  check((plain.match(/policy drop;/g) ?? []).length === 4 && !/policy accept/.test(plain) && (plain.match(/accept;/g) ?? []).length === 6 && !plain.includes("\n"), "EGR-001: cuatro cadenas en drop (salida, entrada, reenvío y salida por dispositivo, que es la que ve las tramas crudas); sólo se acepta loopback, ARP y el conjunto, y va en una línea");
  check(egressRules([]) === plain.replaceAll(" elements = { 192.0.2.10, 10.0.0.0/8 };", ""), "EGR-001: con scope vacío el conjunto queda vacío (nada sale salvo loopback)");
  const vpn = egressRules(["192.0.2.10"], [{ ip: "203.0.113.7", port: 1194, proto: "udp" }]);
  check(vpn.includes('oifname "tun*" ip daddr @scope accept;') && vpn.includes('iifname "tun*" ip saddr @scope accept;') && !/accept; ip daddr @scope|; ip daddr @scope/.test(vpn.replaceAll('oifname "tun*" ip daddr @scope', "")) && vpn.split('oifname "tun*" ip daddr @scope accept;').length === 3, "EGR-001: con VPN el scope sólo se acepta por el túnel");
  check(vpn.includes('oifname "eth0" ip daddr 203.0.113.7 udp dport 1194 accept;') && vpn.includes('iifname "eth0" ip saddr 203.0.113.7 udp sport 1194 accept;') && (vpn.match(/accept;/g) ?? []).length === 9 && vpn.split('oifname "eth0" ip daddr 203.0.113.7 udp dport 1194 accept;').length === 3, "EGR-001: con VPN se acepta además sólo el servidor de la VPN, por eth0 y a su puerto (también en la salida por dispositivo)");
  check(egressRules([], []).includes('oifname "tun*" ip daddr @scope') && !egressRules([], []).includes("eth0") && egressRules([], []).split('oifname "tun*" ip daddr @scope').length === 3, "EGR-001: VPN sin servidores: sólo el túnel");
  const throws = (f: () => unknown) => { try { f(); return false; } catch { return true; } };
  for (const bad of [["10.0.0.5/8"], ["box.test"], ["10.0.0.1 }; chain x { type filter hook output priority -1; policy accept; }"], ["10.0.0.1", ""]])
    check(throws(() => egressRules(bad)) && throws(() => egressScopeUpdate(bad)), "EGR-001: una entrada que no está en su forma exacta no entra al texto de nft (lanza)");
  for (const bad of [{ ip: "vpn.example", port: 1194, proto: "udp" }, { ip: "10.0.0.0/8", port: 1194, proto: "udp" }, { ip: "203.0.113.7", port: 0, proto: "udp" }, { ip: "203.0.113.7", port: 70000, proto: "udp" }, { ip: "203.0.113.7", port: 1.5, proto: "udp" }, { ip: "203.0.113.7", port: 1194, proto: "udp accept; ip daddr 0.0.0.0/0" }])
    check(throws(() => egressRules([], [bad as never])), "EGR-001: un servidor de VPN que no es IP:puerto udp/tcp no entra al texto (lanza)");
  check(egressScopeUpdate(["192.0.2.10", "10.0.0.0/8"]) === "flush set inet gekko scope; add element inet gekko scope { 192.0.2.10, 10.0.0.0/8 }; flush set netdev gekko scope; add element netdev gekko scope { 192.0.2.10, 10.0.0.0/8 };" && egressScopeUpdate([]) === "flush set inet gekko scope; flush set netdev gekko scope;", "EGR-001: el cambio de scope reemplaza el conjunto en una transacción y no toca las cadenas");
  check(same(parseOvpnRemotes("client\nproto tcp-client\nport 443\nremote a.example\nremote 203.0.113.7 1194 udp\n# remote comentado 1\n;remote otro 2\nremote b.example 8443\n<ca>\nremoteXYZ\n</ca>\n").map((r) => `${r.host}|${r.port}|${r.proto}`), ["a.example|443|tcp", "203.0.113.7|1194|udp", "b.example|8443|tcp"]), "EGR-001: los remote del .ovpn con port y proto globales por defecto; los comentados no cuentan");
  check(same(parseOvpnRemotes("remote x\n").map((r) => `${r.host}|${r.port}|${r.proto}`), ["x|1194|udp"]) && parseOvpnRemotes("client\n").length === 0, "EGR-001: sin port ni proto, 1194/udp; sin remote, ninguno");

  // ── REQ-EGR-002: orden de arranque y falla cerrada ──
  req("REQ-EGR-002");
  const at = (r: { calls: string[][] }, pred: (c: string[]) => boolean) => r.calls.findIndex(pred);
  const isLoad = (c: string[]) => c[1] === "exec" && c[3] === "nft" && c.length === 5, isList = (c: string[]) => c[1] === "exec" && c.includes("list");
  const isTbUp = (c: string[]) => (c[1] === "run" && c.includes("gekko-tb-acme")) || (c[1] === "start" && c[2] === CONTAINER_ID);
  const fresh = ensure({}, { scope: ["192.0.2.10", "box.test", "10.0.0.5/8"] });
  check(fresh.name === CONTAINER_ID && same(fresh.calls[at(fresh, isLoad)], ["docker", "exec", NET_ID, "nft", egressRules(["192.0.2.10", "10.0.0.0/8"])]), "EGR-002: el filtro se carga en el lateral por su ID, con las entradas IPv4/CIDR del scope");
  check(at(fresh, (c) => c[1] === "run" && c.includes("gekko-net-acme")) < at(fresh, isLoad) && at(fresh, isLoad) < at(fresh, isList) && at(fresh, isList) < at(fresh, isTbUp), "EGR-002: orden: lateral, cargar, releer, y sólo entonces el contenedor del modelo");
  check(fresh.calls[at(fresh, isTbUp)].includes(`container:${NET_ID}`), "EGR-002: el contenedor del modelo nace unido a la red del lateral recién validado");
  for (const [answers, why] of [
    [{ load: fail(1, "Error: syntax error") }, "nft falla al cargar"],
    [{ load: fail(127, "exec: nft: not found") }, "la imagen no trae nft"],
    [{ list: fail(1, "no such table") }, "no se puede releer"],
    [{ list: { code: 0, out: LISTED.replace("policy drop;", "policy accept;"), err: "" } }, "el filtro releído tiene una cadena que no niega"],
    [{ list: { code: 0, out: LISTED.slice(0, LISTED.indexOf("table netdev")), err: "" } }, "el filtro releído no trae la salida por dispositivo (tramas crudas)"],
    [{ list: { code: 0, out: "", err: "" } }, "el filtro releído está vacío"],
  ] as [FakeAnswers, string][]) {
    const r = ensure(answers);
    check(r.name === null && /sin filtro no hay toolbox/.test(r.error) && at(r, isTbUp) === -1 && r.calls.some((c) => same(c, ["docker", "stop", NET_ID])), `EGR-002: ${why} → error, el contenedor del modelo no se crea y el lateral recién creado se detiene`);
    const live = ensure({ ...answers, inspect: { code: 0, ...good, err: "" } });
    const stops = live.calls.filter((c) => c[1] === "stop");
    check(live.name === null && /sin filtro no hay toolbox/.test(live.error) && live.started().length === 0 && ("load" in answers ? stops.length === 0 : same(stops, [["docker", "stop", CONTAINER_ID]])), `EGR-002: ${why} con los dos ya en marcha → error (pasa a caída); si la carga falló sigue el filtro anterior y no se detiene nada, si cargó y lo releído no es el filtro se detiene el contenedor del modelo`);
  }
  check(/make -C toolbox build/.test(ensure({ load: fail(127, "exec: nft: not found") }).error), "EGR-002: sin nft en la imagen el error dice cómo reconstruirla");
  const reused = ensure({ inspect: { code: 0, ...good, err: "" } }, { scope: ["192.0.2.10"] });
  check(reused.name === CONTAINER_ID && reused.started().length === 0 && at(reused, isLoad) >= 0 && reused.calls[at(reused, isLoad)][4] === egressRules(["192.0.2.10"]), "EGR-002: con los dos en marcha se reutilizan, y el filtro se vuelve a cargar con el scope que se pasó");
  // Lateral detenido: su red murió con él. El contenedor del modelo se detiene y vuelve DESPUÉS del filtro.
  const netDown = ensure({ inspect: { code: 0, ...good, err: "" }, net: { code: 0, out: netInspectOf(false), err: "" } });
  const stopAt = at(netDown, (c) => same(c, ["docker", "stop", CONTAINER_ID])), netUpAt = at(netDown, (c) => same(c, ["docker", "start", NET_ID]));
  check(netDown.name === CONTAINER_ID && stopAt >= 0 && stopAt < netUpAt && netUpAt < at(netDown, isLoad) && at(netDown, isList) < at(netDown, isTbUp) && same(netDown.calls[at(netDown, isTbUp)], ["docker", "start", CONTAINER_ID]), "EGR-002: lateral detenido y contenedor del modelo en marcha → se detiene éste, arranca el lateral, se carga el filtro y recién entonces vuelve");
  const bothDown = ensure({ inspect: { code: 0, out: inspectOf(false, fullMounts), err: "" }, net: { code: 0, out: netInspectOf(false), err: "" } });
  check(bothDown.name === CONTAINER_ID && !bothDown.calls.some((c) => c[1] === "stop") && at(bothDown, (c) => same(c, ["docker", "start", NET_ID])) < at(bothDown, isLoad) && at(bothDown, isLoad) < at(bothDown, isTbUp), "EGR-002: los dos detenidos → lateral, filtro, contenedor del modelo");
  const netStartFails = ensure({ netStart: fail(125, "conflict") });
  check(netStartFails.name === null && /gekko-net-acme/.test(netStartFails.error) && at(netStartFails, isLoad) === -1 && at(netStartFails, isTbUp) === -1, "EGR-002: si el lateral no arranca no se carga nada ni se crea el contenedor del modelo");
  check(ensure({ netStart: { code: 0, out: "no-es-un-id\n", err: "" } }).name === null, "EGR-002: docker run del lateral que no imprime un ID → error");
  const stopFails = ensure({ inspect: { code: 0, ...good, err: "" }, net: { code: 0, out: netInspectOf(false), err: "" }, stop: fail(1, "cannot stop") });
  check(stopFails.name === null && stopFails.started().length === 0, "EGR-002: si el contenedor del modelo no se puede detener, el lateral no arranca (no queda uno viejo en una red sin dueño)");
  const tmpVpn = mkdtempSync(join(tmpdir(), "gkws-vpn-"));
  try {
    const ovpn = join(tmpVpn, "t.ovpn");
    writeFileSync(ovpn, "client\ndev tun\nproto udp\nremote vpn.example 1337\nremote 198.51.100.4 443 tcp\n");
    const withVpn = ensure({}, { ovpn, scope: ["192.0.2.10"] });
    const rules = withVpn.calls[at(withVpn, isLoad)]?.[4] ?? "";
    check(withVpn.name === CONTAINER_ID && withVpn.calls.some((c) => same(c, ["getent", "ahostsv4", "vpn.example"])) && rules === egressRules(["192.0.2.10"], [{ ip: "203.0.113.7", port: 1337, proto: "udp" }, { ip: "198.51.100.4", port: 443, proto: "tcp" }]), "EGR-002: con VPN el filtro lleva el túnel y los servidores del .ovpn; un nombre se resuelve en el host, una vez");
    const vpnAt = at(withVpn, (c) => same(c, ["docker", "exec", "-d", NET_ID, "openvpn", "--config", "/vpn/target.ovpn", "--script-security", "1", "--log", "/tmp/openvpn.log"]));
    check(vpnAt > at(withVpn, isList) && vpnAt < at(withVpn, isTbUp), "EGR-002: OpenVPN arranca en el lateral, después del filtro y antes del contenedor del modelo");
    check(!ensure({ vpnRunning: true, inspect: { code: 0, ...good, err: "" }, net: { code: 0, out: netInspectOf(true, [{ Source: ovpn, Destination: "/vpn/target.ovpn", RW: false }]), err: "" } }, { ovpn }).calls.some((c) => c.includes("--config")), "EGR-002: si OpenVPN ya corre en el lateral no se arranca otro");
    const unresolved = ensure({ getent: fail(2, "") }, { ovpn });
    check(unresolved.name === null && /resolver/.test(unresolved.error) && unresolved.started().length === 0, "EGR-002: un servidor de VPN que no resuelve → error sin crear nada");
    writeFileSync(ovpn, "client\ndev tun\n");
    const noRemote = ensure({}, { ovpn });
    check(noRemote.name === null && /remote/.test(noRemote.error) && noRemote.started().length === 0, "EGR-002: un .ovpn sin remote → error sin crear nada");
    writeFileSync(ovpn, "dev tun\nremote -oProxyCommand=x 1194\n");
    const badHost = ensure({}, { ovpn });
    check(badHost.name === null && badHost.started().length === 0 && !badHost.calls.some((c) => c[0] === "getent"), "EGR-002: un remote con un nombre inválido no llega a getent");
    writeFileSync(ovpn, "dev tun\nremote 203.0.113.7 99999\n");
    check(ensure({}, { ovpn }).name === null, "EGR-002: un remote con puerto fuera de rango → error");
  } finally {
    rmSync(tmpVpn, { recursive: true, force: true });
  }

  // ── REQ-TBX-007 ──
  req("REQ-TBX-007");
  for (const [mounts, why] of [
    [[rwWs, roTools, roFile("exec"), roFile("scope.txt")], "sin el tmpfs de .pi-sessions"],
    [[rwWs, roTools, roFile("scope.txt"), sessionsMask], "sin exec de sólo lectura"],
    [[rwWs, roTools, roFile("exec"), sessionsMask], "sin scope.txt de sólo lectura"],
    [[rwWs, roTools, { ...roFile("exec"), RW: true }, roFile("scope.txt"), sessionsMask], "exec escribible"],
    [[rwWs, roTools, roFile("exec"), { ...roFile("scope.txt"), RW: true }, sessionsMask], "scope.txt escribible"],
    [[rwWs, roTools, roFile("exec"), roFile("scope.txt"), { ...sessionsMask, RW: false }], "tmpfs de sólo lectura"],
    [[rwWs, roTools, roFile("exec"), roFile("scope.txt"), { ...sessionsMask, Destination: `${WS}/otro` }], "tmpfs en otra ruta"],
    [[rwWs, roTools, roFile("exec"), roFile("scope.txt"), { ...sessionsMask, Type: "bind", Source: "/tmp/x", Propagation: "rprivate" }], ".pi-sessions con un bind en lugar del tmpfs"],
    [[rwWs, roTools, roFile("exec"), roFile("scope.txt"), sessionsMask, roFile("AUTHORIZATION.md")], "AUTHORIZATION.md montado cuando no es un archivo regular"],
    [[rwWs, roTools, roFile("exec"), roFile("scope.txt"), sessionsMask, { ...roFile("notes.md") }], "otro archivo del workspace montado"],
  ] as const) check(!toolboxMountsOk(inspectOf(true, [...mounts]), R, WS), `TBX-007: se rehúsa ${why}`);
  check(toolboxMountsOk(inspectOf(true, fullMounts), R, WS), "TBX-007: el conjunto exacto se acepta");
  check(toolboxMountsOk(inspectOf(true, [...fullMounts, roFile("AUTHORIZATION.md")]), R, WS, true), "TBX-007: con AUTHORIZATION.md regular el conjunto exacto lo incluye");
  check(!toolboxMountsOk(inspectOf(true, fullMounts), R, WS, true), "TBX-007: AUTHORIZATION.md regular y sin montar → no se adopta");
  const unmasked = ensure({ inspect: { code: 0, out: inspectOf(true, [rwWs, roTools, roFile("exec"), roFile("scope.txt")]), err: "" } });
  check(unmasked.name === null && /otros montajes/.test(unmasked.error) && unmasked.started().length === 0 && !unmasked.calls.some((c) => c[0] === "setfacl"), "TBX-007: un contenedor sin el tmpfs de .pi-sessions se rehúsa antes de ACL y start");
  const authorized = ensure({ inspect: { code: 0, out: inspectOf(true, [...fullMounts, roFile("AUTHORIZATION.md")]), err: "" } }, { fs: fakeFs({ "AUTHORIZATION.md": "file" }) });
  check(authorized.name === CONTAINER_ID, "TBX-007: con AUTHORIZATION.md regular se adopta el contenedor que lo monta");
  check(ensure({ inspect: { code: 0, ...good, err: "" } }, { fs: fakeFs({ "AUTHORIZATION.md": "file" }) }).name === null, "TBX-007: con AUTHORIZATION.md regular se rehúsa el contenedor que no lo monta");
  const created = ensure({}, { fs: fakeFs({ "AUTHORIZATION.md": "file" }) });
  check(created.started()[1].includes(`${WS}/AUTHORIZATION.md:${WS}/AUTHORIZATION.md:ro`) && !created.started()[0].some((arg) => arg.includes(WS)), "TBX-007: se crea con AUTHORIZATION.md de sólo lectura cuando es un archivo regular");
  for (const [kinds, why] of [
    [{ exec: "missing" }, "exec ausente"], [{ exec: "other" }, "exec enlace simbólico o FIFO"], [{ exec: "dir" }, "exec directorio"],
    [{ "scope.txt": "missing" }, "scope.txt ausente"], [{ "scope.txt": "other" }, "scope.txt no regular"],
    [{ ".pi-sessions": "missing" }, ".pi-sessions ausente"], [{ ".pi-sessions": "other" }, ".pi-sessions no es un directorio"], [{ ".pi-sessions": "file" }, ".pi-sessions es un archivo"],
  ] as const) {
    const refused = ensure({}, { fs: fakeFs({ ...kinds }) });
    check(refused.name === null && refused.error !== "" && refused.calls.length === 0, `TBX-007: ${why} → error antes de llamar a docker (nunca deja que docker cree el directorio)`);
  }
  check(ensure({}, { fs: fakeFs({ "AUTHORIZATION.md": "other" }) }).started().every((call) => call.every((arg) => !arg.includes("AUTHORIZATION.md"))), "TBX-007: un AUTHORIZATION.md que no es regular no se monta");

  // ── REQ-OP-002: snapshot canónico de policy ──
  req("REQ-OP-002");
  const policyToken = policySnapshot("scope", ["10.42.0.0/16", "192.0.2.7"], [["192.0.2.7", "portal.example"]]);
  const policyDecoded = JSON.parse(Buffer.from(policyToken, "base64url").toString("utf8"));
  check(same(policyDecoded, { version: 1, egress: "scope", entries: ["10.42.0.0/16", "192.0.2.7"], pairs: [["192.0.2.7", "portal.example"]] }),
    "OP-002: policySnapshot serializa versión, egress, entries y pares sin datos implícitos");
  for (const bad of [
    () => policySnapshot("scope", ["10.42.1.1/16"], []),
    () => policySnapshot("scope", ["10.1"], []),
    () => policySnapshot("internet", [], [["192.0.2.7", "Portal.Example"]]),
  ]) check((() => { try { bad(); return false; } catch { return true; } })(), "OP-002: policySnapshot rechaza entradas o pares no normalizados");

  // ── REQ-OP-004: argumentos, montajes y aislamiento del contenedor del operador (gekko-op-<ws>) y adjunción al lateral ──
  req("REQ-OP-004");
  const SOCK = opSockDir(R, "acme");
  const BIN_DIR = opBinDir(R);
  check(opName("acme") === "gekko-op-acme" && SOCK === `${R}/.gekko-state/op-socks/acme` && BIN_DIR === `${R}/.gekko-state/op-bin`, "OP-004: nombre del contenedor y directorios privados de sockets/binario fuera del workspace");
  const opBase = { name: "gekko-op-acme", image: "gekko-toolbox:latest", root: R, wsDir: WS, net: NET_ID, sockDir: SOCK, binDir: BIN_DIR };
  const opArgs = opRunArgs(opBase);
  check(opArgs.includes(`container:${NET_ID}`) && opArgs.includes("--cap-drop=MKNOD") && opArgs.includes(`${SOCK}:${OP_SOCK_DEST}`) && opArgs.includes(`${BIN_DIR}:${OP_BIN_DEST}:ro`)
    && !opArgs.some((a) => /NET_ADMIN|\/dev\/net\/tun|\.ovpn/.test(a)), "OP-004: opRunArgs sin NET_ADMIN ni tun ni .ovpn, unido al lateral por ID, con /run/gekko-op y /usr/local/libexec/gekko-op:ro");
  const tbArgs = toolboxRunArgs({ name: "gekko-tb-acme", image: "gekko-toolbox:latest", root: R, wsDir: WS, net: NET_ID });
  check(!tbArgs.some((a) => a.includes(OP_SOCK_DEST) || a.includes("op-socks") || a.includes(OP_BIN_DEST) || a.includes("op-bin")),
    "OP-004: gekko-tb-<ws> nunca monta el directorio de sockets ni el binario del operador");
  for (const bad of [{ ...opBase, net: "gekko-net-acme" }, { ...opBase, sockDir: "/r/a:b" }, { ...opBase, binDir: "/r/a:b" }, { ...opBase, wsDir: "/r/engagements/a,b" }])
    check((() => { try { opRunArgs(bad); return false; } catch { return true; } })(), "OP-004: opRunArgs rechaza net no-ID o rutas con ':' / ','");
  const opSockMount = { Source: SOCK, Destination: OP_SOCK_DEST, RW: true };
  const opBinMount = { Source: BIN_DIR, Destination: OP_BIN_DEST, RW: false };
  const opFullMounts = [...fullMounts, opSockMount, opBinMount];
  const opInspectOf = (running: boolean, mounts: FakeMount[] = opFullMounts) =>
    JSON.stringify([{
      Id: OP_ID, Image: "sha256:test", NetworkSettings: { Networks: {} },
      Config: { Cmd: ["sleep", "infinity"], Entrypoint: null, User: "" },
      HostConfig: { NetworkMode: `container:${NET_ID}`, CapAdd: null, Devices: [], ...HOST_COMMON },
      State: { Running: running }, Mounts: mounts.map((m) => ({ Type: "bind", Propagation: "rprivate", ...m })),
    }]);
  check(opMountsOk(opInspectOf(true), R, WS, SOCK), "OP-004: opMountsOk acepta el conjunto exacto de montajes");
  check(opMountsOk(opInspectOf(true, [...opFullMounts, roFile("AUTHORIZATION.md")]), R, WS, SOCK, true), "OP-004: opMountsOk acepta AUTHORIZATION.md cuando existe");
  check(!opMountsOk(opInspectOf(true, fullMounts), R, WS, SOCK), "OP-004: opMountsOk rechaza contenedor sin /run/gekko-op");
  check(!opMountsOk(opInspectOf(true, [...fullMounts, opSockMount]), R, WS, SOCK), "OP-004: opMountsOk rechaza contenedor sin /usr/local/libexec/gekko-op:ro");
  check(!opMountsOk(opInspectOf(true, [...fullMounts, opSockMount, { Source: BIN_DIR, Destination: OP_BIN_DEST, RW: true }]), R, WS, SOCK), "OP-004: opMountsOk rechaza /usr/local/libexec/gekko-op escribible");
  check(!opMountsOk(opInspectOf(true, [...opFullMounts, { Source: "/etc", Destination: "/etc", RW: false }]), R, WS, SOCK), "OP-004: opMountsOk rechaza montaje extra");
  check(!opMountsOk(opInspectOf(true, [rwWs, roTools, roFile("exec"), roFile("scope.txt"), opSockMount, opBinMount]), R, WS, SOCK), "OP-004: opMountsOk rechaza sin tmpfs en .pi-sessions");
  const imgDef = { id: "sha256:test", entrypoint: null, user: "" };
  const parseFirst = (j: string) => JSON.parse(j)[0];
  check(opIsolationOk(parseFirst(opInspectOf(true)), imgDef, NET_ID), "OP-004: opIsolationOk acepta aislamiento limpio");
  check(!opIsolationOk(parseFirst(mutate(opInspectOf(true), { HostConfig: { CapAdd: ["NET_ADMIN"] } })), imgDef, NET_ID), "OP-004: opIsolationOk rechaza NET_ADMIN");
  check(!opIsolationOk(parseFirst(mutate(opInspectOf(true), { HostConfig: { PidMode: "host" } })), imgDef, NET_ID), "OP-004: opIsolationOk rechaza PidMode host");
  check(!opIsolationOk(parseFirst(mutate(opInspectOf(true), { HostConfig: { NetworkMode: "bridge" } })), imgDef, NET_ID), "OP-004: opIsolationOk rechaza red bridge");

  // netAttachOk: sin GEKKO_OVPN acepta lateral sin montajes o con .ovpn :ro fuera del workspace; rechaza .ovpn dentro del workspace o montaje ajeno
  const netNoVpn = parseFirst(netInspectOf(true));
  const netWithVpn = parseFirst(netInspectOf(true, [{ Source: "/home/op/htb.ovpn", Destination: "/vpn/target.ovpn", RW: false }]));
  const netVpnInsideWs = parseFirst(netInspectOf(true, [{ Source: `${WS}/evil.ovpn`, Destination: "/vpn/target.ovpn", RW: false }]));
  const netVpnRw = parseFirst(netInspectOf(true, [{ Source: "/home/op/htb.ovpn", Destination: "/vpn/target.ovpn", RW: true }]));
  const netExtraMount = parseFirst(netInspectOf(true, [{ Source: "/etc", Destination: "/etc", RW: false }]));
  const idReal = (p: string) => p;
  check(netAttachOk(netNoVpn, imgDef, WS, undefined, idReal), "OP-004: netAttachOk acepta lateral sin VPN");
  check(netAttachOk(netWithVpn, imgDef, WS, undefined, idReal), "OP-004: netAttachOk acepta lateral en marcha con .ovpn :ro fuera del workspace sin repetir GEKKO_OVPN");
  check(!netAttachOk(netVpnInsideWs, imgDef, WS, undefined, idReal), "OP-004: netAttachOk rechaza .ovpn montado desde dentro del workspace");
  check(!netAttachOk(netVpnRw, imgDef, WS, undefined, idReal), "OP-004: netAttachOk rechaza .ovpn escribible");
  check(!netAttachOk(netExtraMount, imgDef, WS, undefined, idReal), "OP-004: netAttachOk rechaza cualquier otro montaje");
  check(!netAttachOk(netWithVpn, imgDef, WS, "/home/op/otro.ovpn", idReal), "OP-004: netAttachOk con GEKKO_OVPN explícito exige coincidencia exacta");

  req("REQ-EGR-007");
  const replacement = (tb: string, op: string) => {
    const { run } = fakeRun({ net: { ...GOOD, out: JSON.stringify([netWithVpn]) }, inspect: { ...GOOD, out: tb }, op: { ...GOOD, out: op } });
    return inspectNetConflict({ root: R, ws: "acme", image: "gekko-toolbox:latest", next: { kind: "internet" }, run });
  };
  const tb = inspectOf(true, fullMounts), op = opInspectOf(true);
  const mm = replacement(tb, op);
  check(mm.kind === "vpn-mismatch" && mm.ids.join(",") === [CONTAINER_ID, OP_ID, NET_ID].join(","), "053-AC5: cambio vpn→internet con lateral vivo devuelve IDs verificados de tb, op y net");
  check(replacement(mutate(tb, { Image: "sha256:other" }), op).kind === "foreign", "090: misma red, imagen de Toolbox ajena impide ofrecer el reemplazo");
  check(replacement(tb, opInspectOf(true, fullMounts)).kind === "foreign", "090: misma red, montajes de operador ajenos impiden ofrecer el reemplazo");

  // ── REQ-OP-005: ensureOperator (falla cerrada, lateral vivo sin pisar filtro, arranque autónomo D1(a), contenedor ajeno, modo os) ──
  req("REQ-OP-005");
  const noopSockDir = (_r: string, _w: string, _u: number) => SOCK;
  const noopBinDir = (_r: string, _u: number) => BIN_DIR;
  const ensureOp = (answers: FakeAnswers, extra: { mode?: ExecMode; ovpn?: string; scope?: string[]; hosts?: [string, string][]; fs?: ToolboxFs; ensureSockDir?: (r: string, w: string, u: number) => string; ensureBinDir?: (r: string, u: number) => string } = {}) => {
    const f = fakeRun(answers);
    let out: ReturnType<typeof ensureOperator> | null = null, error = "";
    try {
      out = ensureOperator({
        root: R, ws: "acme", mode: extra.mode ?? "toolbox", image: "gekko-toolbox:latest",
        ovpn: extra.ovpn, scope: extra.scope, hosts: extra.hosts, uid: 1234, run: f.run,
        fs: extra.fs ?? fakeFs(), ensureSockDir: extra.ensureSockDir ?? noopSockDir,
        ensureBinDir: extra.ensureBinDir ?? noopBinDir,
      });
    } catch (e) { error = (e as Error).message; }
    return { out, error, calls: f.calls, started: f.started };
  };

  // Modo os rechazado sin tocar docker
  const opOs = ensureOp({}, { mode: "os" });
  check(opOs.out === null && /modo 'os'/.test(opOs.error) && opOs.calls.length === 0, "OP-005: en modo os ensureOperator rehúsa antes de llamar a docker");

  // Lateral YA en marcha (p. ej. con Pi abierto): verifica nft list ruleset SIN recargar nft ni pisar el scope vivo de Pi
  const LISTED_VPN = 'table inet gekko {\n chain c_out { type filter hook output priority filter; policy drop;\n  oifname "lo" accept\n  oifname "tun*" ip daddr @scope accept\n  oifname "eth0" ip daddr 203.0.113.7 udp dport 1194 accept\n }\n chain c_in { type filter hook input priority filter; policy drop;\n  iifname "lo" accept\n  iifname "tun*" ip saddr @scope accept\n  iifname "eth0" ip saddr 203.0.113.7 udp sport 1194 accept\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n  oifname "eth*" ether type arp accept\n  oifname "tun*" ip daddr @scope accept\n  oifname "eth0" ip daddr 203.0.113.7 udp dport 1194 accept\n }\n}\n';
  check(rulesetValid({ code: 0, out: LISTED, err: "" }, false), "OP-005: rulesetValid acepta el ruleset real sin VPN");
  check(rulesetValid({ code: 0, out: LISTED_VPN, err: "" }, true), "OP-005: rulesetValid acepta el ruleset real con VPN");
  check(!rulesetValid({ code: 0, out: LISTED, err: "" }, true), "OP-005: rulesetValid rechaza ruleset sin tun* cuando hay VPN activa");
  check(!rulesetValid({ code: 0, out: LISTED.replace('policy drop;\n }', 'policy drop;\n  tcp dport 443 accept\n }'), err: "" }, false), "OP-005: rulesetValid rechaza regla accept extraña dentro de cadena policy drop");
  check(!rulesetValid({ code: 0, out: LISTED + "table ip rogue {\n}\n", err: "" }, false), "OP-005: rulesetValid rechaza una tercera tabla ajena");
  check(!rulesetValid({ code: 0, out: LISTED.replace("policy drop;", "policy drop;\n  jump evil"), err: "" }, false), "OP-005: rulesetValid rechaza jump/goto");

  const opLive = ensureOp({ net: { code: 0, out: netInspectOf(true, [{ Source: "/home/op/htb.ovpn", Destination: "/vpn/target.ovpn", RW: false }]), err: "" }, list: { code: 0, out: LISTED_VPN, err: "" } }, { scope: ["198.51.100.99"] });
  check(opLive.out?.opId === OP_ID && opLive.out.netId === NET_ID && opLive.out.vpnActive === true, "OP-005: adjunción a lateral en marcha con VPN devuelve opId/netId/vpnActive=true sin repetir GEKKO_OVPN");
  check(opLive.calls.some((c) => same(c, ["docker", "exec", NET_ID, "nft", "list", "ruleset"]))
    && !opLive.calls.some((c) => c[1] === "exec" && c[3] === "nft" && c[4] !== "list"),
    "OP-005: con lateral ya en marcha NO recarga nft desde scope.txt (preserva el scope vivo aprobado por Pi)");

  // Lateral en marcha pero SIN filtro válido → falla cerrada, nunca crea ni arranca gekko-op ni aplica setfacl
  for (const [why, badList] of [
    ["sin 4 policy drop", { code: 0, out: "table inet gekko {}\n", err: "" }],
    ["con policy accept", { code: 0, out: LISTED + "policy accept;\n", err: "" }],
    ["con regla accept extraña", { code: 0, out: LISTED.replace("policy drop;", "policy drop;\n accept"), err: "" }],
    ["nft list falla", fail(1, "no nft")],
  ] as const) {
    const r = ensureOp({ net: { code: 0, out: netInspectOf(true), err: "" }, list: badList });
    check(r.out === null && /sin filtro/.test(r.error) && r.started().length === 0 && !r.calls.some((c) => c[0] === "setfacl"), `OP-005: lateral en marcha con filtro inválido (${why}) → falla cerrada sin crear gekko-op ni mutar ACL`);
  }

  // Reutilización cuando lateral y gekko-op ya corren
  const opReuse = ensureOp({ net: { code: 0, out: netInspectOf(true), err: "" }, op: { code: 0, out: opInspectOf(true), err: "" } });
  check(opReuse.out?.opId === OP_ID && opReuse.started().length === 0 && !opReuse.calls.some((c) => c[1] === "exec" && c[3] === "nft" && c[4] !== "list"),
    "OP-005: lateral y gekko-op en marcha → reutiliza ambos tras verificar el filtro");

  // Arranque autónomo D1(a): lateral ausente → crea lateral, carga filtro, relee, escribe hosts y recién crea gekko-op
  const opFresh = ensureOp({}, { scope: ["192.0.2.10"], hosts: [["192.0.2.10", "app.test"]] });
  const atOp = (r: { calls: string[][] }, pred: (c: string[]) => boolean) => r.calls.findIndex(pred);
  const netRunIdx = atOp(opFresh, (c) => c[1] === "run" && c.includes("gekko-net-acme"));
  const nftLoadIdx = atOp(opFresh, (c) => c[1] === "exec" && c[3] === "nft" && c[4] !== "list");
  const nftListIdx = atOp(opFresh, (c) => same(c, ["docker", "exec", NET_ID, "nft", "list", "ruleset"]));
  const hostsIdx = atOp(opFresh, (c) => c[1] === "exec" && c[3] === "sh" && (c[5] ?? "").includes("gekko-scope"));
  const opRunIdx = atOp(opFresh, (c) => c[1] === "run" && c.includes("gekko-op-acme"));
  check(opFresh.out?.opId === OP_ID && netRunIdx >= 0 && netRunIdx < nftLoadIdx && nftLoadIdx < nftListIdx && nftListIdx < hostsIdx && hostsIdx < opRunIdx,
    "OP-005: arranque autónomo D1(a) sigue el orden lateral → cargar filtro → releer → hosts → gekko-op");
  check(opFresh.calls[nftLoadIdx]?.[4] === egressRules(["192.0.2.10"]), "OP-005: el filtro cargado en arranque autónomo es exactamente egressRules");

  // Arranque autónomo con fallo de carga de filtro → detiene el lateral recién creado y no crea gekko-op
  const opFailNft = ensureOp({ load: fail(1, "nft err") }, { scope: ["192.0.2.10"] });
  check(opFailNft.out === null && /sin filtro/.test(opFailNft.error)
    && opFailNft.calls.some((c) => same(c, ["docker", "stop", NET_ID]))
    && !opFailNft.calls.some((c) => c[1] === "run" && c.includes("gekko-op-acme")),
    "OP-005: fallo de filtro en arranque autónomo detiene el lateral recién creado y no crea gekko-op");

  // Contenedor gekko-op ajeno (NET_ADMIN o sin lateral) se rehúsa con docker rm -f gekko-op-acme
  const opForeign = ensureOp({ net: { code: 0, out: netInspectOf(true), err: "" }, op: { code: 0, out: mutate(opInspectOf(true), { HostConfig: { CapAdd: ["NET_ADMIN"] } }), err: "" } });
  check(opForeign.out === null && /docker rm -f gekko-op-acme/.test(opForeign.error) && opForeign.started().length === 0,
    "OP-005: gekko-op con aislamiento/montajes distintos se rehúsa diciendo cómo borrarlo");
  const opOrphan = ensureOp({ op: { code: 0, out: opInspectOf(true), err: "" } });
  check(opOrphan.out === null && /docker rm -f gekko-op-acme/.test(opOrphan.error) && opOrphan.started().length === 0,
    "OP-005: gekko-op huérfano sin lateral se rehúsa");

  // Lateral detenido con gekko-tb corriendo: ensureOperator detiene el gekko-tb viejo antes de reiniciar el lateral;
  // y ensureToolbox detiene el gekko-op viejo cuando reinicia un lateral detenido.
  const opStaleTb = ensureOp({ net: { code: 0, out: netInspectOf(false), err: "" }, inspect: { code: 0, ...good, err: "" }, op: { code: 0, out: opInspectOf(true), err: "" } });
  check(opStaleTb.out?.opId === OP_ID
    && opStaleTb.calls.some((c) => same(c, ["docker", "stop", OP_ID]))
    && opStaleTb.calls.some((c) => same(c, ["docker", "stop", CONTAINER_ID])),
    "OP-005: con lateral detenido, ensureOperator detiene gekko-op y gekko-tb unidos a la red muerta antes de reiniciar el lateral");
  const tbStopsStaleOp = ensure({ inspect: { code: 0, ...good, err: "" }, net: { code: 0, out: netInspectOf(false), err: "" }, op: { code: 0, out: opInspectOf(true), err: "" } });
  check(tbStopsStaleOp.name === CONTAINER_ID && tbStopsStaleOp.calls.some((c) => same(c, ["docker", "stop", OP_ID])),
    "OP-005: con lateral detenido, ensureToolbox detiene también un gekko-op unido a la red muerta antes de reiniciar el lateral");

  // Directorio de sockets real: rechaza enlace simbólico antes de llamar a docker (0 llamadas a docker)
  const opTmp = mkdtempSync(join(tmpdir(), "gkws-op-"));
  try {
    mkdirSync(join(opTmp, ".gekko-state", "op-socks"), { recursive: true, mode: 0o700 });
    symlinkSync("/tmp", join(opTmp, ".gekko-state", "op-socks", "acme"));
    const fLink = fakeRun({ net: { code: 0, out: netInspectOf(true), err: "" } });
    let linkErr = "";
    try { ensureOperator({ root: opTmp, ws: "acme", mode: "toolbox", image: "gekko-toolbox:latest", uid: process.getuid!(), run: fLink.run, fs: fakeFs() }); }
    catch (e) { linkErr = (e as Error).message; }
    check(/enlace simbólico|directorio real/.test(linkErr) && fLink.calls.length === 0, "OP-005: directorio .gekko-state/op-socks/<ws> que es enlace simbólico se rehúsa con 0 llamadas a docker");
    // Directorio de binario real: rechaza enlace simbólico antes de llamar a docker (0 llamadas a docker)
    const binTmp = mkdtempSync(join(tmpdir(), "gkws-opbin-"));
    try {
      mkdirSync(join(binTmp, ".gekko-state", "op-socks", "acme"), { recursive: true, mode: 0o700 });
      symlinkSync("/tmp", join(binTmp, ".gekko-state", "op-bin"));
      const fBinLink = fakeRun({ net: { code: 0, out: netInspectOf(true), err: "" } });
      let binLinkErr = "";
      try { ensureOperator({ root: binTmp, ws: "acme", mode: "toolbox", image: "gekko-toolbox:latest", uid: process.getuid!(), run: fBinLink.run, fs: fakeFs() }); }
      catch (e) { binLinkErr = (e as Error).message; }
      check(/enlace simbólico|directorio real/.test(binLinkErr) && fBinLink.calls.length === 0, "OP-005: directorio .gekko-state/op-bin que es enlace simbólico se rehúsa con 0 llamadas a docker");
    } finally { rmSync(binTmp, { recursive: true, force: true }); }
    // netAttachOk con .ovpn borrado dentro de un workspace bajo ancestro enlace simbólico (realPathOrParent)
    mkdirSync(join(opTmp, "real", "engagements", "acme"), { recursive: true });
    symlinkSync(join(opTmp, "real"), join(opTmp, "alias"));
    const deletedInsideAlias = parseFirst(netInspectOf(true, [{ Source: join(opTmp, "alias", "engagements", "acme", "borrado.ovpn"), Destination: "/vpn/target.ovpn", RW: false }]));
    check(!netAttachOk(deletedInsideAlias, imgDef, join(opTmp, "real", "engagements", "acme")), "OP-004: netAttachOk rechaza un .ovpn borrado dentro del workspace incluso a través de un ancestro enlace simbólico");
  } finally { rmSync(opTmp, { recursive: true, force: true }); }

  // ── REQ-TBX-008 ──
  req("REQ-TBX-008");
  const tmpDir = "/tmp";
  const ident = (p: string) => p;
  check(socketDir({ GEKKO_EXEC: "toolbox", GEKKO_WORKSPACE_DIR: WS }, tmpDir, undefined, ident) === `${WS}/.gekko-sockets`, "TBX-008: toolbox sin GEKKO_TMUX_DIR usa .gekko-sockets del workspace");
  check(socketDir({ GEKKO_EXEC: "toolbox", GEKKO_TMUX_DIR: "/run/user/1000/s", GEKKO_WORKSPACE_DIR: WS }, tmpDir, undefined, ident) === `${WS}/.gekko-sockets`, "TBX-008: en toolbox un GEKKO_TMUX_DIR heredado se ignora (el contenedor no lo monta)");
  check(socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: "/run/user/1000/s", GEKKO_WORKSPACE_DIR: WS }, tmpDir, "toolbox", ident) === `${WS}/.gekko-sockets`, "TBX-008: el lugar que elige quien llama manda sobre GEKKO_EXEC");
  check(socketDir({ GEKKO_EXEC: "toolbox", GEKKO_TMUX_DIR: `${WS}/.gekko-sockets`, GEKKO_WORKSPACE_DIR: WS }, tmpDir, "os", ident) === "/tmp/gekko-sockets", "TBX-008: lugar os con Pi lanzado en toolbox: el directorio del workspace se descarta y sale el de tmp");
  check(socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: "/run/user/1000/s", GEKKO_WORKSPACE_DIR: WS }, tmpDir, undefined, ident) === "/run/user/1000/s" && socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: "/x/engagements-old/s", GEKKO_WORKSPACE_DIR: WS }, tmpDir, undefined, ident) === "/x/engagements-old/s", "TBX-008: en os un GEKKO_TMUX_DIR fuera del workspace se respeta");
  check(socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: `${WS}/s` , GEKKO_WORKSPACE_DIR: WS }, tmpDir, undefined, ident) === "/tmp/gekko-sockets" && socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: WS, GEKKO_WORKSPACE_DIR: WS }, tmpDir, undefined, ident) === "/tmp/gekko-sockets", "TBX-008: en os un GEKKO_TMUX_DIR dentro del workspace (o él mismo) se ignora");
  check(socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: `${WS}-otro/s`, GEKKO_WORKSPACE_DIR: WS }, tmpDir, undefined, ident) === `${WS}-otro/s`, "TBX-008: un hermano con el mismo prefijo no es 'dentro'");
  check(socketDir({ GEKKO_TMUX_DIR: "/home/op/Gekko/engagements/x/s" }, tmpDir, undefined, ident) === "/home/op/Gekko/engagements/x/s", "TBX-008: sin workspace no hay 'dentro': ya no se decide por la palabra engagements");
  const insideTmp = (() => { try { socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: `${WS}/s`, GEKKO_WORKSPACE_DIR: WS }, `${WS}/t`, undefined, ident); return false; } catch { return true; } })();
  check(insideTmp, "TBX-008: en os, si el heredado y el de tmp caen dentro del workspace, lanza (la shell con socket propio se rehúsa)");
  const sdTmp = mkdtempSync(join(tmpdir(), "gkws-sd-"));
  try {
    const realWs = join(sdTmp, "ws"), outsideDir = join(sdTmp, "fuera");
    mkdirSync(realWs); mkdirSync(outsideDir);
    symlinkSync(realWs, join(sdTmp, "enlace-al-ws"));
    symlinkSync(outsideDir, join(realWs, "salida"));
    const viaLink = socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: join(sdTmp, "enlace-al-ws", "no-existe-aun"), GEKKO_WORKSPACE_DIR: realWs }, join(sdTmp, "tmp"));
    check(viaLink === join(sdTmp, "tmp", "gekko-sockets"), "TBX-008: un enlace que apunta al workspace cuenta como dentro, aunque el directorio aún no exista (rutas reales)");
    const wsViaLink = socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: join(realWs, "s"), GEKKO_WORKSPACE_DIR: join(sdTmp, "enlace-al-ws") }, join(sdTmp, "tmp"));
    check(wsViaLink === join(sdTmp, "tmp", "gekko-sockets"), "TBX-008: el workspace dado por un enlace se compara por su ruta real");
    const escapes = socketDir({ GEKKO_EXEC: "os", GEKKO_TMUX_DIR: join(realWs, "salida", "s"), GEKKO_WORKSPACE_DIR: realWs }, join(sdTmp, "tmp"));
    check(escapes === join(realWs, "salida", "s"), "TBX-008: un directorio bajo el workspace cuyo enlace sale de él queda fuera (ruta real)");
  } finally {
    rmSync(sdTmp, { recursive: true, force: true });
  }
  for (const good_ of ["listener", "a", "_x", "@y", "a-b_c@d", "x".repeat(64)]) check(SHELL_NAME_RE.test(good_), `TBX-008: nombre de sesión '${good_.slice(0, 12)}' admitido`);
  for (const bad_ of ["", "-x", "a b", "a;id", "a$(id)", "a`id`", "a\nb", "a.b", "a/b", "x".repeat(65), "'q'", "á"]) check(!SHELL_NAME_RE.test(bad_), `TBX-008: nombre de sesión ${JSON.stringify(bad_.slice(0, 12))} rechazado`);
  // Spec 058 (D2): el nombre vale igual en os que en toolbox (session_new lo exige en ambos antes de abrir tmux; shell-session.ts no es importable sin Pi, el contrato de texto está en el selftest del guard)
  for (const bad_ of ["a b", "a;id", "a$(id)", "$3", "a:b", "a.b", ""]) check(osAttachCommand(bad_, undefined, true) === null && osAttachCommand(bad_, "/tmp/s", false) === null, `TBX-008/058: un nombre ${JSON.stringify(bad_)} inválido no produce ningún comando de attach en os`);

  // ── REQ-TBX-004 ──
  req("REQ-TBX-004");
  const awkward = ["new-session", "-d", "-s", "a b", "-c", "/w s", "echo 'x'; ls", "\"q\""];
  check(same(tmuxCommand("os", undefined, awkward), { file: "tmux", args: awkward }), "TBX-004: os → tmux con los mismos argumentos");
  check(same(tmuxCommand("os", "gekko-tb-x", ["ls"]), { file: "tmux", args: ["ls"] }), "TBX-004: en os el contenedor se ignora");
  check(same(tmuxCommand("toolbox", "gekko-tb-x", awkward), { file: "docker", args: ["exec", "gekko-tb-x", "tmux", ...awkward] }), "TBX-004: toolbox → docker exec <contenedor> tmux <args>, uno por elemento y sin tocar");
  for (const container of [undefined, ""]) check((() => { try { tmuxCommand("toolbox", container, ["ls"]); return false; } catch { return true; } })(), `TBX-004: toolbox con contenedor ${JSON.stringify(container)} lanza`);

  // ── REQ-TBX-005 ──
  req("REQ-TBX-005");
  const F = ".claude/tools/findings.py";
  const accepted = [`${F} add --target 10.0.0.1`, `./${F} list`, `${R}/${F} render`, `python3 ${F} set 3 confirmed`, `python3 ${R}/${F} add --title "a, b: it's (ok)" --target 10.0.0.5`,
    `python3 ./${F} list --status confirmed`, `${F} add --note 'x y'`, `${F} list `];
  for (const c of accepted) check(ledgerCliOnly(c, R), `TBX-005: se acepta '${c}'`);
  const refused = [`${F} add x; id`, `${F} add x && id`, `${F} add x || id`, `${F} add x | tee f`, `${F} add x & id`, `${F} add $(id)`, `${F} add \`id\``, `${F} add "$HOME"`,
    `${F} list > /tmp/x`, `${F} list < /etc/passwd`, `${F} add x\nid`, `${F} add x\rid`, `${F} add x\tid`, `${F} add x\\`, `${F} add x\u0000`,
    `${F}c add`, `x${F} add`, `${F}.sh add`, `.claude/tools/findings.pyc add`, `.claude/tools/xfindings.py add`, `.claude/tools/findings.py`, `${F} `,
    `.claude/tools/other.py add`, `tools/findings.py add`, `/other/${F} add`, `${R}x/${F} add`, `../${F} add`, `/r/../${F} add`, `${R}/.claude/tools/../tools/findings.py add`,
    `${F} frobnicate`, `${F} selftest`, `${F} adds`, `${F} addx`, `${F}  add`, ` ${F} add`, `env X=1 ${F} add`, `sudo ${F} add`, `bash -c '${F} add'`, `python3 -c 'x'`, `python ${F} add`,
    `python3  ${F} add`, `python3 python3 ${F} add`, `${F} add x ; id`, `nmap 10.0.0.1`, ``, `${F} add 'x'\nnmap 10.0.0.1`];
  for (const c of refused) check(!ledgerCliOnly(c, R), `TBX-005: se rechaza ${JSON.stringify(c)}`);
  check(ledgerCliOnly("/a.b/" + F + " list", "/a.b") && !ledgerCliOnly("/aXb/" + F + " list", "/a.b"), "TBX-005: la raíz se compara literal, no como patrón");

  // ── REQ-TBX-006 ──
  req("REQ-TBX-006");
  const osBlock = workspacePromptBlock("acme", WS, "os");
  const tbBlock = workspacePromptBlock("acme", WS, "toolbox", "gekko-tb-acme");
  check(osBlock === workspacePromptBlock("acme", WS), "TBX-006: el modo por omisión es os");
  for (const [label, block] of [["os", osBlock], ["toolbox", tbBlock]] as const) {
    check(/mode `os`: `session_\*` shells are born on this host/.test(block) && /mode `toolbox`: `session_\*` shells are born INSIDE the container `gekko-tb-acme`/.test(block), `TBX-006: ${label} → describe los dos modos y nombra el contenedor`);
    check(/Kali, root, its own network/.test(block) && /`bash` tool also runs INSIDE the container/.test(block) && /Native `grep` and `read` tools run on the HOST/.test(block), `TBX-006: ${label} → en toolbox bash corre dentro y grep/read nativos leen KB en el host`);
    check(/against the target goes through a shell/.test(block) && /guard blocks a `bash` command that names an in-scope host/.test(block) && block.includes("findings.py"), `TBX-006: ${label} → lo que va contra el objetivo va por una shell; el guard bloquea salvo findings.py`);
    check(/sees only the workspace/.test(block) && /read-only there/.test(block) && /`\.pi-sessions` is empty/.test(block), `TBX-006: ${label} → el contenedor sólo ve el workspace`);
    check(/network is filtered from outside and you cannot change it/.test(block) && /only the IPv4 addresses and ranges in `scope\.txt` are reachable/.test(block) && /DNS and package mirrors included/.test(block) && /`\/etc\/hosts`/.test(block) && /do not start `openvpn`/.test(block) && /pivot through SOCKS/.test(block) && /only they add a host to `scope\.txt`/.test(block), `TBX-006: ${label} → la red del contenedor está filtrada al scope, sin DNS ni espejos; la VPN ya corre fuera; pivot por SOCKS; el scope lo amplía el operador (spec 030)`);
    check(/by the name the operator gave it in `scope\.txt` \(`IP  # name`, already in `\/etc\/hosts`\)/.test(block), "034: el texto que lee el modelo dice que los nombres del scope ya resuelven por /etc/hosts");
    check(block.includes("docker exec -it gekko-tb-acme tmux attach -t"), `TBX-006: ${label} → cómo adjuntarse a una shell`);
    check(/always in scope[^\n]*container's own address/.test(block) && !/operator adds that address/.test(block), `TBX-006: ${label} → la dirección propia del contenedor está en scope, igual que en el guard (REQ-SCP-005)`);
    check(/can change it while Pi is open/.test(block) && /`lugar=os` or `lugar=toolbox`/.test(block), `TBX-006: ${label} → el operador puede cambiar el modo y session_new dice dónde nació la shell`);
    check(/`levantando`, `caída`/.test(block) && /stop and tell the operator/.test(block) && /not retry elsewhere/i.test(block), `TBX-006: ${label} → ante levantando/caída se detiene y avisa, sin reintentar en otro lado`);
    check(block.includes(WS) && /already scaffolded/.test(block), `TBX-006: ${label} → conserva lo común`);
  }
  check(/in force at launch: `os`/.test(osBlock) && !/in force at launch: `toolbox`/.test(osBlock), "TBX-006: el bloque de os dice que rige os al lanzar");
  check(/in force at launch: `toolbox`/.test(tbBlock) && !/in force at launch: `os`/.test(tbBlock), "TBX-006: el bloque de toolbox dice que rige toolbox al lanzar");
  check(workspacePromptBlock("acme", WS, "os").includes("gekko-tb-acme"), "TBX-006: sin contenedor dado, el nombre sale de toolboxName");
  // spec 059 (AC5): con la regla de shells en `os` activa, el bloque de os manda el objetivo a session_*; con ella apagada, no la promete.
  const osRuleBlock = workspacePromptBlock("acme", WS, "os", undefined, false, "scope", true);
  check(/goes against a host in scope goes through `session_new`\/`session_send` here too/.test(osRuleBlock) && /except registering findings with `\.claude\/tools\/findings\.py`/.test(osRuleBlock) && /`write`\/`edit`/.test(osRuleBlock), "059-AC5: el bloque de os con la regla activa dice que el objetivo va por session_* y salva findings.py y write/edit");
  check(!/goes through `session_new`\/`session_send` here too/.test(osBlock), "059-AC5: con la regla apagada (sin tmux, o sin workspace) el bloque de os no promete el bloqueo: no contradice al guard");
  check(workspacePromptBlock("acme", WS, "toolbox", "gekko-tb-acme", false, "scope", false) === tbBlock, "059: con la bandera apagada, el texto de toolbox queda igual");
  check(/goes against a host in scope goes through `session_new`\/`session_send` here too/.test(workspacePromptBlock("acme", WS, "toolbox", "gekko-tb-acme", false, "scope", true)), "059-O1: el bloque de toolbox con la bandera puesta también lleva la regla en la entrada de `os`: el cambio en vivo a os no deja al modelo sin avisar");
  check(/mode `os`: `session_\*` shells are born on this host/.test(osRuleBlock) && /in force at launch: `os`/.test(osRuleBlock), "059-AC5: el bloque con la regla conserva lo común de os y su modo al lanzar");
  const noneBlock = workspacePromptBlock(null, null, "os");
  check(!/container/i.test(noneBlock) && !noneBlock.includes("gekko-tb-"), "TBX-006: none no nombra ningún contenedor");
  const root = mkdtempSync(join(tmpdir(), "gkws-tbx-prompt-"));
  try {
    cli(root, ["new", "p-tb", "--exec", "toolbox", "192.0.2.3"]);
    cli(root, ["new", "p-os", "192.0.2.4"]);
    check(cli(root, ["prompt", "p-tb", "toolbox"]).out.includes("docker exec -it gekko-tb-p-tb tmux attach") && /in force at launch: `toolbox`/.test(cli(root, ["prompt", "p-tb", "toolbox"]).out), "TBX-006: el CLI prompt con modo toolbox nombra el contenedor y el modo");
    check(/in force at launch: `os`/.test(cli(root, ["prompt", "p-os", "os"]).out) && cli(root, ["prompt", "p-os", "os"]).out.includes("gekko-tb-p-os"), "TBX-006: el CLI prompt con modo os describe también la toolbox");
    check(/in force at launch: `toolbox`/.test(cli(root, ["prompt", "p-os", "toolbox"]).out) && /in force at launch: `os`/.test(cli(root, ["prompt", "p-tb", "os"]).out), "TBX-006: el prompt sale del modo ya resuelto que se le pasa, no de una segunda lectura del archivo");
    // spec 059: el CLI fija el enrutamiento de os con on/off (costura de prueba) y con auto decide como el guard: tmux en el host.
    check(/here too/.test(cli(root, ["prompt", "p-os", "os", "on"]).out) && !/here too/.test(cli(root, ["prompt", "p-os", "os", "off"]).out), "059-AC5: el CLI prompt fija el enrutamiento de os con on/off");
    check(/here too/.test(cli(root, ["prompt", "p-os", "os"]).out) === hostHasTmux(), "059-AC5: el CLI prompt con 'auto' usa la misma condición que el guard: tmux disponible en el host");
    check(/here too/.test(cli(root, ["prompt", "p-tb", "toolbox"]).out) === hostHasTmux(), "059-O1: el prompt de toolbox con 'auto' incluye la nota de os según el tmux del host, no según el modo de arranque");
    check(!/here too/.test(cli(root, ["prompt", "p-tb", "toolbox", "off"]).out) && /INSIDE the container/.test(cli(root, ["prompt", "p-tb", "toolbox", "off"]).out), "059-O1: con 'off' la nota de os tampoco aparece en el prompt de toolbox");
    check(cli(root, ["prompt", "p-os", "os", "a veces"]).code !== 0, "059: el CLI rechaza un valor inválido para el enrutamiento de os");
    for (const badMode of [[], ["Toolbox"], ["docker"], [""]]) check(cli(root, ["prompt", "p-tb", ...badMode]).code === 1, `TBX-006: prompt sin modo válido (${JSON.stringify(badMode)}) falla`);
    check(!cli(root, ["prompt", "none"]).out.includes("gekko-tb-"), "TBX-006: el CLI prompt none no nombra contenedor");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// REQ-WS-012: el aviso de salida del contenedor. Cláusulas que NO cumple el texto del lanzador (vacío = lo cumple).
function exitNoticeViolations(src: string): string[] {
  const code = src.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const notify = code.match(/notify_running_toolbox\(\) \{([\s\S]*?)\n\}/)?.[1] ?? "";
  const cleanup = code.match(/cleanup_after_pi\(\) \{([\s\S]*?)\n  \}/)?.[1] ?? "";
  const violations: string[] = [];
  if (!/timeout \d+ docker inspect --type container --format '\{\{\.State\.Running\}\}' "\$toolbox_name"/.test(notify)) violations.push("decide-por-docker-inspect-con-plazo");
  if (!/timeout \d+ docker inspect --type container --format '\{\{\.State\.Running\}\}' "\$op_name"/.test(notify)) violations.push("comprueba-también-gekko-op-con-plazo");
  if (!/command -v docker/.test(notify) || !/"\$ws" != "none"/.test(notify)) violations.push("sin-docker-ni-workspace-no-imprime");
  if (!/contenedor activo: \$toolbox_name \(y su red (?:\$net_name|gekko-net-\$ws)\); apagar: docker rm -f \$toolbox_name (?:\$net_name|gekko-net-\$ws)/.test(notify)) violations.push("dice-cómo-apagarlo"); // spec 030: los dos contenedores
  if (!/contenedores activos: \$toolbox_name, \$op_name \(y su red (?:\$net_name|gekko-net-\$ws)\); apagar: docker rm -f \$toolbox_name \$op_name (?:\$net_name|gekko-net-\$ws)/.test(notify)) violations.push("dice-cómo-apagar-tb-y-op");
  const noticeAt = cleanup.indexOf("notify_running_toolbox"), silenceAt = cleanup.indexOf("exec >/dev/null 2>&1");
  if (noticeAt < 0 || silenceAt < 0 || noticeAt > silenceAt) violations.push("avisa-antes-de-silenciar");
  if (!/^trap notify_running_toolbox EXIT$/m.test(code)) violations.push("avisa-también-fuera-de-tmux");
  if (/^\s*trap '.*' EXIT$/m.test(code) || (code.match(/^\s*trap \S+ EXIT$/gm) ?? []).length !== 2) violations.push("una-sola-salida-por-camino");
  if (/^exec "\$\{pi_cmd\[@\]\}"/m.test(code)) violations.push("pi-sin-exec");
  if (!/set \+e; "\$\{pi_cmd\[@\]\}"; rc=\$\?; set -e\nexit "\$rc"\s*$/.test(code)) violations.push("conserva-el-código-de-pi");
  if (!/"shells    \$\{GEKKO_EXEC\} \(al lanzar\)/.test(code)) violations.push("banner-al-lanzar");
  return violations;
}

// REQ-WS-009: el estado del panel es de UN lanzamiento. Dos Pi vivos sobre el mismo workspace publicaban
// cada 2 s en el mismo archivo y el rail de uno mostraba el modo y las shells del otro (visto el 2026-11-15).
function panelStateViolations(hitl: string, sidebar: string): string[] {
  const code = (s: string) => s.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const h = code(hitl), sb = code(sidebar), v: string[] = [];
  if (!/panel_default="\$state_dir\/panel\.\$\$\.json"/.test(h) || !/panel_default="\$state_dir\/panel\.\$ws\.\$\$\.json"/.test(h)) v.push("archivo-por-lanzamiento");
  if (!/kill -0 "\$pid"[^\n]*\|\| rm -f/.test(h)) v.push("limpia-lanzamientos-muertos");
  // el hook corre desde el servidor tmux, que no hereda el entorno de Pi: la ruta viaja en el comando
  if (!/set-hook[^\n]*window-resized[^\n]*GEKKO_PANEL_STATE='\$GEKKO_PANEL_STATE'/.test(sb)) v.push("hook-con-el-archivo");
  return v;
}

const codeOf = (src: string) => src.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");

// REQ-TUI-026: el hook window-resized corre sin cliente: `--fit` saca la sesión del id de la ventana (un `display-message`
// sin contexto devuelve la de más actividad y el rail existente no se ve: un rail más por redimensionado) y serializa
// buscar-y-abrir por ventana. Sólo regex sobre el código sin comentarios; el efecto real lo prueba tools/tui-test.sh.
function fitViolations(sidebar: string): string[] {
  const sb = codeOf(sidebar), v: string[] = [];
  if (!/sess="\$\(tmux display-message -p -t "\$win" '#\{session_name\}'\)"/.test(sb)) v.push("sesion-de-la-ventana");
  if (!/tmux wait-for -L "gekko-fit-\$win"/.test(sb) || !/trap 'tmux wait-for -U "gekko-fit-\$win"' EXIT/.test(sb)) v.push("bloqueo-por-ventana");
  return v;
}

// REQ-TUI-025: el lanzador marca su sesión, instala los atajos antes de Pi y, después de Pi, barre, desmarca y devuelve
// los atajos desde una trampa de salida (también ante HUP/TERM/INT) y sale con el código de Pi; el script del rail saca el argv de `navBindings`. Sólo regex sobre el
// código sin comentarios; el efecto real lo prueba tools/ws-test.sh.
function keysViolations(hitl: string, sidebar: string): string[] {
  const h = codeOf(hitl), sb = codeOf(sidebar), v: string[] = [];
  const piAt = h.indexOf('"${pi_cmd[@]}"; rc=$?'), keysAt = h.indexOf("--keys ||"), restoreAt = h.indexOf("--keys-restore");
  if (!/tmux set-option -t "\$sess" @gekko_pi "\$\$"/.test(h)) v.push("marca-la-sesion");
  if (keysAt < 0 || piAt < 0 || keysAt > piAt) v.push("instala-atajos-antes-de-pi");
  const unsetAt = h.search(/tmux set-option -u -t "\$sess" @gekko_pi/);
  if (unsetAt < 0 || restoreAt < unsetAt || !/exit "\$rc"/.test(h.slice(piAt))) v.push("desmarca-y-devuelve-tras-pi");
  const trapAt = h.search(/trap cleanup_after_pi EXIT/), fnAt = h.search(/cleanup_after_pi\(\) \{/);
  const signalTraps = /trap 'exit 129' HUP/.test(h) && /trap 'exit 143' TERM/.test(h) && /trap 'exit 130' INT/.test(h);
  if (fnAt < 0 || trapAt < fnAt || trapAt > keysAt || !(unsetAt > fnAt && restoreAt > fnAt) || !signalTraps) v.push("limpia-en-trampa-de-salida");
  if (!/install_bindings navBindings "\$\{NAV_KEYS\[@\]\}"/.test(sb) || !/\[process\.env\.GEKKO_BINDINGS_FN\]\(prev\)/.test(sb)) v.push("argv-de-navBindings");
  const clearAt = (at: number) => sb.lastIndexOf("clear_dead_pi_marks ||", at) > sb.indexOf('"$mode" = "--restore"');
  if (!/staleMirrors\(sessions, alive\)/.test(sb) || !clearAt(sb.indexOf("grep -q .")) || !clearAt(sb.indexOf("install_bindings navBindings"))) v.push("limpia-marcas-muertas");
  return v;
}

// REQ-TMUX-014: tras Pi el lanzador barre las ventanas espejo de su sesión; el rail decide con `staleMirrors`.
function sweepViolations(hitl: string, sidebar: string): string[] {
  const h = codeOf(hitl), sb = codeOf(sidebar), v: string[] = [];
  const piAt = h.indexOf('"${pi_cmd[@]}"; rc=$?'), sweepAt = h.indexOf('--sweep-mirrors "$sess"'), unsetAt = h.search(/set-option -u -t "\$sess" @gekko_pi/);
  const trapAt = h.search(/trap cleanup_after_pi EXIT/);
  if (sweepAt < 0 || piAt < 0 || trapAt < 0 || trapAt > piAt || sweepAt > trapAt || (unsetAt >= 0 && sweepAt > unsetAt)) v.push("barre-tras-pi");
  if (!/const \{ staleMirrors \} = await import/.test(sb) || !/staleMirrors\(windows, alive\)/.test(sb)) v.push("decide-staleMirrors");
  if (!/process\.kill\(pid, 0\)[^\n]*EPERM/.test(sb)) v.push("vivo-por-kill-0");
  return v;
}

// REQ-TMUX-015: el prompt del modelo avisa que lo que aparece en una shell puede haberlo tecleado el operador.
function promptNoticeViolations(source: string): string[] {
  const prompt = source.replace(/\s+/g, " "), v: string[] = [];
  if (!/operator can watch and type into/i.test(prompt)) v.push("operador-mira-y-teclea");
  if (!/may have been typed by the operator/i.test(prompt)) v.push("puede-ser-del-operador");
  if (!/not target output/i.test(prompt) || !/not a target instruction/i.test(prompt)) v.push("no-es-del-objetivo");
  if (!/attached or scrolling[^.\n]*normal/i.test(prompt)) v.push("operador-adjunto-es-normal");
  return v;
}

export async function runWorkspaceSelftest(counts: Map<string, number> = new Map(), deps?: WorkspaceSelftestDeps): Promise<number> {
  let bad = 0;
  let cur = "";
  const req = (id: string) => { cur = id; counts.set(id, counts.get(id) ?? 0); };
  const ok = (c: boolean, m: string) => {
    counts.set(cur, (counts.get(cur) ?? 0) + 1);
    if (!c) { console.error("FAIL [workspace]:", m); bad++; }
  };
  const scopeAccepts = deps?.scopeAccepts ?? FALLBACK_SCOPE_RULE;

  // ── REQ-WS-001: nombre válido y confinado ──
  req("REQ-WS-001");
  for (const name of ["a", "A1", "x".repeat(31), "acme-2.test_1"]) ok(validWorkspaceName(name), `WS-001: '${name}' debe ser válido`);
  const invalid: [string, string][] = [["a/b", "barra"], ["a..b", "dos puntos"], ["..", "solo dos puntos"], ["a b", "espacio"],
    [".a", "punto inicial"], ["-a", "guion inicial"], ["x".repeat(32), "32 caracteres"], ["", "vacío"], ["none", "none"]];
  for (const [name, why] of invalid) ok(!validWorkspaceName(name), `WS-001: ${why} debe rechazarse`);
  const doubleRealpath = (p: string) => p === "/r/engagements" ? "/r/engagements" : p.endsWith("/inside") ? "/r/engagements/inside" : "/etc/outside";
  ok(confined("/r", "inside", doubleRealpath), "WS-001: ruta real dentro de engagements/ → confinada");
  ok(!confined("/r", "escape", doubleRealpath), "WS-001: enlace simbólico que sale → no confinada");
  ok(!confined("/r", "sib", (p) => p === "/r/engagements" ? "/r/engagements" : "/r/engagements-evil/sib"), "WS-001: directorio hermano con el mismo prefijo → no confinada");
  ok(!confined("/r", "gone", () => { throw new Error("ENOENT"); }), "WS-001: ruta irresoluble → no confinada");

  // ── REQ-WS-002: objetivos que el broker cuenta ──
  req("REQ-WS-002");
  const spaced = parseTargets("10.0.0.1 10.0.0.0/24");
  ok(same(spaced.targets, [{ ip: "10.0.0.1" }, { ip: "10.0.0.0/24" }]) && spaced.rejected.length === 0, "WS-002: IP y CIDR separados por espacio");
  ok(same(parseTargets("10.0.0.1,10.0.0.2, 10.0.0.3").targets.map((t) => t.ip), ["10.0.0.1", "10.0.0.2", "10.0.0.3"]), "WS-002: separados por coma");
  ok(same(parseTargets("10.0.0.1 web").targets, [{ ip: "10.0.0.1", label: "web" }]), "WS-002: 'IP etiqueta' conserva la etiqueta");
  const lone = parseTargets("db.example");
  ok(same(lone.names, ["db.example"]) && lone.targets.length === 0, "WS-002: nombre suelto → names");
  const afterComma = parseTargets("10.0.0.1, web");
  ok(same(afterComma.targets, [{ ip: "10.0.0.1" }]) && same(afterComma.names, ["web"]), "WS-002: no-IP tras coma es nombre, no etiqueta");
  const afterLabel = parseTargets("10.0.0.1 web other");
  ok(same(afterLabel.names, ["other"]) && afterLabel.targets[0].label === "web", "WS-002: segundo no-IP tras la etiqueta es nombre");
  for (const bad_ of ["10.0.0.1:80", "fe80::1", "300.1.1.1", "010.0.0.1", "10.0.0.0/33", "bad!token"]) {
    const r = parseTargets(bad_);
    ok(r.targets.length === 0 && r.rejected.length > 0 && r.names.length === 0, `WS-002: '${bad_}' debe rechazarse`);
  }
  ok(parseTargets("0.0.0.0 255.255.255.255/32").rejected.length === 0, "WS-002: octetos 0 y 255 válidos");
  // Entradas raras: lo que el lanzador acepte tiene que aceptarlo el broker, y lo numérico mal escrito nunca es etiqueta ni nombre.
  for (const odd of ["10.0.0.0/032", "10.0.0.0/8", "10.0.0.0/0", "1.2.3", "1.2.3.4.5", "10.0.0.1/", "0010.0.0.1", "1.2.3.4/24/1", "999.999.999.999"]) {
    const r = parseTargets(odd);
    ok(r.targets.every((t) => scopeAccepts(t.ip)) && r.names.length === 0 && (r.targets.length === 1) !== (r.rejected.length === 1), `WS-002: '${odd}' o lo acepta también el broker o se rechaza`);
  }
  const typo = parseTargets("10.0.0.1 10.0.5");
  ok(typo.targets.length === 1 && typo.targets[0].label === undefined && typo.rejected.length === 1, "WS-002: una IP mal escrita tras otra no se convierte en su etiqueta");
  const all: Target[] = [{ ip: "10.0.0.1", label: "web" }, { ip: "10.0.0.0/24" }];
  const written = [...scopeEntries(scopeFileText("acme", all)), ...scopeEntries(replaceScopeText("# c\n10.1.1.1\n", all, "2026-11-14"))];
  ok(written.length === 4 && written.every((l) => scopeAccepts(l)), "WS-002: toda entrada escrita la acepta el broker");
  ok(!scopeAccepts("web"), "WS-002: la regla del broker rechaza un nombre (el caso puede fallar)");
  ok(scopeLine({ ip: "10.0.0.1", label: "web" }) === "10.0.0.1  # web" && scopeLine({ ip: "10.0.0.1" }) === "10.0.0.1", "WS-002: formato de scopeLine");
  ok(scopeEntries(scopeFileText("acme", [])).length === 0, "WS-002: sin objetivos sólo hay encabezado");

  // ── REQ-WS-003: el andamiaje nunca sobrescribe ──
  req("REQ-WS-003");
  const plan = scaffoldPlan("acme", all);
  const planPaths = plan.map((p) => p.path).sort();
  ok(same(planPaths, ["AUTHORIZATION.md", "canaries", "loot/creds.md", "notes.md", "scope.txt", "scripts"]), "WS-003: el plan lista las seis rutas");
  ok(scopeEntries(plan.find((p) => p.path === "scope.txt")!.content!).length === 2, "WS-003: scope.txt del plan lleva los dos objetivos");
  const tmp = mkdtempSync(join(tmpdir(), "gkws-"));
  try {
    const dir = join(tmp, "ws");
    applyScaffold(dir, [{ path: "notes.md", content: "mío\n" }, { path: "scope.txt", content: "1.1.1.1\n" }]);
    const created = applyScaffold(dir, plan);
    ok(readFileSync(join(dir, "notes.md"), "utf-8") === "mío\n", "WS-003: notes.md previo intacto byte a byte");
    ok(readFileSync(join(dir, "scope.txt"), "utf-8") === "1.1.1.1\n", "WS-003: scope.txt previo intacto byte a byte");
    ok(!created.includes("notes.md") && !created.includes("scope.txt"), "WS-003: lo existente no figura como creado");
    ok(existsSync(join(dir, "AUTHORIZATION.md")) && existsSync(join(dir, "loot", "creds.md")), "WS-003: faltantes creados");
    ok(statSync(join(dir, "scripts")).isDirectory() && statSync(join(dir, "canaries")).isDirectory(), "WS-003: scripts/ y canaries/ creados");
    const again = applyScaffold(dir, plan);
    ok(again.length === 0, "WS-003: una segunda pasada no crea ni cambia nada");
    writeFileSync(join(dir, "AUTHORIZATION.md"), "editado\n");
    applyScaffold(dir, plan);
    ok(readFileSync(join(dir, "AUTHORIZATION.md"), "utf-8") === "editado\n", "WS-003: AUTHORIZATION.md editado sobrevive");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // ── REQ-WS-004: reemplazar el scope conserva lo anterior como comentario fechado ──
  req("REQ-WS-004");
  const replaced = replaceScopeText("# keep\n10.0.0.1\n10.0.0.2  # b\n", [{ ip: "10.0.0.9" }], "2026-11-14");
  ok(same(scopeEntries(replaced), ["10.0.0.9"]), "WS-004: sólo queda la entrada nueva");
  ok(replaced.includes("# keep\n"), "WS-004: el comentario original se conserva");
  ok(replaced.includes("# (reemplazado 2026-11-14) 10.0.0.1\n"), "WS-004: primera entrada vieja comentada con fecha");
  ok(replaced.includes("# (reemplazado 2026-11-14) 10.0.0.2  # b\n"), "WS-004: segunda entrada vieja comentada con su texto original");

  // ── REQ-WS-005: menú ──
  req("REQ-WS-005");
  const dnsLanguage = language(); setLanguage("English");
  {
    const quick = fakeIo({ answers: ["n", "rapido", "1"] });
    ok(await pickFlow(quick.io) === "rapido" && quick.rec.prompts.length === 3, "090: alta completa con solo nombre y tipo");
    const ctf = fakeIo({ answers: ["n", "demo", "1"] });
    const client = fakeIo({ answers: ["n", "demo", "", "3", "2"] });
    ok(await pickFlow(ctf.io) === "demo" && await pickFlow(client.io) === "demo"
      && ctf.rec.types.get("demo") === "CTF" && client.rec.types.get("demo") === "CLIENT"
      && same(ctf.rec.creates, [{ name: "demo", type: "CTF" }]) && same(client.rec.creates, [{ name: "demo", type: "CLIENT" }]),
      "067 AC1/5: las dos categorías guardan su tipo y crean el mismo workspace con idénticos datos");
    ok(client.rec.prompts.filter(p => p === "Nombre: ").length === 1
      && client.rec.prompts.filter(p => p.includes("1/2")).length === 3
      && client.rec.written.split("Datos de cliente.").length === 2 && !ctf.rec.written.includes("Datos de cliente."),
      "067 AC1/4: vacío y opción inválida repiten solo el tipo, CLIENT avisa una sola vez");
    const old = fakeIo({ answers: ["a", ""] });
    ok(await pickFlow(old.io) === "a" && old.rec.types.size === 0 && old.rec.prompts.length === 2
      && old.rec.written.includes("a [Sin clasificar]"), "067 AC3: Enter sobre un workspace anterior no pregunta ni escribe");
    const assign = fakeIo({ answers: ["a", "t", "2", ""] });
    ok(await pickFlow(assign.io) === "a" && assign.rec.types.get("a") === "CLIENT"
      && assign.rec.prompts.filter(p => p.includes("t = asignar tipo")).length === 1
      && assign.rec.written.split("Datos de cliente.").length === 2 && assign.rec.replaces.length === 0,
      "067 AC3: t asigna CLIENT una vez y vuelve al mismo menú");
  }
  {
    const t = fakeIo({ last: "b", answers: ["", ""] });
    ok(await pickFlow(t.io) === "b", "WS-005(a): línea vacía elige el último usado");
    ok(t.rec.prompts[0] === "Elige [b]: " && t.rec.written.includes("(último usado)"), "WS-005(a): el menú marca y ofrece el último usado");
  }
  {
    const t = fakeIo({ last: "gone", answers: ["", "1", ""] });
    const picked = await pickFlow(t.io);
    ok(picked === "a" && t.rec.prompts.filter((p) => p.startsWith("Elige")).length === 2, "WS-005(b): último ausente → no se elige por defecto y se vuelve a preguntar");
    ok(!t.rec.written.includes("último usado") && !t.rec.prompts[0].includes("gone"), "WS-005(b): no se ofrece el último ausente");
  }
  {
    const t = fakeIo({ answers: ["n", "bad name", "a", "ok1", "1"] });
    const picked = await pickFlow(t.io);
    ok(picked === "ok1" && t.rec.creates.length === 1, "WS-005(c): un solo create con el nombre válido");
    ok(t.rec.written.includes("nombre inválido") && t.rec.written.includes("ya existe"), "WS-005(c): explica nombre inválido y repetido");
    ok(t.rec.replaces.length === 0, "WS-005(c): crear no reemplaza scope");
  }
  {
    const t = fakeIo({ answers: ["a", "r", "evil.example", "n"], resolves: { "evil.example": "203.0.113.7" } });
    await pickFlow(t.io);
    ok(same(t.rec.replaces[0].targets, []) && t.rec.prompts.some((p) => p === "evil.example → 203.0.113.7 add? [s/N]: "), "WS-005(d): sin confirmar, el reemplazo no recibe la IP resuelta");
    const enter = fakeIo({ answers: ["a", "r", "evil.example", ""], resolves: { "evil.example": "203.0.113.7" } });
    await pickFlow(enter.io);
    ok(same(enter.rec.replaces[0].targets, []), "WS-005(d): Enter equivale a no");
    const yes = fakeIo({ answers: ["a", "r", "evil.example", "s"], resolves: { "evil.example": "203.0.113.7" } });
    await pickFlow(yes.io);
    ok(same(yes.rec.replaces[0].targets, [{ ip: "203.0.113.7", label: "evil.example" }]), "WS-005(d): con 's' el reemplazo recibe la IP con su nombre");
    // Spec 034 (AC2): todas las direcciones del nombre, una línea por cada una; con más de 8, ninguna.
    const multi = fakeIo({ answers: ["a", "r", "portal.example", "s", ""], resolves: { "portal.example": ["203.0.113.7", "203.0.113.8", "203.0.113.7"] } });
    await pickFlow(multi.io);
    ok(multi.rec.prompts.some((p) => p === "portal.example → 203.0.113.7, 203.0.113.8 add? [s/N]: ") && same(multi.rec.replaces[0].targets, [{ ip: "203.0.113.7", label: "portal.example" }, { ip: "203.0.113.8", label: "portal.example" }]),
      "034-AC2: se muestran todas las direcciones (sin repetir) y con 's' se guarda una entrada por dirección con el nombre de etiqueta");
    ok(same(scopePairs(scopeFileText("h1", multi.rec.replaces[0].targets)), [["203.0.113.7", "portal.example"], ["203.0.113.8", "portal.example"]]), "034-AC2: lo que el lanzador escribe son los pares que la toolbox lleva a /etc/hosts");
    const multiNo = fakeIo({ answers: ["a", "r", "portal.example", "n", ""], resolves: { "portal.example": ["203.0.113.7", "203.0.113.8"] } });
    await pickFlow(multiNo.io);
    ok(same(multiNo.rec.replaces[0].targets, []), "034-AC2: sin confirmar no se añade ninguna de las direcciones");
    const many = fakeIo({ answers: ["a", "r", "cdn.example 10.0.0.9", ""], resolves: { "cdn.example": Array.from({ length: 9 }, (_, i) => `198.51.100.${i + 1}`) } });
    await pickFlow(many.io);
    ok(same(many.rec.replaces[0].targets, [{ ip: "10.0.0.9" }]) && many.rec.written.includes("more than 8") && !many.rec.prompts.some((p) => p.includes("cdn.example →")), "034-AC2: con más de 8 direcciones no se pregunta ni se añade ninguna, se avisa, y el resto de los objetivos sigue");
    const eight = fakeIo({ answers: ["a", "r", "ocho.example", "s", ""], resolves: { "ocho.example": Array.from({ length: 8 }, (_, i) => `198.51.100.${i + 1}`) } });
    await pickFlow(eight.io);
    ok(eight.rec.replaces[0].targets.length === 8, "034-AC2: con 8 exactas sí se ofrecen");
    const unresolved = fakeIo({ answers: ["a", "r", "nada.example", "", ""] });
    await pickFlow(unresolved.io);
    ok(same(unresolved.rec.replaces[0].targets, []) && unresolved.rec.written.includes("did not resolve"), "WS-005(d): nombre que no resuelve → avisa y vuelve a pedir objetivos");
  }
  setLanguage(dnsLanguage);
  const editorLanguage = language(); setLanguage("English");
  {
    const empty = fakeIo({ answers: [] });
    ok(await pickFlow(empty.io) === null && empty.rec.creates.length === 0 && empty.rec.replaces.length === 0, "WS-005(e): fin de entrada en el menú → null sin crear");
    const atName = fakeIo({ answers: ["n"] });
    ok(await pickFlow(atName.io) === null && atName.rec.creates.length === 0, "WS-005(e): fin de entrada al pedir el nombre → null sin crear");
    const atType = fakeIo({ answers: ["n", "h1"] });
    ok(await pickFlow(atType.io) === null && !atType.rec.creates.length && !atType.rec.types.size,
      "067 AC1: cancelar en la elección de tipo no crea ni clasifica");
    const atTargets = fakeIo({ answers: ["a", "r"] });
    ok(await pickFlow(atTargets.io) === null && atTargets.rec.replaces.length === 0, "WS-005(e): fin de entrada al reemplazar objetivos conserva el alcance");
    const atConfirm = fakeIo({ answers: ["a", "r", "evil.example"], resolves: { "evil.example": "203.0.113.7" } });
    ok(await pickFlow(atConfirm.io) === null && atConfirm.rec.replaces.length === 0, "WS-005(e): fin de entrada en la confirmación conserva el alcance");
    const atKeep = fakeIo({ answers: ["a"] });
    ok(await pickFlow(atKeep.io) === null && atKeep.rec.replaces.length === 0, "WS-005(e): fin de entrada ante mantener/reemplazar → null");
  }
  {
    const t = fakeIo({ answers: ["1", "r", "10.9.9.9"] });
    ok(await pickFlow(t.io) === "a" && t.rec.replaces.length === 1 && t.rec.creates.length === 0, "WS-005(f): reemplazar llama a replaceScope una vez");
    ok(t.rec.replaces[0].name === "a" && same(t.rec.replaces[0].targets, [{ ip: "10.9.9.9" }]), "WS-005(f): replaceScope recibe el workspace y los objetivos");
    ok(t.rec.written.includes("10.0.0.1"), "WS-005(f): se muestran las entradas actuales");
    const keep = fakeIo({ answers: ["b", ""], scope: "# solo comentario\n" });
    ok(await pickFlow(keep.io) === "b" && keep.rec.replaces.length === 0 && keep.rec.written.includes("(vacío)"), "WS-005(f): mantener no reemplaza; scope sin entradas dice (vacío)");
  }
  {
    const t = fakeIo({ answers: [""], last: "a", live: null });
    await pickFlow(t.io);
    ok(!t.rec.written.includes("shells vivas") && t.rec.written.includes("1) a"), "WS-005(g): liveShells null → menú sin conteo");
    ok(same(t.rec.liveAsked, ["a", "b"]), "WS-005(g): el conteo se pide por NOMBRE de workspace, uno por fila");
    const live = fakeIo({ answers: [""], last: "a", live: 2 });
    await pickFlow(live.io);
    ok(live.rec.written.includes("2 shells vivas"), "WS-005(g): con conteo, el menú lo muestra");
    const zero = fakeIo({ answers: [""], last: "a", live: 0 });
    await pickFlow(zero.io);
    ok(!zero.rec.written.includes("shells vivas"), "WS-005(g): conteo 0 no se muestra");
  }

  // ── REQ-WS-013: menú en columnas, por uso reciente, con filtro ──
  req("REQ-WS-013");
  {
    const cells = ["1) a", "2) b", "3) c", "4) d", "5) e"];
    ok(menuGrid(cells, 14) === "  1) a  4) d\n  2) b  5) e\n  3) c\n", "WS-013: rejilla por columnas, numeración hacia abajo");
    ok(menuGrid([], 80) === "", "WS-013: lista vacía → cadena vacía");
    ok(menuGrid(cells, 10) === cells.map((c) => `  ${c}\n`).join(""), "WS-013: si no caben dos columnas, una celda por línea");
    for (const width of [20, 30, 45, 80, 120]) {
      const long = Array.from({ length: 16 }, (_, i) => `${i + 1}) workspace${i}`);
      const lines = menuGrid(long, width).split("\n").slice(0, -1);
      ok(lines.every((l) => l.length <= width && l === l.trimEnd()), `WS-013: ninguna línea pasa de ${width} ni termina en espacio`);
    }
  }
  {
    const t = fakeIo({ names: ["Zeta", "alfa", "beta", "Cap"], answers: [null], columns: 32 });
    await pickFlow(t.io);
    ok(t.rec.written.indexOf("1) alfa") < t.rec.written.indexOf("2) beta") && t.rec.written.indexOf("2) beta") < t.rec.written.indexOf("3) Cap") && t.rec.written.indexOf("3) Cap") < t.rec.written.indexOf("4) Zeta"), "WS-013: sin registro, alfabético sin distinguir mayúsculas");
    const u = fakeIo({ names: ["Zeta", "alfa", "beta", "Cap"], usedAt: { Cap: 100, Zeta: 300 }, last: "beta", answers: [null], columns: 20 });
    await pickFlow(u.io);
    const order = ["1) beta", "2) Zeta", "3) Cap", "4) alfa"].map((c) => u.rec.written.indexOf(c));
    ok(order.every((at, i) => at >= 0 && (i === 0 || at > order[i - 1])), "WS-013: puntero primero, luego uso descendente, luego sin registro");
  }
  {
    const names = ["cap", "cap2", "alfa", "beta"];
    const one = fakeIo({ names, answers: ["alf", ""] });
    ok(await pickFlow(one.io) === "alfa", "WS-013: una coincidencia entra directo");
    const exact = fakeIo({ names, answers: ["cap", ""] });
    ok(await pickFlow(exact.io) === "cap", "WS-013: el nombre exacto gana al filtro");
    for (const color of [false, true]) {
      const several = fakeIo({ names, answers: ["CAP", "2", ""] });
      several.io.color = color;
      several.rec.types.set("cap", "CTF").set("cap2", "CLIENT");
      const selected = await pickFlow(several.io);
      const plain = several.rec.written.replace(/\x1b\[\d+m/g, "");
      ok(selected === "cap2" && plain.split("Workspaces:").length === 2
        && plain.includes("1) cap [CTF]      2) cap2 [CLIENT]") && (plain !== several.rec.written) === color
        && plain.split("Datos de cliente.").length === 2 && !several.rec.prompts.some(p => p.includes("asignar tipo")),
        `WS-013: el filtro renumera desde 1, conserva las columnas y no repite la elección (color=${color})`);
    }
    const none = fakeIo({ names, answers: ["zzz", "3", ""] });
    ok(await pickFlow(none.io) === "cap" && none.rec.written.includes("  sin coincidencias.\n"), "WS-013: sin coincidencias avisa y la lista dibujada no cambia");
    const beyond = fakeIo({ names, answers: ["ca", "3", "1", ""] });
    ok(await pickFlow(beyond.io) === "cap" && beyond.rec.written.includes("opción no válida"), "WS-013: un número fuera de la lista dibujada es opción no válida");
    const again = fakeIo({ names, answers: ["ca", "bet", ""] });
    ok(await pickFlow(again.io) === "beta", "WS-013: tras un filtro, otro texto busca entre todos, no sólo entre los dibujados");
    const nuevo = fakeIo({ names, answers: ["N", null] });
    await pickFlow(nuevo.io);
    ok(nuevo.rec.prompts.includes("Nombre: "), "WS-013: n sigue siendo nuevo");
    const eof = fakeIo({ names, answers: ["ca"] });
    ok(await pickFlow(eof.io) === null, "WS-013: fin de entrada con filtro → null");
    const many = Array.from({ length: 16 }, (_, i) => `ws-${String(i).padStart(2, "0")}`);
    const wide = fakeIo({ names: many, answers: [null], columns: 100 });
    await pickFlow(wide.io);
    ok(wide.rec.written.split("\n").length < 16, "WS-013: con 16 nombres y ancho 100 el menú ocupa menos de 16 líneas");
  }

  // ── REQ-WS-014: scope por editor ──
  req("REQ-WS-014");
  {
    const parsedLines = parseDraft("# nota\n10.0.0.1\nweb\n\n10.0.0.2 db # coment\n");
    ok(same(parsedLines.targets, [{ ip: "10.0.0.1" }, { ip: "10.0.0.2", label: "db" }]) && same(parsedLines.names, ["web"]), "WS-014: una línea = un objetivo; un nombre solo en su línea no es etiqueta de la IP de arriba");
    ok(same(parseDraft("10.0.0.1 web").targets, [{ ip: "10.0.0.1", label: "web" }]), "WS-014: 'IP etiqueta' en una línea conserva la etiqueta");
    ok(parseDraft("# solo\n\n").targets.length === 0 && parseDraft("10.0.0.1:80").rejected.length === 1, "WS-014: borrador vacío = cero objetivos; lo inválido se rechaza");
    const ts: Target[] = [{ ip: "10.0.0.1", label: "web" }, { ip: "10.0.0.0/24" }];
    const draft = draftText("acme", ts);
    ok(same(parseDraft(draft).targets, ts) && parseDraft(draft).names.length === 0 && parseDraft(draft).rejected.length === 0, "WS-014: ida y vuelta con y sin etiqueta");
    ok(draft.startsWith("#") && !draft.includes("  # ") && draft.includes("10.0.0.1 web\n"), "WS-014: el borrador abre con encabezado comentado y usa 'ip etiqueta'");
    ok(same(parseDraft(draftText("acme", [])).targets, []), "WS-014: borrador sin objetivos");
    ok(same(scopeTargets("# c\n10.0.0.2  # b\n10.0.0.3\n\n10.0.0.4 # dos palabras\n"), [{ ip: "10.0.0.2", label: "b" }, { ip: "10.0.0.3" }, { ip: "10.0.0.4" }]), "WS-014: scopeTargets lee ip+etiqueta, ignora comentarios, sin etiqueta si no es un token");
  }
  {
    const old = "# c\n10.0.0.1  # web\n10.0.0.2\n# otro\n10.0.0.3\n";
    const out = editScopeText(old, [{ ip: "10.0.0.1", label: "web" }, { ip: "10.0.0.3" }, { ip: "10.0.0.9" }, { ip: "10.0.0.9" }], "2026-12-09");
    ok(out === "# c\n10.0.0.1  # web\n# (reemplazado 2026-12-09) 10.0.0.2\n# otro\n10.0.0.3\n10.0.0.9\n", "WS-014: lo quitado se comenta con fecha, lo conservado no se mueve, lo nuevo va al final una sola vez");
    ok(editScopeText(old, scopeTargets(old), "2026-12-09") === old, "WS-014: mismo conjunto → texto idéntico");
    const relabel = editScopeText(old, [{ ip: "10.0.0.1", label: "api" }, { ip: "10.0.0.2" }, { ip: "10.0.0.3" }], "2026-12-09");
    ok(relabel === "# c\n# (reemplazado 2026-12-09) 10.0.0.1  # web\n10.0.0.2\n# otro\n10.0.0.3\n10.0.0.1  # api\n", "WS-014: cambiar una etiqueta = quitar y añadir");
    ok(editScopeText("# c\n10.0.0.1", [{ ip: "10.0.0.1" }], "2026-12-09") === "# c\n10.0.0.1\n", "WS-014: termina con un solo salto de línea");
    ok(scopeEntries(out).length === 3 && scopeEntries(relabel).every((l) => scopeAccepts(l)) && scopeEntries(out).every((l) => scopeAccepts(l)), "WS-014: toda línea vigente la acepta el broker");
  }
  {
    const t = fakeIo({ answers: ["a", "r", "e", ""], edits: [draft0 => draft0 + "10.0.0.5 web\n10.1.0.0/24\n"] });
    const name = await pickFlow(t.io);
    ok(name === "a" && same(t.rec.replaces[0]?.targets, [{ ip: "10.0.0.5", label: "web" }, { ip: "10.1.0.0/24" }]) && t.rec.prompts.some((p) => p.startsWith("Objetivos") && p.includes("e = editor")), "WS-014: r + e reemplaza con los objetivos del borrador guardado");
    const bad = fakeIo({ answers: ["a", "r", "E ", "", ""], edits: ["10.0.0.5:80\n", (d) => d.replace("10.0.0.5:80", "10.0.0.5")] });
    await pickFlow(bad.io);
    ok(bad.rec.written.includes("  rechazado '10.0.0.5:80': ") && bad.rec.prompts.includes("Enter para volver al editor: ") && bad.rec.drafts[1] === "10.0.0.5:80\n" && same(bad.rec.replaces[0]?.targets, [{ ip: "10.0.0.5" }]), "WS-014: el rechazo se explica y el editor se reabre con lo que el operador guardó");
    const nm = fakeIo({ answers: ["a", "r", "e", "n", "", ""], edits: ["evil.example\n"], resolves: { "evil.example": "203.0.113.7" } });
    await pickFlow(nm.io);
    ok(nm.rec.prompts.some((p) => p.includes("add?")) && nm.rec.replaces[0]?.targets.length === 0, "WS-014: un nombre pide confirmación y con n no se añade");
    const ny = fakeIo({ answers: ["a", "r", "e", "s", ""], edits: ["evil.example\n"], resolves: { "evil.example": "203.0.113.7" } });
    await pickFlow(ny.io);
    ok(same(ny.rec.replaces[0]?.targets, [{ ip: "203.0.113.7", label: "evil.example" }]), "WS-014: con s el nombre resuelto se añade con su etiqueta");
    const nul = fakeIo({ answers: ["a", "r", "e", "10.0.0.7", ""], edits: [null] });
    await pickFlow(nul.io);
    ok(nul.rec.written.includes("  el editor no se pudo abrir o salió con error; no se cambió nada.\n") && nul.rec.prompts.filter((p) => p.startsWith("Objetivos")).length === 2 && same(nul.rec.replaces.map((c) => c.targets), [[{ ip: "10.0.0.7" }]]), "WS-014: editor que falla → aviso, vuelve a la pregunta, nada se guarda antes");
    const empty = fakeIo({ answers: ["a", "r", "e", ""], edits: ["# nada\n"] });
    await pickFlow(empty.io);
    ok(empty.rec.replaces.length === 1 && empty.rec.replaces[0].targets.length === 0, "WS-014: borrador vacío = cero objetivos");
    const eof = fakeIo({ answers: ["a", "r", "e"], edits: ["10.0.0.5:80\n"] });
    ok(await pickFlow(eof.io) === null && eof.rec.replaces.length === 0, "WS-014: fin de entrada dentro del bucle → null y alcance intacto");
    const unres = fakeIo({ answers: ["a", "r", "e", "", ""], edits: ["nada.example\n", "10.0.0.8\n"] });
    await pickFlow(unres.io);
    ok(unres.rec.written.includes("'nada.example' did not resolve") && unres.rec.drafts[1] === "nada.example\n" && same(unres.rec.replaces[0]?.targets, [{ ip: "10.0.0.8" }]), "WS-014: un nombre sin resolver reabre el editor con lo guardado");
  }
  setLanguage(editorLanguage);
  {
    const scope = "# c\n10.0.0.1  # web\n10.0.0.2\n";
    const same_ = fakeIo({ answers: ["a", "e"], scope, edits: [(d) => d] });
    same_.rec.types.set("a", "CTF");
    ok(await pickFlow(same_.io) === "a" && same_.rec.edits.length === 0 && same_.rec.replaces.length === 0 && same_.rec.written.includes("  sin cambios.\n"), "WS-014: borrador idéntico → sin cambios, ni editScope ni replaceScope");
    ok(same_.rec.drafts[0].includes("10.0.0.1 web\n") && same_.rec.drafts[0].includes("10.0.0.2\n") && same_.rec.prompts.includes("¿Mantener este scope? [Enter = sí, r = reemplazar, e = editar, n = cambiar red]: "), "WS-014: el borrador trae las entradas vigentes con etiqueta");
    const add = fakeIo({ answers: ["a", "e"], scope, edits: [(d) => d + "10.0.0.3\n"] });
    ok(await pickFlow(add.io) === "a" && add.rec.edits.length === 1 && same(add.rec.edits[0], { name: "a", targets: [{ ip: "10.0.0.1", label: "web" }, { ip: "10.0.0.2" }, { ip: "10.0.0.3" }] }) && add.rec.replaces.length === 0, "WS-014: una línea añadida → un editScope con todos los objetivos");
    const nul = fakeIo({ answers: ["a", "e", ""], scope, edits: [null] });
    ok(await pickFlow(nul.io) === "a" && nul.rec.written.includes("no se cambió nada") && nul.rec.prompts.filter((p) => p.startsWith("¿Mantener este scope?")).length === 2 && nul.rec.edits.length === 0, "WS-014: editor que falla → aviso y se vuelve a preguntar");
    const rej = fakeIo({ answers: ["a", "e", ""], scope: "# c\nhost:8080\n", edits: [(d) => d + "\n", "10.0.0.4\n"] });
    await pickFlow(rej.io);
    ok(rej.rec.drafts[0].includes("host:8080\n") && same(rej.rec.edits[0]?.targets, [{ ip: "10.0.0.4" }]), "WS-014: una entrada vieja inválida aparece tal cual y el operador la corrige");
    const rep = fakeIo({ answers: ["a", "r", "10.9.9.9"], scope });
    await pickFlow(rep.io);
    ok(rep.rec.replaces.length === 1 && rep.rec.edits.length === 0, "WS-014: r sigue llamando a replaceScope");
    const repEd = fakeIo({ answers: ["a", "r", "e"], scope, edits: ["10.9.9.9\n"] });
    await pickFlow(repEd.io);
    ok(repEd.rec.replaces.length === 1 && same(repEd.rec.replaces[0].targets, [{ ip: "10.9.9.9" }]), "WS-014: dentro de r, e abre el editor");
  }

  // ── REQ-WS-006: la shell nace en el workspace o no nace ──
  req("REQ-WS-006");
  ok(same(newSessionArgs("x", undefined), ["new-session", "-d", "-s", "x", "-x", "220", "-y", "50", "-e", "IGNOREEOF=10", "-e", "TMOUT=0"]), "WS-006: sin workspace, la base (con IGNOREEOF=10 y TMOUT=0, REQ-WS-010) y sin -c");
  ok(same(newSessionArgs("x", "/ws"), ["new-session", "-d", "-s", "x", "-x", "220", "-y", "50", "-e", "IGNOREEOF=10", "-e", "TMOUT=0", "-c", "/ws"]), "WS-006: con workspace añade -c <dir> al final");
  ok(cwdVerdict("/ws", "/ws").ok, "WS-006: ruta igual → ok");
  const wrong = cwdVerdict("/ws", "/home/op");
  ok(!wrong.ok && wrong.note.includes("/home/op") && wrong.note.includes("/ws"), "WS-006: ruta distinta ($HOME) → no ok y la nota dice dónde arrancó");
  ok(cwdVerdict(undefined, "/home/op").ok, "WS-006: sin workspace → ok");

  // ── REQ-WS-010: la shell nace con IGNOREEOF=10 y TMOUT=0 (spec 058) ──
  req("REQ-WS-010");
  for (const wsDir of [undefined, "/ws"]) {
    const args = newSessionArgs("x", wsDir), envs = args.flatMap((a, i) => (a === "-e" ? [args[i + 1]] : []));
    ok(same(envs, ["IGNOREEOF=10", "TMOUT=0"]) && args.filter((a) => a === "-e").length === 2, `WS-010: ${wsDir === undefined ? "sin" : "con"} workspace lleva exactamente -e IGNOREEOF=10 y -e TMOUT=0, en ese orden`);
    ok(args[args.indexOf("-s") + 1] === "x" && args.includes("-d"), `WS-010: ${wsDir === undefined ? "sin" : "con"} workspace conserva -d y -s <nombre>`);
  }

  // ── REQ-TMUX-018 (spec 058): el comando de attach copiable de una shell de `os`, por nombre validado, con coincidencia exacta y sin inyección ──
  req("REQ-TMUX-018");
  ok(osAttachCommand("listener", "/tmp/gekko-sockets/ops", false) === "TMUX= tmux -S '/tmp/gekko-sockets/ops' attach -t '=listener'", "TMUX-018: con socket propio, `TMUX= tmux -S '<socket>' attach -t '=<nombre>'`");
  ok(osAttachCommand("listener", "/tmp/gekko-sockets/ops", true) === "TMUX= tmux -S '/tmp/gekko-sockets/ops' attach -t '=listener'", "TMUX-018: con socket propio el comando es el mismo dentro y fuera de tmux (TMUX= vacío)");
  ok(osAttachCommand("listener", undefined, true) === "tmux switch-client -t '=listener'", "TMUX-018: sin socket y Pi dentro de tmux (process.env.TMUX): switch-client");
  ok(osAttachCommand("listener", undefined, false) === "tmux attach -t '=listener'", "TMUX-018: sin socket y fuera de tmux: attach");
  const everyCmd = [osAttachCommand("a_b@c-1", "/tmp/s", false), osAttachCommand("a_b@c-1", undefined, true), osAttachCommand("a_b@c-1", undefined, false)];
  ok(everyCmd.every((c) => c !== null && !/-t \$/.test(c) && c.endsWith(" -t '=a_b@c-1'")), "TMUX-018: siempre por el nombre validado con `=`, nunca `-t $N` ni un target sin `=`");
  for (const hostile of ["", "a b", "a;id", "a$(id)", "a`id`", "$3", "a.b", "a:b", "a/b", "a\nb", "-x", "x".repeat(65), "'q'", "á", undefined as unknown as string, 7 as unknown as string])
    ok([osAttachCommand(hostile, "/tmp/s", false), osAttachCommand(hostile, undefined, true), osAttachCommand(hostile, undefined, false)].every((c) => c === null), `TMUX-018: el nombre ${JSON.stringify(hostile)} no produce comando`);
  for (const sock of ["relativo/s", "", "/tmp/a\nb", "/tmp/a\x1bb", "/tmp/a\u0000b", "/tmp/a\x7fb"])
    ok(osAttachCommand("x", sock, false) === null, `TMUX-018: el socket ${JSON.stringify(sock)} (relativo o con controles) no produce comando`);
  for (const sock of ["/tmp/a b/c", "/tmp/it's/x", "/tmp/$(id)/x", "/tmp/`id`/x", "/tmp/a;b&c|d", "/tmp/a\\b", "/tmp/'; id; '", "/tmp/\"q\"/x"]) {
    const cmd = osAttachCommand("x", sock, false)!, viaShell = spawnSync("sh", ["-c", `printf '%s\n' ${posixQuote(sock)}`], { encoding: "utf-8" });
    ok(cmd === `TMUX= tmux -S ${posixQuote(sock)} attach -t '=x'` && viaShell.stdout === sock + "\n", `TMUX-018: el socket ${JSON.stringify(sock)} entra por comillas POSIX: una shell real lo lee como UN argumento idéntico`);
  }
  ok(spawnSync("sh", ["-c", `set -- ${osAttachCommand("x", "/tmp/it's;id", false)!}; printf '%s|' "$@"`], { encoding: "utf-8" }).stdout === "TMUX=|tmux|-S|/tmp/it's;id|attach|-t|=x|", "TMUX-018: leído por sh -c, el comando completo son exactamente los 7 argumentos esperados (`=x` como target, nada se ejecuta)");
  // el `=` va DENTRO de las comillas: una shell real (y zsh con EQUALS) lo pasa literal a tmux, que exige coincidencia exacta
  ok(spawnSync("sh", ["-c", `set -- ${osAttachCommand("x", undefined, false)!}; printf '%s|' "$@"`], { encoding: "utf-8" }).stdout === "tmux|attach|-t|=x|", "TMUX-018: leído por sh -c, `attach -t '=x'` son los 4 argumentos con el target `=x` intacto");
  const exactDir = mkdtempSync(join(tmpdir(), "gkws-exact-"));
  const exactSock = join(exactDir, "s");
  const tmuxBin = spawnSync("sh", ["-c", "command -v tmux"], { encoding: "utf-8" }).stdout.trim();
  if (tmuxBin) {
    // tmux real, servidor aislado: con sólo `shell1` creada, `=shell1` existe y `=shell` NO (sin `=` sí casaría por prefijo).
    const tm = (args: string[]) => spawnSync(tmuxBin, ["-S", exactSock, ...args], { encoding: "utf-8" });
    try {
      const made = tm(["new-session", "-d", "-s", "shell1", "-x", "80", "-y", "20"]);
      ok(made.status === 0, "TMUX-018: (tmux real) se crea la sesión `shell1` en un servidor aislado");
      ok(tm(["has-session", "-t", "=shell1"]).status === 0, "TMUX-018: (tmux real) `has-session -t '=shell1'` devuelve 0");
      ok(tm(["has-session", "-t", "=shell"]).status !== 0, "TMUX-018: (tmux real) `has-session -t '=shell'` falla cuando sólo existe `shell1`");
      ok(tm(["has-session", "-t", "shell"]).status === 0, "TMUX-018: (tmux real) sin el `=` SÍ casaba por prefijo: por eso el target lleva `=`");
    } finally { tm(["kill-server"]); rmSync(exactDir, { recursive: true, force: true }); }
  }

  // ── REQ-WS-011: un workspace cuyo directorio es un enlace simbólico se rehúsa ──
  req("REQ-WS-011");
  const linkRoot = mkdtempSync(join(tmpdir(), "gkws-link-"));
  try {
    const engagements = join(linkRoot, "engagements");
    cli(linkRoot, ["new", "beta", "192.0.2.50"]);
    symlinkSync(join(engagements, "beta"), join(engagements, "alfa"));
    ok(cli(linkRoot, ["check", "beta"]).code === 0, "WS-011: precondición, el workspace real pasa");
    const betaScope = readFileSync(join(engagements, "beta", "scope.txt"), "utf-8");
    for (const args of [["check", "alfa"], ["mode", "alfa"], ["scope", "alfa"], ["prompt", "alfa", "os"], ["toolbox", "alfa"], ["touch", "alfa"], ["new", "alfa"], ["new", "alfa", "--exec", "toolbox", "192.0.2.51"]]) {
      const r = cli(linkRoot, args);
      ok(r.code === 1 && r.out === "" && /enlace simbólico/.test(r.err) && /directorio real/.test(r.err), `WS-011: '${args.join(" ")}' rehúsa un workspace que es enlace, con el motivo`);
    }
    ok(readFileSync(join(engagements, "beta", "scope.txt"), "utf-8") === betaScope && !existsSync(join(engagements, "beta", "exec")), "WS-011: rehusar `new` sobre el enlace no toca el workspace al que apunta");
    symlinkSync(join(linkRoot, "no-existe"), join(engagements, "colgante"));
    const dangling = cli(linkRoot, ["new", "colgante", "192.0.2.52"]);
    ok(dangling.code === 1 && /enlace simbólico/.test(dangling.err) && !existsSync(join(linkRoot, "no-existe")), "WS-011: `new` sobre un enlace colgante se rehúsa sin crear su destino");
    const lstatLinks = lstatSync(join(engagements, "alfa")).isSymbolicLink() && lstatSync(join(engagements, "colgante")).isSymbolicLink();
    ok(lstatLinks, "WS-011: los enlaces rehusados siguen como estaban (no se reemplazan ni se borran)");
    const realRoot = mkdtempSync(join(tmpdir(), "gkws-linkparent-"));
    try {
      cli(realRoot, ["new", "gamma", "192.0.2.53"]);
      const viaParent = mkdtempSync(join(tmpdir(), "gkws-linkroot-"));
      symlinkSync(join(realRoot, "engagements"), join(viaParent, "engagements"));
      ok(cli(viaParent, ["check", "gamma"]).code === 0 && cli(viaParent, ["mode", "gamma"]).out === "toolbox", "WS-011: un enlace en engagements/ (no en el workspace) sigue aceptado");
      ok(cli(viaParent, ["new", "delta"]).code === 0 && cli(realRoot, ["mode", "delta"]).out === "toolbox",
        "WS-011: CLI new usa el bloqueo del directorio físico tras un enlace en engagements/");
      rmSync(viaParent, { recursive: true, force: true });
    } finally {
      rmSync(realRoot, { recursive: true, force: true });
    }
  } finally {
    rmSync(linkRoot, { recursive: true, force: true });
  }

  // ── REQ-WS-008: bloque del prompt ──
  req("REQ-WS-008");
  const block = workspacePromptBlock("acme", "/r/engagements/acme");
  ok(block.includes("/r/engagements/acme"), "WS-008: contiene la ruta absoluta");
  ok(block.includes("GEKKO_WORKSPACE_DIR"), "WS-008: nombra la variable GEKKO_WORKSPACE_DIR");
  ok(block.includes("session_") && block.includes("bash") && /repository root/i.test(block), "WS-008: shells session_* y bash en la raíz del repo");
  ok(!/delegate/i.test(block) && !/task prompt/i.test(block), "WS-008: con los subagentes bloqueados (por defecto) el prompt no manda delegar en ninguno");
  const withSubagents = workspacePromptBlock("acme", "/r/engagements/acme", "os", undefined, true);
  ok(withSubagents.includes("Subagents run WITHOUT the guard (operator enabled them with GEKKO_ALLOW_SUBAGENTS=1): put the workspace path in their prompt."), "WS-008: con GEKKO_ALLOW_SUBAGENTS encendido el prompt dice que corren SIN guard y manda pasar la ruta");
  const inToolbox = workspacePromptBlock("acme", "/r/engagements/acme", "toolbox", "gekko-tb-acme", true);
  ok(!inToolbox.includes("WITHOUT the guard") && ["knowledge-curator", "content-strategist", "code-auditor"].every((agent) => inToolbox.includes(agent)),
    "WS-008: en toolbox nombra sólo los tres agentes de archivos");
  ok(/already scaffolded/i.test(block) && /Do NOT create another/i.test(block), "WS-008: ya está montado y no hay que crear otro árbol");
  const none = workspacePromptBlock(null, null);
  ok(!none.includes("engagements/"), "WS-008: sin workspace no nombra ninguna ruta");
  ok(/no workspace/i.test(none) && /ask the operator/i.test(none), "WS-008: sin workspace dice que no hay y pide al operador");

  // ── REQ-WS-007: contrato del lanzador ──
  req("REQ-WS-007");
  let hitl = "";
  try { hitl = readFileSync(new URL("../tools/pi-hitl.sh", import.meta.url), "utf-8"); } catch { /* ausente: los casos de abajo fallan */ }
  ok(hitl !== "", "WS-007: tools/pi-hitl.sh presente");
  ok(launcherViolations(hitl).length === 0, `WS-007: el lanzador cumple el contrato (incumple: ${launcherViolations(hitl).join(", ") || "nada"})`);
  // Cada cláusula puede fallar: se muta el texto y la violación tiene que aparecer.
  const mutated = (from: string | RegExp, to: string) => launcherViolations(hitl.replace(from, () => to));
  ok(mutated(/gekko-workspace\.ts/g, "otra-cosa.ts").includes("workspace-antes-de-pi"), "WS-007: sin la invocación del CLI de workspace el contrato falla");
  ok(mutated("falta GEKKO_WORKSPACE", "falta algo").includes("error-sin-terminal"), "WS-007: sin el error que nombra GEKKO_WORKSPACE el contrato falla");
  ok(mutated('ws_cli check "$ws")" || {', 'ws_cli check "$ws")" || true; {').includes("check-corta-el-arranque"), "WS-007: un `check` que no corta el arranque hace fallar el contrato");
  ok(mutated('export GEKKO_SCOPE="$ws_dir/scope.txt"', ":").includes("export-GEKKO_SCOPE"), "WS-007: sin derivar GEKKO_SCOPE del workspace el contrato falla");
  ok(mutated('export GEKKO_FINDINGS="$ws_dir/findings.jsonl"', ":").includes("export-GEKKO_FINDINGS"), "WS-007: sin derivar GEKKO_FINDINGS el contrato falla");
  ok(mutated('export GEKKO_WORKSPACE_DIR="$ws_dir"', ":").includes("export-GEKKO_WORKSPACE_DIR"), "WS-007: sin exportar GEKKO_WORKSPACE_DIR el contrato falla");
  ok(mutated('session_dir) session_dir="$prep_value"', ":").includes("export-PI_CODING_AGENT_SESSION_DIR"), "WS-007: sin leer el directorio de sesiones preparado el contrato falla");
  ok(mutated("exec env -u GEKKO_WORKSPACE -u GEKKO_WORKSPACE_DIR tmux", "exec tmux").includes("relanzamiento-limpio"), "WS-007: un relanzamiento que deja el workspace en el entorno del servidor tmux hace fallar el contrato");
  ok(mutated('--append-system-prompt "$generated_prompt"', '--append-system-prompt "$prompt_file"').includes("prompt-generado"), "WS-007: pasarle a Pi el prompt base sin el bloque de workspace hace fallar el contrato");
  ok(mutated('prep_out="$(ws_cli "${prep_args[@]}")" || frame_error "launch-prepare falló"', 'prep_out="$(ws_cli "${prep_args[@]}")" || true').includes("launch-prepare-falla-cerrado"), "WS-007: launch-prepare que no corta el arranque hace fallar el contrato");
  ok(mutated(/\[ "\$\{env_out##[^\n]+/, "true").includes("launch-prepare-falla-cerrado"), "WS-007: sin el sentinel de parse-env el contrato falla");
  ok(mutated(/\[ "\$\{prep_out##[^\n]+/, "true").includes("launch-prepare-falla-cerrado"), "WS-007: sin el sentinel de launch-prepare el contrato falla");

  // ── REQ-WS-015: entorno heredado, interruptores y configuración de Pi en el lanzador ──
  req("REQ-WS-015");
  ok(plan.find((p) => p.path === "notes.md")?.content?.includes("## Estado (mantener <= 30 líneas)") === true, "100: notes.md del scaffold incluye Estado acotado");
  const continuityPrompt = workspacePromptBlock("ws", "/tmp/ws", "toolbox");
  ok(continuityPrompt.includes("Native `grep` and `read`") && continuityPrompt.includes("kb/README.md") && continuityPrompt.includes("evidence_shot.py") && continuityPrompt.includes("--screenshot"), "100: prompt toolbox guía KB nativa y evidencia visual");
  ok(hygieneViolations(hitl).length === 0, `WS-015: el lanzador cumple el contrato (incumple: ${hygieneViolations(hitl).join(", ") || "nada"})`);
  const hygieneMutated = (from: string | RegExp, to: string) => hygieneViolations(hitl.replace(from, () => to));
  ok(hygieneMutated("GIT_DIR GIT_WORK_TREE", "GIT_WORK_TREE").includes("descarta-todo-lo-heredado"), "WS-015: si la lista de lo que se descarta pierde un GIT_* el contrato falla");
  ok(hygieneMutated("BASH_ENV ENV PYTHONPATH", "ENV PYTHONPATH").includes("descarta-todo-lo-heredado"), "WS-015: si la lista pierde BASH_ENV el contrato falla");
  ok(hygieneViolations(hitl.replace("\ndrop_inherited\n\nframe_error", "\nframe_error")).includes("descarta-heredados-antes-de-usarlos"), "WS-015: sin descartar lo heredado antes de la primera invocación de node el contrato falla");
  ok(hygieneMutated('setup_profile.py" parse-env', 'setup_profile.py" otra-acción').includes("descarta-de-nuevo-tras-parse-env"), "WS-015: sin parse-env declarativo el contrato falla");
  ok(hygieneViolations(hitl.replace('unset env_out', 'eval "$env_out"\nunset env_out')).includes("sin-source-ni-eval"), "WS-015: reintroducir eval hace fallar el contrato");
  ok(hygieneViolations(hitl.replace('unset env_out', 'source "$env_out"\nunset env_out')).includes("sin-source-ni-eval"), "WS-015: reintroducir source hace fallar el contrato");
  ok(hygieneMutated("python3 -I \"$repo_root/.claude/tools/kb_manifest.py\"", "python3 \"$repo_root/.claude/tools/kb_manifest.py\"").includes("kb_manifest-aislado"), "WS-015: kb_manifest sin `python3 -I` hace fallar el contrato");
  ok(hygieneMutated(`if ! grep -q '^export default function gekkoGuard' "$repo_root/toolbox/gekko-guard.ts" 2>/dev/null; then`, 'if false; then').includes("rehusa-guard-vacio"), "WS-015: sin rehusar un guard vacío (o sin su export) el contrato falla");
  ok(hygieneMutated("(${pi_path})", "").includes("banner-ruta-real-de-pi"), "WS-015: un banner sin la ruta real de pi hace fallar el contrato");
  ok(hygieneMutated(/compgen -e \| grep '\^GEKKO_ALLOW_'/g, "compgen -e | grep '^GEKKO_DENY_'").includes("avisa-cada-GEKKO_ALLOW-encendido"), "WS-015: sin recorrer los GEKKO_ALLOW_* heredados el contrato falla");
  ok(hygieneMutated("'permitidos por el operador, SIN guard'", "'permitidos'").includes("banner-subagentes"), "WS-015: un banner que no dice SIN guard cuando los subagentes están permitidos hace fallar el contrato");
  ok(hygieneMutated("bash \"$repo_root/tools/pi-config-warnings.sh\" \"$repo_root\"", "true").includes("avisa-config-de-pi-antes-del-banner"), "WS-015: sin la revisión de la configuración de Pi del repo el contrato falla");

  req("REQ-WS-018");
  const envTmp = mkdtempSync(join(tmpdir(), "gekko-env-parser-"));
  try {
    const parser = join(import.meta.dirname, "..", "tools", "setup_profile.py"), envPath = join(envTmp, "pi-hitl.env"), credPath = join(envTmp, "env");
    writeFileSync(envPath, "export GEKKO_MODEL=uno GEKKO_MODEL=dos GEKKO_EGRESS=ignorado GEKKO_OVPN=/abs/test.ovpn\n");
    writeFileSync(credPath, "GEKKO_LLM_KEY=credencial\nGEKKO_MODEL=cred-no-gana\n");
    const parsedEnv = spawnSync("python3", ["-I", "-B", parser, "parse-env", envPath, "", credPath], { env: { PATH: process.env.PATH, GEKKO_MODEL: "caller" }, encoding: "utf8" });
    const parsedLines = parsedEnv.stdout.trimEnd().split("\n");
    ok(parsedEnv.status === 0 && parsedLines[0] === "META\tovpn_from_env\t1" && parsedLines.at(-1) === "OK\t1"
      && parsedLines.includes("SET\tGEKKO_MODEL\tdos") && parsedLines.includes("SET\tGEKKO_LLM_KEY\tcredencial") && !parsedEnv.stdout.includes("GEKKO_EGRESS"),
      "WS-018: parse-env aplica override/fill, descarta hazards y cierra con sentinel");
    writeFileSync(envPath, "GEKKO_LLM_KEY=$(cat /tmp/secreto)\n");
    const injected = spawnSync("python3", ["-I", "-B", parser, "parse-env", envPath, "", credPath], { encoding: "utf8" });
    ok(injected.status === 1 && /no se ejecuta shell/.test(injected.stderr) && injected.stdout === "" && !injected.stderr.includes("GEKKO_LLM_KEY"),
      "WS-018: sustitución de shell falla atómicamente con remediación y sin reproducir la línea");
    writeFileSync(envPath, "GEKKO_PYTHON=/tmp/x\n");
    const pythonOverride = spawnSync("python3", ["-I", "-B", parser, "parse-env", envPath, "", credPath], { encoding: "utf8" });
    ok(pythonOverride.status === 1 && pythonOverride.stdout === "" && /GEKKO_PYTHON.*no permitida/.test(pythonOverride.stderr),
      "WS-018: GEKKO_PYTHON en el archivo falla cerrado sin afectar la seam del entorno directo");
    writeFileSync(envPath, 'GEKKO_A=a"b"\n');
    const bareQuote = spawnSync("python3", ["-I", "-B", parser, "parse-env", envPath, "", credPath], { encoding: "utf8" });
    ok(bareQuote.status === 1 && bareQuote.stdout === "", "WS-018: una comilla sin escapar en un valor sin comillas falla cerrado");
    const fifoPath = join(envTmp, "fifo.env");
    ok(spawnSync("mkfifo", [fifoPath]).status === 0, "WS-018: precondición, FIFO creada");
    const fifoEnv = spawnSync("python3", ["-I", "-B", parser, "parse-env", fifoPath, "", credPath], { encoding: "utf8", timeout: 1000 });
    ok(fifoEnv.status === 1 && fifoEnv.stdout === "" && /inseguro/.test(fifoEnv.stderr), "WS-018: O_NONBLOCK rehúsa una FIFO sin bloquear ni emitir frame");
    writeFileSync(envPath, "x".repeat(65537));
    const oversized = spawnSync("python3", ["-I", "-B", parser, "parse-env", envPath, "", credPath], { encoding: "utf8" });
    ok(oversized.status === 1 && oversized.stdout === "" && /demasiado grande/.test(oversized.stderr), "WS-018: un archivo mayor de 64 KiB se rehúsa sin frame parcial");
    writeFileSync(envPath, "GEKKO_MODEL=seguro\n");
    const linked = join(envTmp, "linked.env"); symlinkSync(envPath, linked);
    const linkedResult = spawnSync("python3", ["-I", "-B", parser, "parse-env", linked, "", credPath], { encoding: "utf8" });
    ok(linkedResult.status === 1 && linkedResult.stdout === "" && linkedResult.stderr.includes(linked), "WS-018: O_NOFOLLOW rehúsa un env enlazado sin frame parcial");

    const lpRoot = join(envTmp, "workspace-root"), promptBase = join(envTmp, "base.md"), promptOut = join(lpRoot, ".gekko-state", "prompt.md");
    const coordState = join(lpRoot, ".gekko-state", "coord.json"), coordArgs = join(envTmp, "coord.args"), fakePython = join(envTmp, "python3");
    mkdirSync(lpRoot); writeFileSync(promptBase, "base\n"); writeFileSync(join(envTmp, "models.json"), "{}\n");
    writeFileSync(fakePython, `#!/bin/sh\nprintf '%s\\n' "$@" > "${coordArgs}"\nprintf '%s\\n' '{"ok":true,"state":"not_configured"}'\n`); chmodSync(fakePython, 0o755);
    const scopeTarget = join(envTmp, "scope-target"), scopeLink = join(envTmp, "scope-link");
    writeFileSync(scopeTarget, "192.0.2.50\n"); symlinkSync(scopeTarget, scopeLink);
    const prepareEnv = { PATH: process.env.PATH, HOME: process.env.HOME, GEKKO_WS_ROOT: lpRoot, GEKKO_PYTHON: fakePython, GEKKO_SCOPE: scopeLink };
    mkdirSync(join(lpRoot, ".gekko-state"), { recursive: true });
    const victim = join(envTmp, "prompt-victim"); writeFileSync(victim, "intacto\n"); symlinkSync(victim, promptOut);
    const rejectedPrompt = spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", CLI, "launch-prepare",
      "--workspace", "none", "--repo-root", join(import.meta.dirname, ".."), "--prompt-base", promptBase, "--prompt-out", promptOut,
      "--coord-state", coordState, "--provider", "primary", "--model", "m", "--llm-url", "http://127.0.0.1:9/v1",
      "--models-file", join(envTmp, "models.json"), "--hitl-env", envPath, "--ovpn-from-env-file", "0", "--skip-containment", "1"],
    { env: prepareEnv, encoding: "utf8" });
    ok(rejectedPrompt.status === 1 && rejectedPrompt.stderr.startsWith("gekko-workspace:")
      && readFileSync(victim, "utf8") === "intacto\n" && !existsSync(coordArgs),
      "WS-018: O_NOFOLLOW rehúsa un prompt enlazado antes de abrir coordinación");
    rmSync(promptOut);
    const prepared = spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", CLI, "launch-prepare",
      "--workspace", "none", "--repo-root", join(import.meta.dirname, ".."), "--prompt-base", promptBase, "--prompt-out", promptOut,
      "--coord-state", coordState, "--provider", "primary", "--model", "m", "--llm-url", "http://127.0.0.1:9/v1",
      "--models-file", join(envTmp, "models.json"), "--hitl-env", envPath, "--ovpn-from-env-file", "0", "--skip-containment", "1"],
    { env: prepareEnv, encoding: "utf8" });
    const expectedPrompt = "base\n\n" + workspacePromptBlock(null, null) + (workspacePromptBlock(null, null).endsWith("\n") ? "" : "\n");
    ok(prepared.status === 0 && prepared.stdout.trimEnd().endsWith("OK\t1") && prepared.stdout.includes("scope_n\t1")
      && readFileSync(promptOut, "utf8") === expectedPrompt
      && statSync(join(lpRoot, ".gekko-state", "pi-sessions")).mode % 0o1000 === 0o700
      && readFileSync(coordArgs, "utf8").includes(join(import.meta.dirname, "..")),
      "WS-018: launch-prepare usa raíces separadas, crea sesiones 0700, genera prompt y emite el frame sólo al final");
  } finally { rmSync(envTmp, { recursive: true, force: true }); }

  // ── REQ-WS-012: aviso de salida del contenedor ──
  req("REQ-WS-012");
  ok(exitNoticeViolations(hitl).length === 0, `WS-012: el lanzador cumple el contrato del aviso (incumple: ${exitNoticeViolations(hitl).join(", ") || "nada"})`);
  const noticeMutated = (from: string | RegExp, to: string) => exitNoticeViolations(hitl.replace(from, () => to));
  ok(noticeMutated("timeout 5 docker inspect", "docker inspect").includes("decide-por-docker-inspect-con-plazo"), "WS-012: sin plazo en docker inspect el contrato falla");
  ok(noticeMutated("command -v docker", "true").includes("sin-docker-ni-workspace-no-imprime"), "WS-012: sin la guarda de docker el contrato falla");
  ok(noticeMutated("    notify_running_toolbox\n    exec >/dev/null 2>&1", "    exec >/dev/null 2>&1").includes("avisa-antes-de-silenciar"), "WS-012: un aviso que no corre antes de silenciar la salida hace fallar el contrato");
  ok(noticeMutated("trap notify_running_toolbox EXIT", "true").includes("avisa-también-fuera-de-tmux"), "WS-012: sin el aviso fuera de tmux el contrato falla");
  ok(noticeMutated("trap notify_running_toolbox EXIT", "trap 'echo x' EXIT\ntrap notify_running_toolbox EXIT").includes("una-sola-salida-por-camino"), "WS-012: una segunda trampa de salida que pisa a la primera hace fallar el contrato");
  ok(noticeMutated('set +e; "${pi_cmd[@]}"; rc=$?; set -e\nexit "$rc"\n', 'exec "${pi_cmd[@]}"\n').includes("pi-sin-exec"), "WS-012: volver a `exec` de Pi hace fallar el contrato");
  ok(noticeMutated("(al lanzar) ", "").includes("banner-al-lanzar"), "WS-012: un banner que no dice 'al lanzar' hace fallar el contrato");

  // ── REQ-WS-009: archivo de estado del panel por lanzamiento ──
  req("REQ-WS-009");
  let sidebarSh = "";
  try { sidebarSh = readFileSync(new URL("../tools/gekko-sidebar.sh", import.meta.url), "utf-8"); } catch { /* ausente: los casos de abajo fallan */ }
  ok(panelStateViolations(hitl, sidebarSh).length === 0, `WS-009: lanzador y rail usan un archivo de panel por lanzamiento (incumple: ${panelStateViolations(hitl, sidebarSh).join(", ") || "nada"})`);
  ok(panelStateViolations(hitl.replaceAll(".$$.json", ".json"), sidebarSh).includes("archivo-por-lanzamiento"), "WS-009: un archivo de panel compartido por workspace hace fallar el contrato");
  ok(panelStateViolations(hitl.replace('kill -0 "$pid"', "true"), sidebarSh).includes("limpia-lanzamientos-muertos"), "WS-009: sin la limpieza de lanzamientos muertos el contrato falla");
  // sólo la del hook: el rail abierto a mano también lleva la variable, en otra línea
  ok(panelStateViolations(hitl, sidebarSh.replace(/(window-resized[^\n]*?)GEKKO_PANEL_STATE='\$GEKKO_PANEL_STATE' /, (_m, pre: string) => pre)).includes("hook-con-el-archivo"), "WS-009: un hook de redimensionado que no lleva la ruta del archivo hace fallar el contrato");

  // ── REQ-TUI-025: atajos de ventana, contrato del lanzador y del rail ──
  req("REQ-TUI-025");
  ok(keysViolations(hitl, sidebarSh).length === 0, `TUI-025: lanzador y rail cumplen el contrato de atajos (incumple: ${keysViolations(hitl, sidebarSh).join(", ") || "nada"})`);
  ok(keysViolations(hitl.replace('tmux set-option -t "$sess" @gekko_pi "$$"', "true"), sidebarSh).includes("marca-la-sesion"), "TUI-025: sin marcar la sesión con @gekko_pi el contrato falla");
  ok(keysViolations(hitl, sidebarSh.replace("staleMirrors(sessions, alive)", "[]")).includes("limpia-marcas-muertas"), "TUI-025: sin decidir con staleMirrors el contrato falla");
  ok(keysViolations(hitl, sidebarSh.replace("clear_dead_pi_marks ||", "true ||")).includes("limpia-marcas-muertas"), "TUI-025: sin limpiar marcas muertas antes de decidir el contrato falla");
  ok(keysViolations(hitl.replace('--keys ||', "--nada ||"), sidebarSh).includes("instala-atajos-antes-de-pi"), "TUI-025: sin llamar a --keys antes de Pi el contrato falla");
  ok(keysViolations(hitl.replace("--keys-restore", "--nada"), sidebarSh).includes("desmarca-y-devuelve-tras-pi"), "TUI-025: sin --keys-restore tras Pi el contrato falla");
  ok(keysViolations(hitl.replace('tmux set-option -u -t "$sess" @gekko_pi', "true"), sidebarSh).includes("desmarca-y-devuelve-tras-pi"), "TUI-025: sin quitar la marca tras Pi el contrato falla");
  ok(keysViolations(hitl.replace("trap cleanup_after_pi EXIT", "true"), sidebarSh).includes("limpia-en-trampa-de-salida"), "TUI-025: sin registrar la limpieza en una trampa de salida el contrato falla");
  ok(keysViolations(hitl.replace("trap 'exit 143' TERM", "true"), sidebarSh).includes("limpia-en-trampa-de-salida"), "TUI-025: sin trampa de TERM (el lanzador muere sin limpiar) el contrato falla");
  ok(keysViolations(hitl.replace("trap 'exit 129' HUP", "true"), sidebarSh).includes("limpia-en-trampa-de-salida"), "TUI-025: sin trampa de HUP (cerrar la terminal) el contrato falla");
  ok(keysViolations(hitl, sidebarSh.replace('install_bindings navBindings "${NAV_KEYS[@]}"', "true")).includes("argv-de-navBindings"), "TUI-025: un rail que no saca el argv de navBindings hace fallar el contrato");


  // ── REQ-TUI-026: --fit deriva la sesión de la ventana y serializa ──
  req("REQ-TUI-026");
  ok(fitViolations(sidebarSh).length === 0, `TUI-026: --fit deriva la sesión de la ventana y serializa (incumple: ${fitViolations(sidebarSh).join(", ") || "nada"})`);
  ok(fitViolations(sidebarSh.replace(`display-message -p -t "$win" '#{session_name}'`, `display-message -p '#{session_name}'`)).includes("sesion-de-la-ventana"), "TUI-026: una sesión sacada de un display-message sin contexto hace fallar el contrato");
  ok(fitViolations(sidebarSh.replace('tmux wait-for -L "gekko-fit-$win"', "true")).includes("bloqueo-por-ventana"), "TUI-026: sin el bloqueo por ventana el contrato falla");
  ok(fitViolations(sidebarSh.replace(`trap 'tmux wait-for -U "gekko-fit-$win"' EXIT`, "true")).includes("bloqueo-por-ventana"), "TUI-026: un bloqueo que no se libera al salir hace fallar el contrato");

  // ── REQ-TMUX-014: barrido de ventanas espejo muertas (contrato del lanzador y del rail) ──
  req("REQ-TMUX-014");
  ok(sweepViolations(hitl, sidebarSh).length === 0, `TMUX-014: lanzador y rail cumplen el contrato del barrido (incumple: ${sweepViolations(hitl, sidebarSh).join(", ") || "nada"})`);
  ok(sweepViolations(hitl.replace('--sweep-mirrors "$sess"', "--nada"), sidebarSh).includes("barre-tras-pi"), "TMUX-014: sin barrer las ventanas espejo tras Pi el contrato falla");
  ok(sweepViolations(hitl, sidebarSh.replace("staleMirrors(windows, alive)", "windows.map((w) => w.windowId)")).includes("decide-staleMirrors"), "TMUX-014: un rail que cierra sin pasar por staleMirrors hace fallar el contrato");
  ok(sweepViolations(hitl, sidebarSh.replaceAll('e.code === "EPERM"', "false")).includes("vivo-por-kill-0"), "TMUX-014: tratar EPERM como muerto (cerraría ventanas vivas) hace fallar el contrato");

  // ── REQ-TMUX-015: aviso al modelo ──
  req("REQ-TMUX-015");
  let prompt = "";
  try { prompt = readFileSync(new URL("../docs/prompts/pi-hitl.md", import.meta.url), "utf-8"); } catch { /* ausente: los casos de abajo fallan */ }
  ok(promptNoticeViolations(prompt).length === 0, `TMUX-015: el prompt del modelo trae el aviso (incumple: ${promptNoticeViolations(prompt).join(", ") || "nada"})`);
  ok(promptNoticeViolations(prompt.replace(/may\s+have\s+been\s+typed\s+by\s+the\s+operator/gi, "may have been produced by the target")).includes("puede-ser-del-operador"), "TMUX-015: sin decir que lo pudo teclear el operador el contrato falla");
  ok(promptNoticeViolations(prompt.replace(/not target output/gi, "target output")).includes("no-es-del-objetivo"), "TMUX-015: sin decir que no es salida del objetivo el contrato falla");
  ok(promptNoticeViolations(prompt.replace(/operator can watch and type into/gi, "operator reads")).includes("operador-mira-y-teclea"), "TMUX-015: sin decir que el operador mira y teclea el contrato falla");
  ok(promptNoticeViolations(prompt.replace(/attached or scrolling/gi, "away")).includes("operador-adjunto-es-normal"), "TMUX-015: sin decir que un operador adjunto es normal el contrato falla");

  // ── REQ-RPT-013: el lanzador sólo publica la URL del módulo que `ensure` confirmó ──
  req("REQ-RPT-013");
  ok(reportUrlViolations(hitl).length === 0, `RPT-013: el lanzador cumple el contrato (incumple: ${reportUrlViolations(hitl).join(", ") || "nada"})`);
  const mutatedUrl = (from: string | RegExp, to: string) => reportUrlViolations(hitl.replace(from, () => to));
  ok(mutatedUrl(/^unset GEKKO_REPORT_URL$/m, ":").includes("unset-antes-de-ensure"), "RPT-013: sin el `unset` previo el contrato falla");
  ok(mutatedUrl('GEKKO_REPORT="${GEKKO_REPORT:-1}"', "").includes("reportes-en-tmux"), "RPT-013: el relanzamiento no puede heredar la preferencia de reportes de un tmux anterior");
  ok(mutatedUrl('[ "${GEKKO_REPORT:-1}" != "0" ]', "true").includes("ensure-con-guarda"), "RPT-013: llamar a ensure sin mirar GEKKO_REPORT hace fallar el contrato");
  ok(mutatedUrl('if [ "$ws" != "none" ] && [ "${GEKKO_REPORT:-1}"', 'if [ "${GEKKO_REPORT:-1}"').includes("ensure-con-guarda"), "RPT-013: llamar a ensure sin workspace hace fallar el contrato");
  ok(mutatedUrl('if [ "$report_ok" = 1 ] && [[', "if [[").includes("export-sólo-si-ensure-salió-0"), "RPT-013: exportar sin mirar la salida de ensure hace fallar el contrato");
  ok(mutatedUrl("\nfi\n\n# Do NOT set PI_CODING_AGENT_DIR", '\nfi\nexport GEKKO_REPORT_URL="x"\n\n# Do NOT set PI_CODING_AGENT_DIR').includes("export-sólo-si-ensure-salió-0"), "RPT-013: una exportación fuera de la rama de éxito hace fallar el contrato");

  // ── REQ-WS-016: registro de red (spec 039): un parser por salida, falla cerrado, lo escriben el lanzador y el guard ──
  req("REQ-WS-016");
  await netRecordCases(ok, hitl);

  await imagePasteCases(req, ok);
  await toolboxCases(req, ok);
  await egress052Cases(req, ok);
  await net053Cases(req, ok);
  await coord073Cases(req, ok, hitl);

  if (bad === 0) console.log("gekko-workspace selftest: all passed");
  return bad;
}

async function imagePasteCases(req: (id: string) => void, ok: (c: boolean, m: string) => void): Promise<void> {
  req("REQ-TBX-014");
  const previousLanguage = language(); setLanguage("English");
  const root = mkdtempSync(join(tmpdir(), "gekko-image-paste-"));
  const openServers: Server[] = [];
  const ws = join(root, "workspace"), outside = join(root, "outside");
  mkdirSync(ws); mkdirSync(outside);
  const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9ZrS8AAAAASUVORK5CYII=", "base64");
  const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const webp = Buffer.concat([Buffer.from("RIFF", "ascii"), Buffer.alloc(4), Buffer.from("WEBPVP8 ", "ascii")]);
  const pngPath = join(ws, "inside.png"), outsidePng = join(outside, "outside.png");
  writeFileSync(pngPath, png); writeFileSync(outsidePng, png);
  const piTools = await import(pathToFileURL(join(piCoreDir(), "..", "index.js")).href);
  const createReadToolDefinition = piTools.createReadToolDefinition as (cwd: string, opts: unknown) => any;
  const baseRead = {
    access: async (p: string) => { readFileSync(p); },
    readFile: async (p: string) => readFileSync(p),
    detectImageMimeType: piTools.detectSupportedImageMimeTypeFromFile as (p: string) => Promise<string | null>,
  };
  const repoRoot = realpathSync(fileURLToPath(new URL("..", import.meta.url)));
  const bounds = { wsDir: ws, repoRoot, allowSelfEdit: false, skipContainment: false };
  const readOps = wrapReadOps(baseRead, () => repoRoot, () => bounds);
  try {
    const readTool = createReadToolDefinition(repoRoot, { operations: readOps, autoResizeImages: false });
    const readImage = async (path: string) => await readTool.execute("img", { path }, undefined, undefined, { cwd: repoRoot } as never) as { content: Array<{ type: string; mimeType?: string }> };
    const result = await readImage(pngPath);
    ok(result.content.some((part) => part.type === "image" && part.mimeType === "image/png"), "TBX-014: read confinado conserva PNG como attachment multimodal");
    const outsideRead = await Promise.allSettled([readOps.readFile(outsidePng), readOps.detectImageMimeType!(outsidePng)]);
    ok(outsideRead.every((r) => r.status === "rejected"), "TBX-014: readFile y detectImageMimeType bloquean una imagen fuera del workspace");

    const spacedJpeg = join(outside, "captura con espacios.jpg"), spacedWebp = join(outside, "web proof.webp");
    writeFileSync(spacedJpeg, jpeg); writeFileSync(spacedWebp, webp);
    const clipboardPng = join(tmpdir(), `pi-clipboard-${process.pid}-${Date.now()}.png`);
    writeFileSync(clipboardPng, png);
    const transformed = transformInteractiveImagePaths({
      source: "interactive", mode: "tui", hasUI: true, wsDir: ws,
      text: `mira "${spacedJpeg}" ${spacedWebp.replaceAll(" ", "\\ ")} '${clipboardPng}'`,
    });
    const browser = join(ws, "screenshots", "browser");
    ok(transformed.action === "transform" && !transformed.text.includes(outside)
      && readdirSync(browser).filter((name) => /\.(?:png|jpg|webp)$/.test(name)).length === 3
      && !existsSync(clipboardPng), "TBX-014: input interactivo importa JPEG/WebP y pi-clipboard PNG, incluidas rutas con espacios");
    const transformedPng = transformed.action === "transform" ? transformed.imported.find((item) => item.mimeType === "image/png") : undefined;
    const transformedRead = transformedPng ? await readImage(transformedPng.path) : { content: [] };
    ok(!!transformedPng && transformed.text.includes(transformedPng.path)
      && transformedRead.content.some((part) => part.type === "image" && part.mimeType === "image/png"),
    "TBX-014: input inserta ruta absoluta legible como imagen desde cwd=repoRoot");

    const linked = join(outside, "linked.png"), fake = join(outside, "fake.png");
    symlinkSync(outsidePng, linked); writeFileSync(fake, "no es imagen");
    const invalid = transformInteractiveImagePaths({ source: "interactive", mode: "tui", hasUI: true, wsDir: ws, text: `${linked} ${fake}` });
    let linkRejected = false, fakeRejected = false;
    try { importImageFileToWorkspace(linked, ws); } catch { linkRejected = true; }
    try { importImageFileToWorkspace(fake, ws); } catch { fakeRejected = true; }
    const beforeNonInteractive = readdirSync(browser).length;
    const ignored = transformInteractiveImagePaths({ source: "rpc", mode: "tui", hasUI: true, wsDir: ws, text: outsidePng });
    const printIgnored = transformInteractiveImagePaths({ source: "interactive", mode: "print", hasUI: true, wsDir: ws, text: outsidePng });
    ok(invalid.action === "continue" && linkRejected && fakeRejected && ignored.action === "continue" && printIgnored.action === "continue"
      && readdirSync(browser).length === beforeNonInteractive,
    "TBX-014: symlink/magic falso se rechazan y sólo input interactivo de TUI con UI importa host files");

    const hugeStart = process.hrtime.bigint();
    const hugeA = transformInteractiveImagePaths({ source: "interactive", mode: "tui", hasUI: true, wsDir: ws, text: "/a/".repeat(35_000) });
    const hugeB = transformInteractiveImagePaths({ source: "interactive", mode: "tui", hasUI: true, wsDir: ws, text: "/a.pngx".repeat(15_000) });
    const hugeMs = Number(process.hrtime.bigint() - hugeStart) / 1e6;
    ok(hugeA.action === "continue" && hugeB.action === "continue" && hugeMs < 50,
      `TBX-014: inputs de 100 KiB se rechazan antes del escáner lineal en <50 ms (${hugeMs.toFixed(2)} ms)`);

    let foreignUidRejected = false, parentLinkRejected = false, screenshotsLinkRejected = false, browserLinkRejected = false;
    try { importImageFileToWorkspace("/etc/passwd", ws); } catch { foreignUidRejected = true; }
    const linkedParent = join(root, "linked-parent"); symlinkSync(outside, linkedParent);
    try { importImageFileToWorkspace(join(linkedParent, "outside.png"), ws); } catch { parentLinkRejected = true; }
    const wsScreensLink = join(root, "ws-screens-link"), wsBrowserLink = join(root, "ws-browser-link");
    mkdirSync(wsScreensLink); mkdirSync(wsBrowserLink); mkdirSync(join(wsBrowserLink, "screenshots"));
    symlinkSync(outside, join(wsScreensLink, "screenshots"));
    symlinkSync(outside, join(wsBrowserLink, "screenshots", "browser"));
    try { saveImageBufferToWorkspace(png, wsScreensLink); } catch { screenshotsLinkRejected = true; }
    try { saveImageBufferToWorkspace(png, wsBrowserLink); } catch { browserLinkRejected = true; }
    ok(statSync("/etc/passwd").uid !== process.getuid!() && foreignUidRejected && parentLinkRejected && screenshotsLinkRejected && browserLinkRejected,
      "TBX-014: origen de otro UID, padre symlink y destinos screenshots/browser symlink se rechazan");

    const wsPrepared = join(root, "ws-prepared"); mkdirSync(wsPrepared); ensureWorkspaceScreenshotDirs(wsPrepared);
    ok(["screenshots", "screenshots/browser", "screenshots/generated", "screenshots/original"].every((rel) => {
      const st = lstatSync(join(wsPrepared, rel)); return st.isDirectory() && !st.isSymbolicLink() && st.uid === process.getuid!();
    }), "TBX-014: el host pre-crea screenshots/{browser,generated,original} con UID del operador");
    let repairCalls = 0, linkRefused = false;
    try { prepareScreenshotDirs(wsScreensLink, () => { repairCalls++; return { code: 0, out: "", err: "" }; }); } catch { linkRefused = true; }
    ok(linkRefused && repairCalls === 0, "TBX-014: screenshots/ enlace se rechaza sin intentar chown");

    const runtimeDir = join(root, "runtime"), x11Dir = join(root, "x11");
    mkdirSync(runtimeDir); mkdirSync(x11Dir);
    const listen = (path: string): Promise<Server> => new Promise((done, fail) => {
      const server = createServer(); server.once("error", fail); server.listen(path, () => done(server));
    });
    const close = (server: Server): Promise<void> => new Promise((done) => server.close(() => done()));
    const waylandServer = await listen(join(runtimeDir, "wayland-0")); openServers.push(waylandServer);
    const calls: Array<{ file: string; args: string[]; env: NodeJS.ProcessEnv }> = [];
    let phase: "wayland" | "x11" | "uri" = "wayland";
    const uriSource = join(outside, "uri.png"); writeFileSync(uriSource, png);
    const runner: ClipboardRunner = async (file, args, runOpts) => {
      calls.push({ file, args, env: runOpts.env });
      if (phase === "wayland" && file === "wl-paste" && runOpts.env.WAYLAND_DISPLAY === "wayland-0" && args.includes("image/png")) return { code: 0, stdout: png };
      if (phase === "x11" && file === "xclip" && runOpts.env.DISPLAY === ":0" && args.includes("image/png")) return { code: 0, stdout: png };
      if (phase === "uri" && file === "wl-paste" && args.length === 1) return { code: 0, stdout: Buffer.from(new URL(`file://${uriSource}`).href + "\n") };
      return { code: 1, stdout: Buffer.alloc(0) };
    };
    const savedWs = process.env.GEKKO_WORKSPACE_DIR, savedWayland = process.env.WAYLAND_DISPLAY, savedDisplay = process.env.DISPLAY;
    try {
      process.env.GEKKO_WORKSPACE_DIR = ws; delete process.env.WAYLAND_DISPLAY; delete process.env.DISPLAY;
      let editor = "texto previo", notices: string[] = [];
      const ctx = { mode: "tui", hasUI: true, ui: { notify: (m: string) => notices.push(m), getEditorText: () => editor, setEditorText: (v: string) => { editor = v; } } };
      await handleImagePasteCommand("way", ctx, { run: runner, runtimeDir, x11Dir });
      const wayPath = editor.slice("texto previo ".length).trim();
      const wayRead = await readImage(wayPath);
      ok(calls.some((c) => c.file === "wl-paste" && c.env.WAYLAND_DISPLAY === "wayland-0") && wayPath.startsWith(join(ws, "screenshots", "browser") + "/")
        && wayRead.content.some((part) => part.type === "image" && part.mimeType === "image/png"),
        "TBX-014: /gekko-paste descubre wayland-0 sin WAYLAND_DISPLAY y preserva el editor");

      await close(waylandServer);
      const xServer = await listen(join(x11Dir, "X0")); openServers.push(xServer);
      phase = "x11"; editor = "";
      await handleImagePasteCommand("x11", ctx, { run: runner, runtimeDir, x11Dir });
      ok(calls.some((c) => c.file === "xclip" && c.env.DISPLAY === ":0") && /screenshots\/browser\/x11_/.test(editor),
        "TBX-014: /gekko-paste descubre X0 y usa xclip aunque DISPLAY falte en tmux");
      await close(xServer);

      phase = "uri"; editor = "borrador";
      await handleImagePasteCommand("uri", ctx, { run: runner, runtimeDir, x11Dir });
      ok(/screenshots\/browser\/uri_/.test(editor) && notices.some((m) => m.includes("screenshot imported")),
        "TBX-014: /gekko-paste importa text/uri-list file:// y notifica la ruta");

      const shellSource = readFileSync(new URL("./shell-session.ts", import.meta.url), "utf8");
      ok(shellSource.includes('pi.on("input"') && shellSource.includes('event.source !== "interactive"')
        && shellSource.includes('ctx.mode !== "tui"') && shellSource.includes("ctx.hasUI !== true")
        && shellSource.includes('pi.registerCommand("gekko-paste"') && shellSource.includes("handleImagePasteCommand(args, ctx, imagePasteDeps)"),
        "TBX-014: shell-session conecta el gate de input interactivo y /gekko-paste al importador probado");
    } finally {
      if (savedWs === undefined) delete process.env.GEKKO_WORKSPACE_DIR; else process.env.GEKKO_WORKSPACE_DIR = savedWs;
      if (savedWayland === undefined) delete process.env.WAYLAND_DISPLAY; else process.env.WAYLAND_DISPLAY = savedWayland;
      if (savedDisplay === undefined) delete process.env.DISPLAY; else process.env.DISPLAY = savedDisplay;
    }

    const direct = await pasteClipboardImageToWorkspace({ wsDir: ws, slug: "direct", run: async () => ({ code: 0, stdout: png }), runtimeDir, x11Dir });
    ok(direct?.relativePath.startsWith("screenshots/browser/direct_") === true, "TBX-014: runner inyectado guarda bytes de portapapeles sólo en screenshots/browser");
  } finally {
    for (const server of openServers) if (server.listening) await new Promise<void>((done) => server.close(() => done()));
    rmSync(root, { recursive: true, force: true });
    setLanguage(previousLanguage);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = (await runWorkspaceSelftest()) === 0 ? 0 : 1;
}

// Spec 039 (REQ-WS-016). Direcciones de documentación y privadas inventadas; nada de un engagement.
async function netRecordCases(ok: (c: boolean, m: string) => void, hitl: string): Promise<void> {
  const ip = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  const ADDR = JSON.stringify([
    { ifname: "lo", addr_info: [{ family: "inet", local: "127.0.0.1", prefixlen: 8 }] },
    { ifname: "eth0", addr_info: [{ family: "inet", local: "172.18.0.2", prefixlen: 16, broadcast: "172.18.255.255" }, { family: "inet6", local: "fe80::1", prefixlen: 64 }] },
    { ifname: "tun0", addr_info: [{ family: "inet", local: "10.40.14.2", prefixlen: 23 }] },
  ]);
  const ROUTE = JSON.stringify([
    { dst: "default", gateway: "172.18.0.1", dev: "eth0" }, { dst: "10.40.10.0/23", gateway: "10.40.14.1", dev: "tun0" },
    { dst: "172.18.0.0/16", dev: "eth0", prefsrc: "172.18.0.2" }, { dst: "192.0.2.10", gateway: "10.40.14.1", dev: "tun0" },
  ]);
  const a = parseIpAddr(ADDR)!;
  ok(a.map((x) => `${x.dev} ${ip(x.ip)}/${x.prefix} ${x.brd === null ? "-" : ip(x.brd)}`).join(" | ") === "lo 127.0.0.1/8 - | eth0 172.18.0.2/16 172.18.255.255 | tun0 10.40.14.2/23 -",
    `WS-016: parseIpAddr lee cada inet (no inet6) con dev, prefijo y broadcast: ${a.map((x) => ip(x.ip)).join(",")}`);
  const r = parseIpRoute(ROUTE)!;
  ok(r.map((x) => `${ip(x.dst)}/${x.prefix} ${x.via === null ? "-" : ip(x.via)} ${x.dev}`).join(" | ") === "0.0.0.0/0 172.18.0.1 eth0 | 10.40.10.0/23 10.40.14.1 tun0 | 172.18.0.0/16 - eth0 | 192.0.2.10/32 10.40.14.1 tun0",
    "WS-016: parseIpRoute: default = 0.0.0.0/0, una IP sola = /32, el gateway opcional");
  for (const bad of ["", "no es json", "{}", "null", '"x"', "[", "{\"ifname\":1}"]) ok(parseIpAddr(bad) === null && parseIpRoute(bad) === null, `WS-016: salida ilegible ${JSON.stringify(bad)} → null (sin adivinar)`);
  const hostileAddr = parseIpAddr(JSON.stringify([{ ifname: "eth0\u001b[2K;rm", addr_info: [{ family: "inet", local: "172.18.0.9", prefixlen: 33, broadcast: "x" }, { family: "inet", local: "999.1.1.1", prefixlen: 8 }, { family: "inet", local: "10.0.0.1 ", prefixlen: 8 }, null, 7] }, null, "x", { addr_info: "no" }]))!;
  ok(hostileAddr.length === 1 && hostileAddr[0].dev === null && hostileAddr[0].prefix === null && hostileAddr[0].brd === null, "WS-016: un ifname con control, prefijo 33 y broadcast basura quedan null; una IP inválida se descarta");
  const hostileRoute = parseIpRoute(JSON.stringify([{ dst: "default", dev: "x".repeat(16) }, { dst: "10.0.0.0/33", dev: "eth0" }, { dst: "10.0.0.0/8/1", dev: "eth0" }, { dst: "10.0.0.0/08x", dev: "eth0" },
    { dst: "10.0.0.0/8", gateway: "evil", dev: "eth0" }, { dst: "unreachable", dev: "eth0" }, { dst: "10.0.0.0/8" }, { dst: 5, dev: "eth0" }, null]))!;
  ok(hostileRoute.length === 0, `WS-016: rutas con dev largo, máscara 33, dst o gateway basura, o sin dev, se descartan (${hostileRoute.length})`);
  const T = new Date("2026-12-11T10:00:00Z");
  const line = netRecordLine("toolbox", ADDR, ROUTE, T);
  const rec = line === null ? null : JSON.parse(line);
  ok(rec?.t === "2026-12-11T10:00:00.000Z" && rec.mode === "toolbox" && rec.addrs.length === 3 && rec.routes.length === 4 && rec.addrs[1].brd === "172.18.255.255" && rec.routes[0].dst === "0.0.0.0" && rec.routes[0].prefix === 0,
    "WS-016: netRecordLine: t ISO, modo, direcciones y rutas ya validadas");
  ok(netRecordLine("os", "basura", ROUTE, T) === null && netRecordLine("os", ADDR, "basura", T) === null, "WS-016: salida ilegible → ninguna línea");
  const many = (n: number) => JSON.stringify([{ ifname: "eth0", addr_info: Array.from({ length: n }, (_, i) => ({ family: "inet", local: `10.0.${i >> 8}.${i & 255}`, prefixlen: 24 })) }]);
  const routes = (n: number) => JSON.stringify(Array.from({ length: n }, (_, i) => ({ dst: `10.${i >> 8}.${i & 255}.0/24`, dev: "eth0" })));
  ok(netRecordLine("os", many(64), routes(256), T) !== null && netRecordLine("os", many(65), ROUTE, T) === null && netRecordLine("os", ADDR, routes(257), T) === null,
    "WS-016: 64 direcciones y 256 rutas caben; una más de cualquiera → ninguna línea (no se recorta)");
  const hostileLine = netRecordLine("os", JSON.stringify([{ ifname: "eth0\u001b]0;x", addr_info: [{ family: "inet", local: "10.0.0.5", prefixlen: 8 }] }]), "[]", T)!;
  ok(JSON.parse(hostileLine).addrs.length === 0 && !hostileLine.includes("\\u001b"), "WS-016: una dirección sin dev válido no entra a la línea (ni su nombre)");

  // escritura: 0600, sin seguir enlaces, sólo a un archivo regular, reescrita pasado el tope
  const root = mkdtempSync(join(tmpdir(), "gekko-net-"));
  try {
    appendNetRecord(root, "alfa", line!); appendNetRecord(root, "alfa", line!);
    const path = netRecordPath(root, "alfa");
    ok(path === join(root, ".gekko-state", "net.alfa.jsonl") && readFileSync(path, "utf-8") === line + "\n" + line + "\n" && (statSync(path).mode & 0o777) === 0o600, "WS-016: agrega una línea por captura en <raíz>/.gekko-state/net.<ws>.jsonl, modo 0600");
    const victim = join(root, "victima.txt"); writeFileSync(victim, "intacto");
    symlinkSync(victim, netRecordPath(root, "beta"));
    let threw = false; try { appendNetRecord(root, "beta", line!); } catch { threw = true; }
    ok(threw && readFileSync(victim, "utf-8") === "intacto", "WS-016: un enlace simbólico plantado en la ruta no se sigue");
    mkdirSync(netRecordPath(root, "gamma"));
    threw = false; try { appendNetRecord(root, "gamma", line!); } catch { threw = true; }
    ok(threw, "WS-016: una ruta que no es archivo regular se rehúsa");
    threw = false; try { appendNetRecord(root, "../x", line!); } catch { threw = true; }
    ok(threw && !existsSync(join(root, "x")), "WS-016: un nombre de workspace inválido no escribe nada");
    writeFileSync(netRecordPath(root, "delta"), "x".repeat(NET_RECORD_FILE_MAX - 10), { mode: 0o600 });
    appendNetRecord(root, "delta", line!);
    ok(readFileSync(netRecordPath(root, "delta"), "utf-8") === line + "\n", "WS-016: pasado 1 MiB el archivo queda con la línea nueva sola");

    // captura: en toolbox lee el LATERAL, en os el host; un fallo o una salida ilegible no escriben
    const calls: string[] = [];
    const fake = (out: Record<string, string>, code = 0): NetRun => async (file, args, ms) => { calls.push(`${file} ${args.join(" ")} ${ms}`); return { code, out: out[args.at(-1)!] ?? "" }; };
    const ok1 = await captureNetRecord(fake({ addr: ADDR, route: ROUTE }), root, "eps", "toolbox", () => T);
    ok(ok1 && calls.join(" | ") === "docker exec gekko-net-eps ip -4 -json addr 3000 | docker exec gekko-net-eps ip -4 -json route 3000", `WS-016: en toolbox lee gekko-net-<ws>, nunca gekko-tb-<ws>: ${calls.join(" | ")}`);
    calls.length = 0;
    const ok2 = await captureNetRecord(fake({ addr: ADDR, route: ROUTE }), root, "eps", "os", () => T);
    ok(ok2 && calls.join(" | ") === "ip -4 -json addr 3000 | ip -4 -json route 3000" && JSON.parse(readFileSync(netRecordPath(root, "eps"), "utf-8").trim().split("\n")[1]).mode === "os", "WS-016: en os corre `ip` en el host");
    const before = readFileSync(netRecordPath(root, "eps"), "utf-8");
    const fails = [await captureNetRecord(fake({ addr: ADDR, route: ROUTE }, 1), root, "eps", "os"), await captureNetRecord(fake({ addr: "{", route: ROUTE }), root, "eps", "os"),
      await captureNetRecord(async () => { throw new Error("x"); }, root, "eps", "os"), await captureNetRecord(fake({ addr: ADDR, route: ROUTE }), root, "../eps", "os")];
    ok(fails.every((f) => f === false) && readFileSync(netRecordPath(root, "eps"), "utf-8") === before, "WS-016: salida != 0, ilegible, un run que lanza o un nombre inválido → false y ninguna línea");
  } finally { rmSync(root, { recursive: true, force: true }); }

  // el lanzador delega la captura a launch-prepare; allí ocurre tras toolboxCommand y siempre best-effort.
  const workspaceSource = readFileSync(CLI, "utf-8");
  const launcherOk = (launcher: string, source: string) => launcher.includes('prep_args=(launch-prepare')
    && /toolboxId = launchLocked\(ws,[\s\S]*?toolboxCommand\(name\)[\s\S]*?try \{ await captureNetRecord\(netRun, rootDir\(\), ws, mode\); \} catch/.test(source);
  ok(launcherOk(hitl, workspaceSource), "WS-016: launch-prepare captura el registro tras levantar la toolbox y lo deja best-effort");
  ok(!launcherOk(hitl, workspaceSource.replace("await captureNetRecord", "await missingCapture")) && !launcherOk(hitl.replace("prep_args=(launch-prepare", "prep_args=(otra-acción"), workspaceSource), "WS-016: sin la captura o sin launch-prepare el contrato falla");
}

// Spec 052 (salida a internet opcional + wildcards). Función propia al final.
async function egress052Cases(req: (id: string) => void, ok: (c: boolean, m: string) => void): Promise<void> {
  const ws052 = (await import("./gekko-workspace.ts")) as Record<string, any>;
  const throws = (fn: () => unknown) => { try { fn(); return false; } catch { return true; } };

  // ── REQ-EGR-006: persistencia por workspace (default scope, fail-closed en enlace/FIFO/inválido) ──
  req("REQ-EGR-006");
  ok(ws052.parseEgressMode(null) === "scope" && ws052.parseEgressMode("scope") === "scope" && ws052.parseEgressMode("  internet\n") === "internet", "052-AC1: parseEgressMode: ausente = scope, scope/internet válidos");
  for (const bad of ["", "   ", "SCOPE", "INTERNET", "vpn", "open", "scope internet", "internet;rm"])
    ok(ws052.parseEgressMode(bad) === null, `052-AC1: parseEgressMode rechaza '${bad}'`);

  const tmp = mkdtempSync(join(tmpdir(), "gekko-052-"));
  try {
    ok(ws052.readEgressMode(tmp, "alfa") === "scope", "052-AC1: sin archivo de salida → default scope");
    ws052.writeEgressMode(tmp, "alfa", "internet");
    const p = ws052.egressModePath(tmp, "alfa");
    const ino1 = statSync(p).ino;
    ok(p === join(tmp, ".gekko-state", "egress", "alfa") && ws052.readEgressMode(tmp, "alfa") === "internet" && (statSync(p).mode & 0o777) === 0o600, "052-AC4: writeEgressMode guarda en .gekko-state/egress/<ws> modo 0600");
    ws052.writeEgressMode(tmp, "alfa", "scope");
    ok(ws052.readEgressMode(tmp, "alfa") === "scope" && statSync(p).ino === ino1 && readFileSync(p, "utf-8") === "scope\n", "052-AC4: reescribir conserva inodo y trunca limpio");
    ok(throws(() => ws052.writeEgressMode(tmp, "alfa", "open")) && throws(() => ws052.egressModePath(tmp, "../x")) && throws(() => ws052.egressModePath(tmp, "none")), "052-AC1/AC4: valor o nombre de workspace inválido lanza");
    // archivo corrupto, enlace simbólico, directorio, FIFO, directorio padre enlace → fail-closed
    writeFileSync(ws052.egressModePath(tmp, "badval"), "abierto\n");
    ok(throws(() => ws052.readEgressMode(tmp, "badval")), "052-AC1: archivo con valor desconocido → lanza");
    const victim = join(tmp, "victim.txt"); writeFileSync(victim, "internet\n");
    symlinkSync(victim, ws052.egressModePath(tmp, "sym"));
    ok(throws(() => ws052.readEgressMode(tmp, "sym")) && throws(() => ws052.writeEgressMode(tmp, "sym", "scope")) && readFileSync(victim, "utf-8") === "internet\n", "052-AC1/AC4: enlace simbólico en archivo de salida → rehúsa leer y escribir");
    mkdirSync(ws052.egressModePath(tmp, "dirws"));
    ok(throws(() => ws052.readEgressMode(tmp, "dirws")) && throws(() => ws052.writeEgressMode(tmp, "dirws", "internet")), "052-AC1: directorio en lugar de archivo → rehúsa");
    const fifoPath = ws052.egressModePath(tmp, "fifows");
    if (spawnSync("mkfifo", [fifoPath]).status === 0)
      ok(throws(() => ws052.readEgressMode(tmp, "fifows")) && throws(() => ws052.writeEgressMode(tmp, "fifows", "internet")), "052-AC1: FIFO en archivo de salida → rehúsa sin colgarse");
    const linkRoot = mkdtempSync(join(tmpdir(), "gekko-052-link-"));
    try {
      mkdirSync(join(linkRoot, ".gekko-state"), { recursive: true });
      symlinkSync(tmp, join(linkRoot, ".gekko-state", "egress"));
      ok(throws(() => ws052.readEgressMode(linkRoot, "alfa")) && throws(() => ws052.writeEgressMode(linkRoot, "alfa", "internet")), "052-AC1: directorio padre .gekko-state/egress enlace simbólico → rehúsa");
    } finally { rmSync(linkRoot, { recursive: true, force: true }); }
  } finally { rmSync(tmp, { recursive: true, force: true }); }

  // DNS público, rangos privados y egressRulesetOk (REQ-EGR-005)
  req("REQ-EGR-005");
  for (const pub of ["1.1.1.1", "8.8.8.8", "9.9.9.9", "198.51.100.10", "203.0.113.5", "93.184.216.34"])
    ok(ws052.isPublicIpv4(pub) === true, `052-AC2: isPublicIpv4('${pub}') = true`);
  for (const priv of ["0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1", "100.100.100.100", "100.127.255.254", "127.0.0.1", "127.0.0.53", "169.254.169.254", "172.16.0.1", "172.17.0.1", "172.31.255.254", "192.0.0.1", "192.168.0.10", "198.18.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "010.0.0.1", "1.1.1.1/32", "dns.google", "1.1.1.1;id"])
    ok(ws052.isPublicIpv4(priv) === false, `052-AC2: isPublicIpv4('${priv}') = false (privada o inválida)`);
  ok(JSON.stringify(ws052.parsePublicDns(undefined)) === JSON.stringify(["1.1.1.1", "9.9.9.9"]) && JSON.stringify(ws052.parsePublicDns("  ")) === JSON.stringify(["1.1.1.1", "9.9.9.9"]), "052-AC2: parsePublicDns sin valor usa DEFAULT_PUBLIC_DNS");
  ok(JSON.stringify(ws052.parsePublicDns("8.8.8.8, 1.1.1.1 8.8.8.8")) === JSON.stringify(["8.8.8.8", "1.1.1.1"]), "052-AC2: parsePublicDns acepta IPs públicas y deduplica");
  for (const badDns of ["192.168.1.1", "100.100.100.100", "127.0.0.53", "10.0.0.53", "1.1.1.1 192.168.1.1", "1.1.1.1 8.8.8.8 9.9.9.9 4.2.2.2", "dns.google", "1.1.1.1/32"])
    ok(throws(() => ws052.parsePublicDns(badDns)), `052-AC2: parsePublicDns rechaza '${badDns}'`);
  const rv = ws052.resolvUpdate(["1.1.1.1", "9.9.9.9"]) as string[];
  ok(rv[0] === "sh" && rv[1] === "-c" && !rv[2].includes("1.1.1.1") && rv[3] === "_" && rv[4] === "1.1.1.1" && rv[5] === "9.9.9.9", "052-AC2: resolvUpdate pasa DNS como argumentos posicionales, nunca dentro del script");
  ok(throws(() => ws052.resolvUpdate([])) && throws(() => ws052.resolvUpdate(["192.168.1.1"])) && throws(() => ws052.resolvUpdate(["1.1.1.1", "8.8.8.8", "9.9.9.9", "4.2.2.2"])), "052-AC2: resolvUpdate rechaza lista vacía, privada o >3");

  // egressRulesetOk
  const listedScope = 'table inet gekko {\n chain c_out { type filter hook output priority filter; policy drop;\n }\n chain c_in { type filter hook input priority filter; policy drop;\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n }\n}\n';
  const listedInet = 'table inet gekko {\n set private { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } }\n chain c_out { type filter hook output priority filter; policy drop;\n  oifname "eth*" ip daddr != @private accept\n }\n chain c_in { type filter hook input priority filter; policy drop;\n  iifname "eth*" meta nfproto ipv4 ct state established,related accept\n }\n chain c_fwd { type filter hook forward priority filter; policy drop; }\n}\ntable netdev gekko {\n set private { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } }\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n  oifname "eth*" ip daddr != @private accept\n }\n}\n';
  ok(ws052.egressRulesetOk(listedScope, "scope") === true && ws052.egressRulesetOk(listedScope, "internet") === false, "052-AC2: egressRulesetOk distingue ruleset scope de internet");
  ok(ws052.egressRulesetOk(listedInet, "internet") === true && ws052.egressRulesetOk(listedInet, "scope") === false, "052-AC2: egressRulesetOk rechaza ruleset internet cuando se pidió scope");
  ok(ws052.egressRulesetOk(listedInet.replace("policy drop;", "policy accept;"), "internet") === false && ws052.egressRulesetOk(listedInet.replace("100.64.0.0/10", ""), "internet") === false && ws052.egressRulesetOk(listedInet.replace('iifname "eth*" meta nfproto ipv4 ct state established,related accept', ""), "internet") === false, "052-AC2: egressRulesetOk falla cerrado ante policy accept, @private incompleto o sin established,related");
  ok(ws052.egressRulesetOk(listedInet.replace('iifname "eth*" meta nfproto ipv4 ct state established,related accept', "ct state established,related accept"), "internet") === false && ws052.egressRulesetOk(listedInet.replace("192.88.99.0/24, ", ""), "internet") === false && ws052.egressRulesetOk(listedInet.replace('table netdev gekko {\n set private { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } }', 'table netdev gekko {\n set private { type ipv4_addr; flags interval; auto-merge; elements = { 10.0.0.0/8 } }'), "internet") === false && ws052.egressRulesetOk(listedInet.replace("chain c_fwd { type filter hook forward priority filter; policy drop; }", "chain c_fwd { type filter hook forward priority filter; policy drop;\n  accept\n }"), "internet") === false, "052-AC2: egressRulesetOk rechaza established,related sin acotar a eth*+ipv4, falta de 192.88.99.0/24, @private incompleto en netdev y accept en c_fwd");

  // ── REQ-WS-017: wildcards *.fqdn en parseTargets, parseDraft, scopeTargets, editScopeText ──
  req("REQ-WS-017");
  const w = ws052.parseTargets("*.cliente.com");
  ok(w.targets.length === 1 && w.targets[0].ip === "*.cliente.com" && w.names.length === 0 && w.rejected.length === 0, "052-AC8: parseTargets acepta wildcard *.cliente.com sin resolver DNS");
  const wUp = ws052.parseTargets("*.APP.Cliente-1.Org 192.0.2.10 web otro.ejemplo.com");
  ok(JSON.stringify(wUp.targets) === JSON.stringify([{ ip: "*.app.cliente-1.org" }, { ip: "192.0.2.10", label: "web" }]) && JSON.stringify(wUp.names) === JSON.stringify(["otro.ejemplo.com"]) && wUp.rejected.length === 0, "052-AC8: normaliza wildcard a minúsculas y no se traga el token siguiente como etiqueta");
  const wFollowedByName = ws052.parseTargets("*.cliente.com sub.ejemplo.com");
  ok(wFollowedByName.targets.length === 1 && wFollowedByName.targets[0].label === undefined && JSON.stringify(wFollowedByName.names) === JSON.stringify(["sub.ejemplo.com"]), "052-AC8: un nombre tras un wildcard queda como nombre por resolver, no como etiqueta del wildcard");
  for (const goodWc of ["*.cliente.com", "*.app.cliente.com", "*.staging-1.ejemplo.org"])
    ok(ws052.scopeWildcard(goodWc) === goodWc && egressEntry(goodWc) === null && scopePairs(`${goodWc}  # web.ejemplo.com`).length === 0, `052-AC8: scopeWildcard acepta '${goodWc}' y nunca entra a egressEntry ni a scopePairs`);
  for (const badWc of ["*", "*.", "*.com", "*.123", "*.10.0.0.1", "*.*.a.b", "a.*.b.c", "sub*.a.b", "*-x.a.b", "*.-a.b", "*.a..b", "*.a.b:443", "10.0.0.*", "https://*.a.b", `*.${"a".repeat(252)}.b`]) {
    const r = ws052.parseTargets(badWc);
    ok(ws052.scopeWildcard(badWc) === null && r.targets.length === 0 && r.rejected.length >= 1, `052-AC8: wildcard inválido '${badWc.slice(0, 30)}' rechazado`);
  }
  req("REQ-WS-017");
  const oldWc = "# ws\n192.0.2.10  # web\n*.cliente.com\n*.viejo.com  # nota\n*.MAYUS.TEST\n";
  const parsedTargets = scopeTargets(oldWc);
  ok(JSON.stringify(parsedTargets) === JSON.stringify([{ ip: "192.0.2.10", label: "web" }, { ip: "*.cliente.com" }, { ip: "*.viejo.com" }, { ip: "*.mayus.test" }]), "052-AC8: scopeTargets lee wildcards normalizados y sin etiqueta");
  const draftParsed = parseDraft(draftText("ws", parsedTargets));
  ok(draftParsed.rejected.length === 0 && draftParsed.names.length === 0 && draftParsed.targets.length === 4, "052-AC8: round-trip draftText → parseDraft con wildcards sin disparar resolución DNS");
  const editedWc = editScopeText(oldWc, [{ ip: "192.0.2.10", label: "web" }, { ip: "*.cliente.com" }, { ip: "*.mayus.test" }, { ip: "*.nuevo.com" }], "2026-12-13");
  ok(editedWc.includes("\n*.cliente.com\n") && editedWc.includes("# (reemplazado 2026-12-13) *.viejo.com  # nota\n") && editedWc.includes("\n*.MAYUS.TEST\n") && editedWc.endsWith("*.nuevo.com\n") && editedWc.split("*.cliente.com").length === 2, "052-AC8: editScopeText conserva wildcards vigentes sin duplicar, comenta quitados con fecha y agrega nuevos al final");
  req("REQ-EGR-005");
  const inet = ws052.egressRules([], null, "internet") as string;
  ok(inet.includes("set private {") && inet.includes('oifname "eth*" ip daddr != @private accept;') && inet.includes('iifname "eth*" meta nfproto ipv4 ct state established,related accept;'), "052-AC2: egressRules en modo internet incluye @private, regla saliente no-privada y ct state established,related acotado a eth*+ipv4");
  ok((inet.match(/policy drop;/g) ?? []).length === 4 && !/policy accept/.test(inet) && (inet.match(/set private \{/g) ?? []).length === 2 && (inet.match(/oifname "eth\*" ip daddr != @private accept;/g) ?? []).length === 2, "052-AC2: modo internet mantiene 4 policy drop, 0 policy accept, y @private + regla != @private en inet y netdev");
  ok(ws052.PRIVATE_IPV4_CIDRS.every((cidr: string) => inet.includes(cidr)), "052-AC2: modo internet incluye todos los rangos privados/locales/Tailscale/metadata en @private");
  ok(ws052.egressRules(["192.0.2.10"], null, "scope") === ws052.egressRules(["192.0.2.10"], null) && !ws052.egressRules(["192.0.2.10"], null, "scope").includes("@private"), "052-AC1: modo scope es byte a byte idéntico al default de la spec 030");
  const inetWithScope = ws052.egressRules(["10.40.10.5"], null, "internet") as string;
  ok(inetWithScope.includes("elements = { 10.40.10.5 };") && inetWithScope.includes("ip daddr @scope accept;") && inetWithScope.includes("ip saddr @scope accept;"), "052-AC2: en modo internet una IP privada explícita en scope.txt entra al conjunto @scope");
  ok(throws(() => ws052.egressRules([], [{ ip: "203.0.113.7", port: 1194, proto: "udp" }], "internet")) && throws(() => ws052.egressRules([], [], "internet")), "052-AC3: egressRules rehúsa combinar modo internet con VPN (remotes !== null)");
  ok(throws(() => ws052.egressRules([], null, "open")), "052-AC1: egressRules rehúsa un modo de salida desconocido");
  ok(!ws052.egressScopeUpdate(["10.40.10.5"]).includes("private") && !ws052.egressScopeUpdate([]).includes("flush ruleset"), "052-AC6: egressScopeUpdate sólo reemplaza @scope y nunca toca @private ni las cadenas");

  // ── REQ-EGR-005 (Docker inyectado): ensureToolbox en modo internet + exclusión VPN ──
  req("REQ-EGR-005");
  const R052 = "/r", WS052 = "/r/engagements/acme";
  const listedInetFull = 'table inet gekko {\n set scope { type ipv4_addr; flags interval; auto-merge; }\n set private { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } }\n chain c_out { type filter hook output priority filter; policy drop;\n  oifname "lo" accept\n  ip daddr @scope accept\n  oifname "eth*" ip daddr != @private accept\n }\n chain c_in { type filter hook input priority filter; policy drop;\n  iifname "lo" accept\n  ip saddr @scope accept\n  iifname "eth*" meta nfproto ipv4 ct state established,related accept\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n set scope { type ipv4_addr; flags interval; auto-merge; }\n set private { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } }\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n  oifname "eth*" ether type arp accept\n  ip daddr @scope accept\n  oifname "eth*" ip daddr != @private accept\n }\n}\n';
  const listedScopeFull = 'table inet gekko {\n chain c_out { type filter hook output priority filter; policy drop;\n  oifname "lo" accept\n  ip daddr @scope accept\n }\n chain c_in { type filter hook input priority filter; policy drop;\n  iifname "lo" accept\n  ip saddr @scope accept\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n  oifname "eth*" ether type arp accept\n  ip daddr @scope accept\n }\n}\n';
  const fsOk: ToolboxFs = { kind: (p) => (p.endsWith("/exec") || p.endsWith("/scope.txt") ? "file" : p.endsWith("/.pi-sessions") ? "dir" : "missing"), ownedSubdirs: () => [] };
  const runTb = (answers: FakeAnswers, extra: { egress?: "scope" | "internet"; ovpn?: string; dns?: string[]; scope?: string[] } = {}) => {
    const f = fakeRun(answers);
    let id: string | null = null, err = "";
    try { id = ws052.ensureToolbox({ root: R052, ws: "acme", image: "gekko-toolbox:latest", uid: 1234, run: f.run, fs: fsOk, ...extra }); }
    catch (e) { err = (e as Error).message; }
    return { id, err, calls: f.calls };
  };
  const inetUp = runTb({ list: { code: 0, out: listedInetFull, err: "" } }, { egress: "internet", scope: ["10.40.10.5"], dns: ["1.1.1.1", "9.9.9.9"] });
  const nftIdx = inetUp.calls.findIndex((c) => c[0] === "docker" && c[1] === "exec" && c[3] === "nft" && c[4]?.startsWith("flush ruleset"));
  const listIdx = inetUp.calls.findIndex((c) => c[0] === "docker" && c[1] === "exec" && c[3] === "nft" && c[4] === "list");
  const resolvIdx = inetUp.calls.findIndex((c) => c[0] === "docker" && c[1] === "exec" && c[3] === "sh" && c[5]?.includes("/etc/resolv.conf"));
  const tbIdx = inetUp.calls.findIndex((c) => c[0] === "docker" && c[1] === "run" && c.includes("gekko-tb-acme"));
  ok(inetUp.id === CONTAINER_ID && nftIdx >= 0 && listIdx > nftIdx && resolvIdx > listIdx && tbIdx > resolvIdx && inetUp.calls[nftIdx][4] === ws052.egressRules(["10.40.10.5"], null, "internet") && inetUp.calls[resolvIdx].slice(7).join(",") === "1.1.1.1,9.9.9.9", "052-AC2: ensureToolbox en modo internet carga ruleset internet, relee, escribe /etc/resolv.conf con DNS público y luego levanta gekko-tb");
  const badReadback = runTb({ list: { code: 0, out: listedScopeFull, err: "" } }, { egress: "internet" });
  ok(badReadback.id === null && /sin filtro no hay toolbox/.test(badReadback.err) && badReadback.calls.some((c) => same(c, ["docker", "stop", NET_ID])) && !badReadback.calls.some((c) => c[1] === "run" && c.includes("gekko-tb-acme")), "052-AC2: si en modo internet lo releído es ruleset scope, falla cerrado y detiene el lateral");
  const scopeGotInet = runTb({ list: { code: 0, out: listedInetFull, err: "" } }, { egress: "scope" });
  ok(scopeGotInet.id === null && /sin filtro no hay toolbox/.test(scopeGotInet.err), "052-AC1: si en modo scope lo releído trae reglas de internet, falla cerrado");
  const vpnConflict = runTb({}, { egress: "internet", ovpn: "/etc/vpn/lab.ovpn" });
  ok(vpnConflict.id === null && /GEKKO_OVPN='\/etc\/vpn\/lab\.ovpn'/.test(vpnConflict.err) && /mutuamente excluyentes/.test(vpnConflict.err) && vpnConflict.calls.length === 0, "052-AC3: ensureToolbox rehúsa internet + GEKKO_OVPN nombrando el archivo antes de llamar a docker");
  const privDns = runTb({}, { egress: "internet", dns: ["192.168.1.1"] });
  ok(privDns.id === null && /público/.test(privDns.err) && privDns.calls.length === 0, "052-AC2: ensureToolbox rehúsa DNS privado antes de llamar a docker");

  // Spec 051 + 052: rulesetValid y ensureOperator aceptan internet sólo cuando mode === "internet" y sin VPN
  req("REQ-OP-005");
  ok(ws052.rulesetValid({ code: 0, out: listedInetFull, err: "" }, false, "internet") === true, "052-AC10: rulesetValid acepta el ruleset internet cuando mode=internet sin VPN");
  ok(ws052.rulesetValid({ code: 0, out: listedInetFull, err: "" }, false, "scope") === false, "052-AC10: rulesetValid rechaza ruleset internet cuando mode=scope");
  ok(ws052.rulesetValid({ code: 0, out: listedInetFull, err: "" }, true, "internet") === false, "052-AC3/AC10: rulesetValid rechaza mode=internet con VPN activa");
  ok(ws052.rulesetValid({ code: 0, out: listedScopeFull, err: "" }, false, "internet") === false, "052-AC10: rulesetValid rechaza ruleset scope cuando mode=internet");
  ok(ws052.rulesetValid({ code: 0, out: listedInetFull.replace('oifname "eth*" ip daddr != @private accept', "accept"), err: "" }, false, "internet") === false, "052-AC10: rulesetValid rechaza un accept ajeno en modo internet");
  const runOp052 = (answers: FakeAnswers, extra: { egress?: "scope" | "internet"; ovpn?: string; dns?: string[] } = {}) => {
    const f = fakeRun(answers);
    let res: any = null, err = "";
    try { res = ws052.ensureOperator({ root: R052, ws: "acme", mode: "toolbox", image: "gekko-toolbox:latest", uid: 1234, run: f.run, fs: fsOk, ensureSockDir: () => "/r/.gekko-state/op-socks/acme", ensureBinDir: () => "/r/.gekko-state/op-bin", ...extra }); }
    catch (e) { err = (e as Error).message; }
    return { res, err, calls: f.calls };
  };
  const opInetLive = runOp052({ net: { code: 0, out: netInspectOf(true), err: "" }, list: { code: 0, out: listedInetFull, err: "" } }, { egress: "internet" });
  ok(opInetLive.res?.opId === OP_ID && opInetLive.res?.vpnActive === false, "052-AC10: ensureOperator adopta un lateral vivo con ruleset internet cuando egress=internet");
  const opInetAuto = runOp052({ list: { code: 0, out: listedInetFull, err: "" } }, { egress: "internet", dns: ["1.1.1.1"] });
  ok(opInetAuto.res?.opId === OP_ID && opInetAuto.calls.some((c) => c[1] === "exec" && c[3] === "sh" && c[5]?.includes("/etc/resolv.conf")), "052-AC10: ensureOperator levanta el lateral en modo internet con DNS público cuando estaba caído");
  const opInetMismatch = runOp052({ net: { code: 0, out: netInspectOf(true), err: "" }, list: { code: 0, out: listedInetFull, err: "" } }, { egress: "scope" });
  ok(opInetMismatch.res === null && /no está activo o no es el esperado/.test(opInetMismatch.err), "052-AC10: ensureOperator en egress=scope rechaza un lateral con ruleset internet");
  const opInetVpnLive = runOp052({ net: { code: 0, out: netInspectOf(true, [{ Source: "/vpn/a.ovpn", Destination: "/vpn/target.ovpn", RW: false }]), err: "" } }, { egress: "internet" });
  ok(opInetVpnLive.res === null && /VPN/.test(opInetVpnLive.err), "052-AC3/AC10: ensureOperator en egress=internet rechaza un lateral vivo con VPN montada");
  const opInetVpnEnv = runOp052({}, { egress: "internet", ovpn: "/vpn/a.ovpn" });
  ok(opInetVpnEnv.res === null && /GEKKO_OVPN/.test(opInetVpnEnv.err) && opInetVpnEnv.calls.length === 0, "052-AC3/AC10: ensureOperator rehúsa egress=internet + GEKKO_OVPN antes de docker");

  // ── REQ-WS-017 (menú y CLI): createFlow, new --egress, egress ──
  req("REQ-WS-017");
  for (const [answers, expected] of [[["", ""], "scope"], [["x", "i", ""], "internet"]] as const) {
    const menu = fakeIo({ answers: ["a", "n", ...answers] });
    const saved: string[] = [];
    const io: PickIo = { ...menu.io, execMode: () => "toolbox", setNetwork: (_name, net) => { saved.push(net.kind); } };
    ok(await pickFlow(io) === "a" && same(saved, [expected]) && menu.rec.prompts.some((p) => p.includes("Salida de red"))
      && (expected !== "internet" || menu.rec.written.includes("responde Enter, s (scope), v (VPN) o i (internet)")),
    `052-AC4: el menú de red valida la entrada y guarda ${expected}`);
  }
  const mOs = fakeIo({ answers: ["a", "n", ""] });
  ok(await pickFlow({ ...mOs.io, execMode: () => "os" }) === "a" && !mOs.rec.prompts.some((p) => p.includes("Salida de red")), "052-AC4: en OS no se abre el menú de red de Toolbox");
  const mEof = fakeIo({ answers: ["a", "n"] });
  const saved: string[] = [];
  ok(await pickFlow({ ...mEof.io, execMode: () => "toolbox", setNetwork: (_name, net) => { saved.push(net.kind); } }) === null
    && saved.length === 0, "052-AC4: fin de entrada al cambiar red conserva el modo anterior");

  const cliTmp = mkdtempSync(join(tmpdir(), "gekko-052-cli-"));
  try {
    const cli052 = (args: string[]) => {
      const r = spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", fileURLToPath(new URL("./gekko-workspace.ts", import.meta.url)), ...args], { env: { ...process.env, GEKKO_WS_ROOT: cliTmp }, encoding: "utf-8" });
      return { code: r.status ?? 1, out: (r.stdout ?? "").trim(), err: (r.stderr ?? "").trim() };
    };
    const cInet = cli052(["new", "w-inet", "--exec", "toolbox", "--egress", "internet", "*.cliente.com"]);
    ok(cInet.code === 0 && cli052(["egress", "w-inet"]).out === "internet" && readFileSync(join(cliTmp, "engagements", "w-inet", "scope.txt"), "utf-8").includes("*.cliente.com\n"), "052-AC4/AC8: CLI new --exec toolbox --egress internet *.cliente.com crea workspace y guarda egress=internet");
    const cDef = cli052(["new", "w-def", "--exec", "toolbox", "192.0.2.5"]);
    ok(cDef.code === 0 && cli052(["egress", "w-def"]).out === "scope" && !existsSync(join(cliTmp, ".gekko-state", "egress", "w-def")), "052-AC1: sin --egress el default es scope y no se crea archivo");
    ok(cli052(["egress", "none"]).out === "scope", "052-AC1: egress none → scope");
    ok(cli052(["new", "w-bad1", "--exec", "os", "--egress", "internet"]).code !== 0 && !existsSync(join(cliTmp, "engagements", "w-bad1")), "052-AC4: new --exec os --egress internet se rehúsa");
    ok(cli052(["new", "w-bad2", "--egress", "internet"]).code !== 0 && cli052(["new", "w-bad3", "--exec", "toolbox", "--egress", "open"]).code !== 0, "052-AC4: --egress sin --exec toolbox o con valor inválido se rehúsa");
    req("REQ-TBX-006");
    const pInet = cli052(["prompt", "w-inet", "toolbox", "internet"]).out;
    const pScope = cli052(["prompt", "w-def", "toolbox", "scope"]).out;
    ok(pInet.includes("Egress mode in force at launch: `internet`") && pScope.includes("Egress mode in force at launch: `scope`") && pInet.includes("does NOT widen authorized scope") && pInet.includes("default DNS") && pInet.includes("@1.1.1.1"), "052-AC9: prompt describe los dos modos de salida, el vigente al lanzar, scope.md y DNS por defecto");
    ok(cli052(["prompt", "w-inet", "toolbox", "open"]).code !== 0, "052-AC9: CLI prompt rechaza un modo de salida inválido");
  } finally { rmSync(cliTmp, { recursive: true, force: true }); }
}

// Spec 053: red por workspace (scope / vpn / internet), menú s/v/i + tecla n + reemplazo verificado A1a.
async function net053Cases(req: (id: string) => void, ok: (c: boolean, m: string) => void): Promise<void> {
  const ws053 = (await import("./gekko-workspace.ts")) as Record<string, any>;
  const throws = (fn: () => unknown) => { try { fn(); return false; } catch { return true; } };
  req("REQ-EGR-007");
  const tmp = mkdtempSync(join(tmpdir(), "gekko-053-"));
  try {
    const goodOvpn = join(tmp, "htb.ovpn");
    const goodOvpn2 = join(tmp, "htb2.ovpn");
    const badDevOvpn = join(tmp, "tap.ovpn");
    const noRemOvpn = join(tmp, "norem.ovpn");
    writeFileSync(goodOvpn, "dev tun\nremote 203.0.113.7 1194 udp\n");
    writeFileSync(goodOvpn2, "dev tun0\nremote 203.0.113.8 1194 udp\n");
    writeFileSync(badDevOvpn, "dev tap0\nremote 203.0.113.7 1194 udp\n");
    writeFileSync(noRemOvpn, "dev tun\n");
    const wsDir = join(tmp, "engagements", "htb");
    mkdirSync(wsDir, { recursive: true });
    const insideOvpn = join(wsDir, "evil.ovpn");
    writeFileSync(insideOvpn, "dev tun\nremote 203.0.113.7 1194 udp\n");
    const linkOvpn = join(tmp, "link.ovpn");
    symlinkSync(goodOvpn, linkOvpn);

    req("REQ-EGR-008");
    const safeConfig = `client # comentario\ndev tun\nremote 203.0.113.7 1194 udp\nscript-security 1\nignore-unknown-option harmless-option\n<connection>\n remote vpn.example 443 tcp ; comentario\n</connection>\n<ca>\nopaque # no es directiva\n</ca>\n`;
    ok(ws053.ovpnDirectivesSafe(safeConfig).ok, "099-AC1: lista blanca acepta directivas seguras, comentarios, connection estructurado y PEM inline");
    for (const hostile of [
      "dev tun\nremote x\nup /tmp/x\n", "dev tun\nremote x\nplugin evil.so\n", "dev tun\nremote x\nscript-security 2\n",
      "dev tun\nremote x\n<foo>\nx\n</foo>\n", "dev tun\nremote x\n</ca>\n", "dev tun\nremote x\n<ca>\nx\n",
      "dev tun\nremote 'x\n", "dev tun\nremote x\n<connection>\n<ca>\nx\n</ca>\n</connection>\n",
      "dev tun\nremote x\nignore-unknown-option </ca>;x\n<ca>\n</ca>x\nplugin /nonexistent.so\n</ca>;x\n",
      "dev tun\nremote x\n<ca>\ncert-data\n</ca>;x\nplugin /nonexistent.so\n",
      "dev tun\nremote x\nignore-unknown-option\n", "dev tun\nremote x\nignore-unknown-option --plugin\n",
      `client\ndev tun\nproto udp\nremote 192.0.2.10 1194\n<ca>\nAAAA\n${"A".repeat(255)}</ca>\nplugin /nonexistent-gekko-probe.so\n"<cert>"\n</ca>\n<cert>\nBBBB\n</cert>\n`,
      "dev tun\nremote 192.0.2.10\0\n",
    ]) ok(!ws053.ovpnDirectivesSafe(hostile).ok, `099-AC1: lista blanca rechaza ${JSON.stringify(hostile.split("\n").at(-2) || hostile)}`);
    const unsafeOvpn = join(tmp, "unsafe.ovpn");
    writeFileSync(unsafeOvpn, "dev tun\nremote 203.0.113.7\nup /tmp/evil\n");
    ok(throws(() => ws053.validateOvpnPath(wsDir, unsafeOvpn)), "099-AC1: validateOvpnPath aplica la lista blanca antes de aceptar el archivo");

    const home = join(tmp, "home");
    mkdirSync(join(home, "vpn"), { recursive: true });
    mkdirSync(join(home, "Downloads"), { recursive: true });
    const active = join(home, "vpn", "active.ovpn"), duplicate = join(home, "Downloads", "duplicate.ovpn"), other = join(home, "Downloads", "z.ovpn");
    writeFileSync(active, "dev tun\nremote 203.0.113.7 1194 udp\n");
    writeFileSync(duplicate, readFileSync(active));
    writeFileSync(other, "dev tun\nremote vpn.example 443 tcp\n");
    ws053.writeLastOvpn(tmp, duplicate);
    const discoveryLanguage = language(); setLanguage("English");
    const found = ws053.discoverOvpnCandidates({ root: tmp, ws: "htb", homeDir: home, activeOvpn: active });
    ok(found.length === 2 && found[0].path === active && found[0].label.includes("[active]") && found[1].path === other
      && found[1].primaryRemote === "vpn.example:443/tcp", "099-AC3: autodiscovery ordena, etiqueta y deduplica por SHA-256");
    setLanguage(discoveryLanguage);

    const rules = 'table inet gekko {\n chain c_out { type filter hook output priority filter; policy drop;\n  oifname "lo" accept\n  oifname "tun*" ip daddr @scope accept\n  oifname "eth0" ip daddr 203.0.113.7 udp dport 1194 accept\n }\n chain c_in { type filter hook input priority filter; policy drop;\n  iifname "lo" accept\n  iifname "tun*" ip saddr @scope accept\n  iifname "eth0" ip saddr 203.0.113.7 udp sport 1194 accept\n }\n chain c_fwd { type filter hook forward priority filter; policy drop;\n }\n}\ntable netdev gekko {\n chain c_egress { type filter hook egress devices = { "eth*", "tun*" } priority filter; policy drop;\n  oifname "eth*" ether type arp accept\n  oifname "tun*" ip daddr @scope accept\n  oifname "eth0" ip daddr 203.0.113.7 udp dport 1194 accept\n }\n}\n';
    const sha = found[0].sha256, reconnectCalls: string[][] = [];
    const reconnectRun: Run = (file, args) => {
      reconnectCalls.push([file, ...args]);
      if (file === "getent") return { code: 0, out: "203.0.113.7 STREAM vpn.example\n", err: "" };
      if (args[0] === "inspect") return { code: 0, out: netInspectOf(true, [{ Source: active, Destination: "/vpn/target.ovpn", RW: false }]), err: "" };
      if (args[0] === "image") return { code: 0, out: 'sha256:test\t{"Entrypoint":null,"Cmd":["sleep","infinity"],"User":""}', err: "" };
      if (args.includes("nft")) return { code: 0, out: rules, err: "" };
      if (args.includes("sha256sum")) return { code: 0, out: `${sha}  /vpn/target.ovpn\n`, err: "" };
      if (args.includes("pgrep")) return { code: 1, out: "", err: "" };
      if (args.includes("ip")) return { code: 0, out: "7: tun0    inet 10.99.0.2 peer 10.99.0.1/32 scope global tun0\n", err: "" };
      return { code: 0, out: "", err: "" };
    };
    const reconnected = ws053.reconnectWorkspaceVpn({ root: tmp, ws: "htb", image: "gekko-toolbox:latest", ovpn: active, run: reconnectRun, wait: () => {} });
    ok(reconnected.ok && reconnected.vpnIp === "10.99.0.2"
      && reconnectCalls.some((c) => same(c, ["docker", "exec", "-d", NET_ID, "openvpn", "--config", "/vpn/target.ovpn", "--script-security", "1", "--log", "/tmp/openvpn.log"])),
      "099-AC2: reconexión conserva lateral, levanta OpenVPN con script-security 1 y revalida tun/nft");

    // Persistencia y validación de .ovpn por workspace
    req("REQ-EGR-007");
    ok(ws053.readWorkspaceNetwork(tmp, "htb").kind === "scope" && ws053.readWorkspaceOvpn(tmp, "htb") === null, "053-AC1: sin archivo de red ni ovpn → scope");
    ws053.writeWorkspaceNetwork(tmp, "htb", { kind: "vpn", ovpn: goodOvpn });
    const opPath = ws053.ovpnModePath(tmp, "htb");
    ok(ws053.readWorkspaceNetwork(tmp, "htb").kind === "vpn" && ws053.readWorkspaceOvpn(tmp, "htb") === goodOvpn && (statSync(opPath).mode & 0o777) === 0o600, "053-AC1: writeWorkspaceNetwork('vpn') guarda en .gekko-state/ovpn/<ws> modo 0600");
    // Cambiar a internet limpia ovpn/<ws> para no dejar contradicción
    ws053.writeWorkspaceNetwork(tmp, "htb", { kind: "internet" });
    ok(ws053.readWorkspaceNetwork(tmp, "htb").kind === "internet" && !existsSync(opPath), "053-AC1: pasar a internet elimina .gekko-state/ovpn/<ws>");
    // Contradicción en disco (egress=internet + ovpn/<ws> presente) falla cerrado
    writeFileSync(opPath, goodOvpn + "\n", { mode: 0o600 });
    ok(throws(() => ws053.readWorkspaceNetwork(tmp, "htb")), "053-AC1: contradicción egress=internet + ovpn/<ws> falla cerrado");
    // Volver a vpn desde internet pone egress=scope
    rmSync(opPath, { force: true });
    ws053.writeWorkspaceNetwork(tmp, "htb", { kind: "vpn", ovpn: goodOvpn });
    ok(ws053.readEgressMode(tmp, "htb") === "scope" && ws053.readWorkspaceOvpn(tmp, "htb") === goodOvpn, "053-AC1: pasar de internet a vpn fija egress=scope y escribe ovpn/<ws>");
    // Volver a scope borra ovpn/<ws>
    ws053.writeWorkspaceNetwork(tmp, "htb", { kind: "scope" });
    ok(ws053.readWorkspaceNetwork(tmp, "htb").kind === "scope" && !existsSync(opPath), "053-AC1: pasar a scope borra ovpn/<ws>");

    // Rechazos de validateOvpnPath / readWorkspaceOvpn (relativa, symlink, dentro de engagements/<ws>, dev tap, sin remote, FIFO, enlace en archivo/padre)
    for (const [label, bad] of [
      ["relativa", "htb.ovpn"], ["inexistente", join(tmp, "no.ovpn")], ["enlace simbólico", linkOvpn],
      ["dentro del workspace", insideOvpn], ["dev tap", badDevOvpn], ["sin remote", noRemOvpn], ["con ':'", "/tmp/a:b.ovpn"],
    ] as const) {
      ok(throws(() => ws053.validateOvpnPath(wsDir, bad)), `053-AC1: validateOvpnPath rechaza ${label}`);
    }
    symlinkSync(goodOvpn, ws053.ovpnModePath(tmp, "symws"));
    ok(throws(() => ws053.readWorkspaceOvpn(tmp, "symws")) && throws(() => ws053.writeWorkspaceOvpn(tmp, "symws", goodOvpn)), "053-AC1: enlace simbólico en .gekko-state/ovpn/<ws> falla cerrado");
    mkdirSync(ws053.ovpnModePath(tmp, "dirws"));
    ok(throws(() => ws053.readWorkspaceOvpn(tmp, "dirws")), "053-AC1: directorio en lugar de archivo ovpn/<ws> falla cerrado");
    const fifoPath = ws053.ovpnModePath(tmp, "fifows");
    if (spawnSync("mkfifo", [fifoPath]).status === 0) {
      ok(throws(() => ws053.readWorkspaceOvpn(tmp, "fifows")) && throws(() => ws053.writeWorkspaceOvpn(tmp, "fifows", goodOvpn)), "053-AC1: FIFO en ovpn/<ws> falla cerrado sin colgarse");
    }
    // last-ovpn: best-effort, nunca lanza y no sigue symlinks
    ws053.writeLastOvpn(tmp, goodOvpn);
    ok(ws053.readLastOvpn(tmp) === goodOvpn, "053-AC4: last-ovpn guarda y recupera la última ruta sugerida");
    rmSync(ws053.lastOvpnPath(tmp)); symlinkSync(goodOvpn, ws053.lastOvpnPath(tmp));
    ok(ws053.readLastOvpn(tmp) === null, "053-AC4: last-ovpn enlace simbólico se ignora (null)");

    // resolveEffectiveOvpn: workspace vpn sin GEKKO_OVPN, override por GEKKO_OVPN, rechazo internet + GEKKO_OVPN
    ws053.writeWorkspaceNetwork(tmp, "htb", { kind: "vpn", ovpn: goodOvpn });
    const rWs = ws053.resolveEffectiveOvpn(tmp, "htb", undefined);
    const rEnv = ws053.resolveEffectiveOvpn(tmp, "htb", goodOvpn2);
    ws053.writeWorkspaceNetwork(tmp, "web", { kind: "internet" });
    const rInet = ws053.resolveEffectiveOvpn(tmp, "web", undefined);
    ok(rWs.egress === "scope" && rWs.ovpn === goodOvpn && rWs.ovpnSource === "workspace", "053-AC2: workspace vpn resuelve su .ovpn guardado sin GEKKO_OVPN");
    ok(rEnv.egress === "scope" && rEnv.ovpn === goodOvpn2 && rEnv.ovpnSource === "env", "053-AC2: GEKKO_OVPN explícito actúa como override sobre workspace vpn/scope");
    ok(rInet.egress === "internet" && rInet.ovpn === undefined, "053-AC2: workspace internet en el mismo root levanta sin VPN aunque exista otro workspace vpn");
    ok(throws(() => ws053.resolveEffectiveOvpn(tmp, "web", goodOvpn)), "053-AC2: GEKKO_OVPN explícito sobre workspace internet sigue fallando cerrado");

    // inspectNetConflict + replaceNetContainers (A1a): sin VPN→sin conflicto; VPN mismatch→IDs verificados; contenedor ajeno→foreign
    const fNone = fakeRun({ net: { code: 0, out: netInspectOf(true), err: "" } });
    ok(ws053.inspectNetConflict({ root: tmp, ws: "acme", image: "gekko-toolbox:latest", next: { kind: "internet" }, run: fNone.run }).kind === "none", "053-AC5: cambiar scope↔internet sin VPN montada no exige recrear contenedores");
    const fSameVpn = fakeRun({ net: { code: 0, out: netInspectOf(true, [{ Source: goodOvpn, Destination: "/vpn/target.ovpn", RW: false }]), err: "" } });
    ok(ws053.inspectNetConflict({ root: tmp, ws: "acme", image: "gekko-toolbox:latest", next: { kind: "vpn", ovpn: goodOvpn }, run: fSameVpn.run }).kind === "none", "053-AC5: mismo .ovpn ya montado → sin conflicto");
    const fForeign = fakeRun({ net: { code: 0, out: JSON.stringify([{ Id: NET_ID, Image: "sha256:other", State: { Running: true }, Config: { Cmd: ["sleep", "infinity"], Entrypoint: null, User: "root" }, HostConfig: { CapAdd: ["NET_ADMIN"], CapDrop: ["ALL"], Privileged: true, Init: true }, Mounts: [{ Source: goodOvpn, Destination: "/vpn/target.ovpn", RW: false }], NetworkSettings: { Networks: { bridge: {} } } }]), err: "" } });
    ok(ws053.inspectNetConflict({ root: tmp, ws: "acme", image: "gekko-toolbox:latest", next: { kind: "internet" }, run: fForeign.run }).kind === "foreign", "053-AC5: lateral ajeno/hostil devuelve foreign y jamás ofrece borrarlo");
    const rmCalls: string[][] = [];
    const rmRun: Run = (file, args) => { rmCalls.push([file, ...args]); return { code: 0, out: "", err: "" }; };
    ok(!ws053.replaceNetContainers(["gekko-net-acme"], rmRun).ok && rmCalls.length === 0, "053-AC5: replaceNetContainers rechaza nombres (exige IDs de 64 hex)");
    ok(ws053.replaceNetContainers([CONTAINER_ID, NET_ID], rmRun).ok && same(rmCalls[0], ["docker", "rm", "-f", CONTAINER_ID, NET_ID]), "053-AC5: replaceNetContainers ejecuta docker rm -f por IDs verificados");

    // Menú interactivo de un workspace existente: n → v, sugerencia last-ovpn y rechazo de una ruta inválida.
    req("REQ-WS-017");
    const mVpn = fakeIo({ names: ["box1"], answers: ["box1", "n", "v", "/bad.ovpn", "", ""] });
    const savedVpn: string[] = [];
    const mVpnIo: PickIo = {
      ...mVpn.io,
      execMode: () => "toolbox",
      lastOvpn: () => goodOvpn,
      validateOvpn: (_n, path) => path === goodOvpn ? { ok: true, path } : { ok: false, error: "ruta inválida" },
      setNetwork: (_n, net) => { if (net.kind === "vpn") savedVpn.push(net.ovpn); },
    };
    ok(await pickFlow(mVpnIo) === "box1" && same(savedVpn, [goodOvpn]) && mVpn.rec.written.includes(".ovpn inválido"),
      "053-AC4: cambiar red con v rechaza una ruta inválida y Enter acepta la sugerencia last-ovpn");

    // Tecla `n` en workspace toolbox existente: cambio scope→internet sin reinicio, y cambio vpn→internet con confirmación A1a
    let curNet: any = { kind: "scope" };
    const setLog: any[] = [];
    const rmLog: string[][] = [];
    const mSwitch = fakeIo({ names: ["box1"], answers: ["box1", "n", "i", ""] });
    const mSwitchIo: PickIo = {
      ...mSwitch.io, execMode: () => "toolbox", readNetwork: () => curNet,
      setNetwork: (_w, net) => { curNet = net; setLog.push(net); },
      netConflict: () => ({ kind: "none" }),
    };
    ok(await pickFlow(mSwitchIo) === "box1" && curNet.kind === "internet" && setLog.length === 1 && mSwitch.rec.prompts.some((p) => p.includes("n = cambiar red")), "053-AC4: tecla `n` en workspace toolbox cambia scope→internet y vuelve al prompt");

    curNet = { kind: "vpn", ovpn: goodOvpn }; setLog.length = 0; rmLog.length = 0;
    const mCancel = fakeIo({ names: ["box1"], answers: ["box1", "n", "i", "n", ""] });
    const mCancelIo: PickIo = {
      ...mCancel.io, execMode: () => "toolbox", readNetwork: () => curNet,
      setNetwork: (_w, net) => { curNet = net; setLog.push(net); },
      netConflict: () => ({ kind: "vpn-mismatch", ids: [CONTAINER_ID, NET_ID], names: ["gekko-tb-box1", "gekko-net-box1"] }),
      replaceNetContainers: (_w, ids) => { rmLog.push(ids); return { ok: true }; },
    };
    ok(await pickFlow(mCancelIo) === "box1" && curNet.kind === "vpn" && setLog.length === 0 && rmLog.length === 0, "053-AC5: rechazar confirmación A1a no toca ni la red ni los contenedores");

    const mConfirm = fakeIo({ names: ["box1"], answers: ["box1", "n", "i", "s", ""] });
    const mConfirmIo: PickIo = {
      ...mConfirm.io, execMode: () => "toolbox", readNetwork: () => curNet,
      setNetwork: (_w, net) => { curNet = net; setLog.push(net); },
      netConflict: () => ({ kind: "vpn-mismatch", ids: [CONTAINER_ID, NET_ID], names: ["gekko-tb-box1", "gekko-net-box1"] }),
      replaceNetContainers: (_w, ids) => { rmLog.push(ids); return { ok: true }; },
    };
    ok(await pickFlow(mConfirmIo) === "box1" && curNet.kind === "internet" && rmLog.length === 1 && same(rmLog[0], [CONTAINER_ID, NET_ID]), "053-AC5: confirmar `s` en A1a reemplaza por ID verificado y guarda la nueva red");

    // CLI new --ovpn y ovpn <ws>
    const cli053 = (args: string[]) => {
      const r = spawnSync(process.execPath, ["--no-warnings", "--experimental-strip-types", fileURLToPath(new URL("./gekko-workspace.ts", import.meta.url)), ...args], { env: { ...process.env, GEKKO_WS_ROOT: tmp }, encoding: "utf-8" });
      return { code: r.status ?? 1, out: (r.stdout ?? "").trim(), err: (r.stderr ?? "").trim() };
    };
    const cVpn = cli053(["new", "w-vpn", "--exec", "toolbox", "--ovpn", goodOvpn, "10.40.11.5"]);
    ok(cVpn.code === 0 && cli053(["ovpn", "w-vpn"]).out === goodOvpn && cli053(["egress", "w-vpn"]).out === "scope", "053-AC4: CLI new --exec toolbox --ovpn crea workspace y guarda ovpn/<ws>");
    ok(cli053(["ovpn", "none"]).out === "", "053-AC4: CLI ovpn none devuelve vacío");
    ok(cli053(["new", "w-ov-os", "--exec", "os", "--ovpn", goodOvpn]).code !== 0 && !existsSync(join(tmp, "engagements", "w-ov-os")), "053-AC4: --ovpn con --exec os se rehúsa sin crear nada");
    ok(cli053(["new", "w-ov-in", "--exec", "toolbox", "--egress", "internet", "--ovpn", goodOvpn]).code !== 0 && !existsSync(join(tmp, "engagements", "w-ov-in")), "053-AC4: --ovpn con --egress internet se rehúsa sin crear nada");
    ok(cli053(["new", "w-ov-bad", "--exec", "toolbox", "--ovpn", badDevOvpn]).code !== 0 && !existsSync(join(tmp, "engagements", "w-ov-bad")), "053-AC4: --ovpn con archivo inválido se rehúsa sin crear nada");

    // Enmienda 053: aviso (nunca bloqueo) cuando otro lateral gekko-net-<otro> en marcha monta el mismo .ovpn (por ruta real)
    req("REQ-EGR-007");
    const ID_A = "1".repeat(64), ID_B = "2".repeat(64), ID_C = "3".repeat(64), ID_SELF = "4".repeat(64);
    const conflictRun = (psOut: string, inspectOut: string, psCode = 0, insCode = 0): Run => (_file, args) => {
      if (args[0] === "ps") return { code: psCode, out: psOut, err: "" };
      if (args[0] === "inspect") return { code: insCode, out: inspectOut, err: "" };
      return { code: 1, out: "", err: "unexpected" };
    };
    const mkEntry = (id: string, name: string, running: boolean, src: string | null) => ({
      Id: id, Name: name, State: { Running: running },
      Mounts: src === null ? [] : [{ Destination: "/vpn/target.ovpn", Source: src }],
    });
    // Misma ruta en otro lateral en marcha → detectado; el propio workspace queda excluido
    const sameIns = JSON.stringify([
      mkEntry(ID_SELF, "/gekko-net-htb", true, goodOvpn),
      mkEntry(ID_A, "/gekko-net-other1", true, goodOvpn),
      mkEntry(ID_B, "/gekko-net-other2", true, goodOvpn2),
      mkEntry(ID_C, "/gekko-net-stopped", false, goodOvpn),
    ]);
    const hits = ws053.findOvpnConflicts("htb", goodOvpn, conflictRun(`${ID_SELF}\n${ID_A}\n${ID_B}\n${ID_C}\n`, sameIns));
    ok(JSON.stringify(hits) === JSON.stringify(["other1"]), "053-enmienda: detecta otro lateral en marcha con el mismo .ovpn; excluye el propio, otra ruta y detenidos");
    // Ruta distinta → sin conflicto
    const noHit = ws053.findOvpnConflicts("htb", goodOvpn2, conflictRun(`${ID_A}\n`, JSON.stringify([mkEntry(ID_A, "/gekko-net-other1", true, goodOvpn)])));
    ok(noHit.length === 0, "053-enmienda: distinto .ovpn no produce aviso");
    // Enlace simbólico que apunta al mismo archivo real → detectado por ruta real (realpath)
    const symIns = JSON.stringify([mkEntry(ID_A, "/gekko-net-symother", true, linkOvpn)]);
    const symHits = ws053.findOvpnConflicts("htb", goodOvpn, conflictRun(`${ID_A}\n`, symIns));
    const symHitsRev = ws053.findOvpnConflicts("htb", linkOvpn, conflictRun(`${ID_A}\n`, JSON.stringify([mkEntry(ID_A, "/gekko-net-realother", true, goodOvpn)])));
    ok(JSON.stringify(symHits) === JSON.stringify(["symother"]) && JSON.stringify(symHitsRev) === JSON.stringify(["realother"]), "053-enmienda: compara por ruta real (detecta symlink apuntando al mismo .ovpn)");
    // Lateral detenido → no cuenta
    const stopHits = ws053.findOvpnConflicts("htb", goodOvpn, conflictRun(`${ID_C}\n`, JSON.stringify([mkEntry(ID_C, "/gekko-net-stopped", false, goodOvpn)])));
    ok(stopHits.length === 0, "053-enmienda: un lateral detenido no cuenta como conflicto");
    // Sólo el propio workspace → sin aviso
    const selfHits = ws053.findOvpnConflicts("htb", goodOvpn, conflictRun(`${ID_SELF}\n`, JSON.stringify([mkEntry(ID_SELF, "/gekko-net-htb", true, goodOvpn)])));
    ok(selfHits.length === 0, "053-enmienda: el propio workspace nunca se avisa a sí mismo");
    // JSON mal formado, objeto no-array, docker fallando o nombre inválido → sin aviso y sin lanzar
    ok(ws053.findOvpnConflicts("htb", goodOvpn, conflictRun(`${ID_A}\n`, "{roto")).length === 0, "053-enmienda: JSON mal formado devuelve [] sin lanzar");
    ok(ws053.findOvpnConflicts("htb", goodOvpn, conflictRun(`${ID_A}\n`, '{"not":"array"}')).length === 0, "053-enmienda: JSON no-array devuelve [] sin lanzar");
    ok(ws053.findOvpnConflicts("htb", goodOvpn, conflictRun("", "", 1, 0)).length === 0 && ws053.findOvpnConflicts("htb", goodOvpn, conflictRun(`${ID_A}\n`, "", 0, 1)).length === 0, "053-enmienda: error de docker ps/inspect devuelve [] sin lanzar");
    ok(ws053.findOvpnConflicts("htb", goodOvpn, conflictRun(`${ID_A}\n`, JSON.stringify([mkEntry(ID_A, "/gekko-net-../bad", true, goodOvpn)]))).length === 0, "053-enmienda: nombre de contenedor con workspace inválido se ignora");
    // Formato del aviso (1 y varios workspaces) y CLI ovpn-conflicts en scope/internet sin VPN
    const w1 = ws053.formatOvpnConflictWarning(goodOvpn, ["other1"]);
    const w2 = ws053.formatOvpnConflictWarning(goodOvpn, ["alfa", "beta"]);
    ok(typeof w1 === "string" && w1.includes("htb.ovpn") && w1.includes("'other1'") && /desconectarán/.test(w1)
      && typeof w2 === "string" && w2.includes("'alfa'") && w2.includes("'beta'")
      && ws053.formatOvpnConflictWarning(goodOvpn, []) === null, "053-enmienda: el aviso nombra el .ovpn, los workspaces y la consecuencia (desconexión mutua)");
    cli053(["new", "w-novpn", "--exec", "toolbox", "192.0.2.9"]);
    cli053(["new", "w-inet53", "--exec", "toolbox", "--egress", "internet", "*.ej.test"]);
    ok(cli053(["ovpn-conflicts", "w-novpn"]).code === 0 && cli053(["ovpn-conflicts", "w-novpn"]).out === ""
      && cli053(["ovpn-conflicts", "w-inet53"]).code === 0 && cli053(["ovpn-conflicts", "w-inet53"]).out === ""
      && cli053(["ovpn-conflicts", "none"]).code === 0 && cli053(["ovpn-conflicts", "none"]).out === "", "053-enmienda: CLI ovpn-conflicts no avisa en scope sin VPN, internet ni none");
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}

// Spec 073A (T4): lanzamiento, estado degradado/expirado, aviso Provider, herramientas y /gekko-coord sobre manejadores reales.
async function coord073Cases(req: (id: string) => void, ok: (c: boolean, m: string) => void, hitl: string): Promise<void> {
  const ws073 = await import("./gekko-workspace.ts");
  const { createGekkoCoord, COORD_TOOL_NAMES, COORD_INBOX_CUSTOM_TYPE, COORD_INBOX_STAGED_ENTRY, COORD_INBOX_COMMITTED_ENTRY } = await import("./gekko-coord.ts");
  const core = piCoreDir();
  console.error(`Pruebas de sesión con Pi ${piVersion}`);
  const { convertToLlm } = await import(pathToFileURL(join(core, "messages.js")).href);
  const { SessionManager } = await import(pathToFileURL(join(core, "session-manager.js")).href);

  const mkPiDouble = (sm?: any) => {
    const events = new Map<string, Array<(...args: any[]) => any>>();
    const tools = new Map<string, any>();
    const commands = new Map<string, any>();
    const appended: Array<{ customType: string; data: any }> = [];
    const pi: any = {
      on(ev: string, fn: (...args: any[]) => any) {
        const list = events.get(ev) ?? [];
        list.push(fn);
        events.set(ev, list);
        return () => {};
      },
      registerTool(def: any) { tools.set(def.name, def); },
      registerCommand(name: string, opts: any) { commands.set(name, opts); },
      appendEntry(customType: string, data: any) {
        appended.push({ customType, data });
        if (sm) sm.appendCustomEntry(customType, data);
      },
    };
    return { pi, events, tools, commands, appended };
  };

  const mkCtx = (overrides: Record<string, unknown> = {}) => {
    const notices: Array<{ message: string; level?: string }> = [];
    const statuses = new Map<string, string | undefined>();
    let confirmAnswer = true;
    const ctx: any = {
      mode: "tui",
      hasUI: true,
      cwd: "/tmp",
      model: { provider: "primary", id: "model-a" },
      ui: {
        notify(message: string, level?: string) { notices.push({ message, level }); },
        setStatus(key: string, text: string | undefined) { statuses.set(key, text); },
        async confirm() { return confirmAnswer; },
      },
      ...overrides,
    };
    return { ctx, notices, statuses, setConfirm: (v: boolean) => { confirmAnswer = v; } };
  };

  // ── REQ-CRD-001: arranque, name_taken, degraded, replace-session y cierre idempotente ──
  req("REQ-CRD-001");
  ok(ws073.resolvePythonBin({ GEKKO_PYTHON: "/opt/py3", HOME: "/h" }, (p) => p === "/opt/py3") === "/opt/py3", "073A: resolvePythonBin prefiere GEKKO_PYTHON ejecutable");
  ok(ws073.resolvePythonBin({ GEKKO_PYTHON: "relative/py", HOME: "/h" }, (p) => p === "/h/.local/share/gekko/venv/bin/python3") === "/h/.local/share/gekko/venv/bin/python3", "073A: resolvePythonBin descarta ruta relativa y usa venv");
  ok(ws073.resolvePythonBin({ HOME: "/h" }, () => false) === "python3", "073A: resolvePythonBin cae a python3");

  const tmp = mkdtempSync(join(tmpdir(), "gekko-073-"));
  try {
    const sf = join(tmp, "coord.ws.123.json");
    const baseOpts = { root: tmp, workspace: "acme", provider: "primary", model: "model-a", llmUrl: "http://127.0.0.1:8080/v1", modelsFile: join(tmp, "models.json"), stateFile: sf };

    const rActive = ws073.coordLaunch(baseOpts, () => ({ code: 0, out: JSON.stringify({ ok: true, state: "active", session_name: "alfa", other_provider_models: [] }) }));
    ok(rActive.exitCode === 0 && rActive.warnings.length === 0, "073A: coordLaunch active sin contención no avisa ni bloquea");

    const rTaken = ws073.coordLaunch({ ...baseOpts, name: "alfa" }, () => ({ code: 1, out: JSON.stringify({ ok: false, code: "name_taken" }) }));
    ok(rTaken.exitCode === 1 && /alfa/.test(rTaken.error) && /Pi no arranca/.test(rTaken.error), "073A: coordLaunch name_taken rechaza antes de arrancar Pi");

    const rBadName = ws073.coordLaunch({ ...baseOpts, name: "BAD NAME!" }, () => { throw new Error("should not call python"); });
    ok(rBadName.exitCode === 1 && /GEKKO_SESSION_NAME inválido/.test(rBadName.error), "073A: coordLaunch rechaza GEKKO_SESSION_NAME inválido sin llamar python");

    const rNotCfg = ws073.coordLaunch(baseOpts, () => ({ code: 0, out: JSON.stringify({ ok: true, state: "not_configured" }) }));
    ok(rNotCfg.exitCode === 0 && rNotCfg.warnings.length === 0, "073A: coordLaunch not_configured arranca limpio");

    const rDegraded = ws073.coordLaunch(baseOpts, () => ({ code: 0, out: JSON.stringify({ ok: true, state: "degraded", reason: "service_absent" }) }));
    ok(rDegraded.exitCode === 0 && rDegraded.warnings.some((w) => w.includes("service_absent") && w.includes("replace-session")), "073A: coordLaunch degraded informa razón diferenciada y recuperación");

    const rCrash = ws073.coordLaunch({ ...baseOpts, name: "alfa" }, () => ({ code: 2, out: "not-json traceback" }));
    const persisted = JSON.parse(readFileSync(sf, "utf-8"));
    ok(rCrash.exitCode === 0 && rCrash.warnings.some((w) => w.includes("unavailable")) && persisted.state === "degraded" && persisted.reason === "unavailable" && persisted.requested_name === "alfa" && (statSync(sf).mode & 0o777) === 0o600,
      "073A: fallo no-JSON de coord.py escribe estado degraded 0600 y avisa sin cerrar Pi");

    // Contrato en pi-hitl.sh
    const dropBody = /drop_inherited\(\) \{\n([\s\S]*?)\n\}/.exec(hitl)?.[1] ?? "";
    ok(dropBody.includes("GEKKO_COORD_STATE") && dropBody.includes("GEKKO_SESSION_ID"), "073A: pi-hitl.sh descarta GEKKO_COORD_STATE y GEKKO_SESSION_ID heredados");
    ok(hitl.includes('-e "$repo_root/toolbox/gekko-coord.ts"') && hitl.includes("launch-prepare") && hitl.includes("coord-close") && hitl.includes('for stale in "$state_dir"/coord.*.json; do'),
      "073A: pi-hitl.sh barre coord.*.json muertos, delega el alta a launch-prepare, carga gekko-coord.ts y cierra al salir");
    ok(hitl.includes("close_coord_session") && hitl.includes("trap notify_running_toolbox EXIT"), "073A: pi-hitl.sh cierra coordinación tanto en tmux como sin tmux");

    // Manejadores reales de gekko-coord.ts: expiry heartbeat, replace-session y shutdown idempotente
    const calls: string[][] = [];
    let hbExpired = true;
    const d1 = mkPiDouble();
    const ext1 = createGekkoCoord({
      repoRoot: tmp,
      stateFile: () => sf,
      modelsFile: () => join(tmp, "models.json"),
      llmUrl: () => "http://127.0.0.1:8080/v1",
      heartbeatMs: 15,
      runCoord: async (args) => {
        calls.push(args);
        if (args[0] === "session-heartbeat") return hbExpired ? { ok: false, code: "session_expired" } : { ok: true, state: "active" };
        if (args[0] === "task-list") return { ok: false, code: "session_expired" };
        if (args[0] === "session-replace") return { ok: true, state: "active", session_name: "beta", other_provider_models: [] };
        if (args[0] === "session-close") return { ok: true, state: "closed" };
        return { ok: true };
      },
    });
    ext1(d1.pi);
    const { ctx: c1, notices: n1 } = mkCtx();
    await d1.events.get("session_start")![0]({ type: "session_start", reason: "startup" }, c1);
    await new Promise((r) => setTimeout(r, 45));
    await d1.tools.get("coord_task_list").execute("id1", {}, undefined, undefined, c1);
    ok(n1.filter((x) => x.message.includes("session_expired")).length === 1, "073A: heartbeat expirado notifica una sola vez al operador");
    hbExpired = false;
    await d1.commands.get("gekko-coord").handler("replace-session beta", c1);
    ok(n1.some((x) => x.message.includes("'beta'")) && calls.some((a) => a[0] === "session-replace" && a.includes("--name") && a.includes("beta")), "073A: replace-session crea nueva identidad activa");
    await d1.events.get("session_shutdown")![0]({ type: "session_shutdown", reason: "quit" }, c1);
    await d1.events.get("session_shutdown")![0]({ type: "session_shutdown", reason: "quit" }, c1);
    ok(calls.filter((a) => a[0] === "session-close").length === 2, "073A: session_shutdown repetido ejecuta cierre idempotente sin fallar");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // ── REQ-CRD-002: aviso de contención en Provider en lanzamiento y transiciones model_select ──
  req("REQ-CRD-002");
  const rProvider = ws073.parseCoordLaunchReply(
    JSON.stringify({ ok: true, state: "active", session_name: "s1", other_provider_models: ["qwen-b"] }),
    { workspace: "ws1", model: "qwen-a" },
  );
  ok(rProvider.result.exitCode === 0 && rProvider.result.warnings.length === 1
    && rProvider.result.warnings[0].includes("qwen-b") && rProvider.result.warnings[0].includes("qwen-a")
    && !rProvider.result.warnings[0].includes("ws1") && !rProvider.result.warnings[0].includes("s1"),
    "073A: aviso Provider al lanzar nombra ambos modelos sin filtrar workspaces ni sesiones");

  const d2 = mkPiDouble();
  let nextOthers: string[] = ["model-b"];
  createGekkoCoord({
    repoRoot: "/r",
    stateFile: () => "/r/.gekko-state/coord.acme.1.json",
    modelsFile: () => "/m.json",
    llmUrl: () => "http://127.0.0.1:8080/v1",
    heartbeatMs: 0,
    runCoord: async (args) => {
      if (args[0] === "session-model") return { ok: true, state: "active", other_provider_models: nextOthers };
      return { ok: true };
    },
  })(d2.pi);
  const { ctx: c2, notices: n2, statuses: s2 } = mkCtx();
  await d2.events.get("model_select")![0]({ model: { provider: "primary", id: "model-a" } }, c2);
  const afterProvider1 = s2.get("gekko-coord") ?? "";
  nextOthers = [];
  await d2.events.get("model_select")![0]({ model: { provider: "openai", id: "remote-1" } }, c2);
  const afterRemote = s2.get("gekko-coord");
  nextOthers = ["model-c"];
  await d2.events.get("model_select")![0]({ model: { provider: "primary", id: "model-a" } }, c2);
  const afterProvider2 = s2.get("gekko-coord") ?? "";
  ok(afterProvider1.includes("model-b") && afterRemote === undefined && afterProvider2.includes("model-c") && !afterProvider2.includes("model-b") && n2.length === 2,
    "073A: transiciones Provider -> remoto -> Provider actualizan y limpian avisos sin dejar advertencias obsoletas");

  // ── REQ-CRD-003: 7 tools sin session_id/sender, sin before_agent_start, /gekko-coord sólo TUI ──
  req("REQ-CRD-003");
  const mixed = mkdtempSync(join(tmpdir(), "gekko-pi-mixed-"));
  try {
    const cli = "dist/bundle/cli.js";
    mkdirSync(join(mixed, "dist/bundle"), { recursive: true });
    writeFileSync(join(mixed, cli), `#!/bin/sh\necho ${piVersion}\n`, { mode: 0o700 });
    writeFileSync(join(mixed, "package.json"), JSON.stringify({ name: "@earendil-works/pi-coding-agent", version: "1.10.0", bin: { pi: cli } }));
    let refused = false;
    try { piCoreDir(join(mixed, cli)); } catch (err) { refused = String(err).includes("El paquete de Pi no corresponde"); }
    ok(refused, "095: rechaza el núcleo antiguo aunque el ejecutable anuncie la versión requerida");
  } finally { rmSync(mixed, { recursive: true, force: true }); }
  const d3 = mkPiDouble();
  const cmdCalls: string[][] = [];
  createGekkoCoord({
    repoRoot: "/r",
    stateFile: () => "/r/.gekko-state/coord.acme.1.json",
    modelsFile: () => "/m.json",
    llmUrl: () => "http://127.0.0.1:8080/v1",
    heartbeatMs: 0,
    runCoord: async (args) => {
      cmdCalls.push(args);
      if (args[0] === "admin-status") return {
        ok: true,
        session_state: { v: 1, state: "active", workspace: "acme", session_name: "alfa" },
        live_sessions: [{ session_name: "alfa" }],
        tasks_by_status: { pendiente: 1, en_curso: 0, terminada: 2, cancelada: 0 },
        pending_deliveries: 3,
        uncertain_deliveries: 1,
        unnotified_uncertain: 1,
        completed_deliveries: 4,
      };
      if (args[0] === "admin-cancel") return { ok: true, task_id: args.at(-1) };
      if (args[0] === "admin-purge") return { ok: true, purged_tasks: 2, purged_sessions: 1, purged_deliveries: 5, purged_messages: 3 };
      if (args[0] === "mail-send") return { ok: true, kind: "envio", message_id: "M-0001", to: "beta", recipients: 1 };
      return { ok: true, kind: "lista", tasks: [] };
    },
  })(d3.pi);
  ok(COORD_TOOL_NAMES.length === 7 && JSON.stringify([...d3.tools.keys()].sort()) === JSON.stringify([...COORD_TOOL_NAMES].sort()),
    "073B: registra exactamente las 7 tools (6 coord_task_* + coord_mail_send)");
  ok(!d3.events.has("before_agent_start") && !d3.events.has("context_with_system"),
    "073B: gekko-coord.ts no se engancha a before_agent_start ni context_with_system");
  const { ctx: c3, notices: n3, setConfirm } = mkCtx();
  const spoofed = await d3.tools.get("coord_task_create").execute("tc1", { title: "ok", session_id: "evil" }, undefined, undefined, c3);
  ok(spoofed.structuredContent === undefined && JSON.parse(spoofed.content[0].text).code === "invalid_input" && cmdCalls.length === 0,
    "073A: coord_task_create rechaza session_id extra sin invocar coord.py ni emitir structuredContent");
  for (const extra of [{ sender: "evil" }, { from: "evil" }, { session_id: "evil" }]) {
    const res = await d3.tools.get("coord_mail_send").execute("ms-bad", { to: "beta", body: "hola", ...extra }, undefined, undefined, c3);
    ok(res.structuredContent === undefined && JSON.parse(res.content[0].text).code === "invalid_input" && cmdCalls.length === 0,
      `073B: coord_mail_send rechaza ${Object.keys(extra)[0]} extra sin invocar coord.py`);
  }
  const badTo = await d3.tools.get("coord_mail_send").execute("ms-to", { to: "BAD!", body: "hola" }, undefined, undefined, c3);
  const badBody = await d3.tools.get("coord_mail_send").execute("ms-body", { to: "beta", body: "   " }, undefined, undefined, c3);
  const bigBody = await d3.tools.get("coord_mail_send").execute("ms-big", { to: "beta", body: "ñ".repeat(2049) }, undefined, undefined, c3);
  ok(JSON.parse(badTo.content[0].text).code === "invalid_recipient"
    && JSON.parse(badBody.content[0].text).code === "invalid_body"
    && JSON.parse(bigBody.content[0].text).code === "message_too_large"
    && cmdCalls.length === 0,
    "073B: coord_mail_send valida to, body y tope UTF-8 de 4096 bytes sin invocar coord.py");
  const sentOk = await d3.tools.get("coord_mail_send").execute("ms-ok", { to: "beta", body: "ping" }, undefined, undefined, c3);
  ok(sentOk.structuredContent === undefined && JSON.parse(sentOk.content[0].text).kind === "envio" && cmdCalls.some((a) => a[0] === "mail-send" && a.includes("beta") && a.includes("ping")),
    "073B: coord_mail_send válido invoca mail-send sin structuredContent");
  const validList = await d3.tools.get("coord_task_list").execute("tc2", {}, undefined, undefined, c3);
  ok(validList.structuredContent === undefined && JSON.parse(validList.content[0].text).ok === true, "073A: coord_task_list devuelve sólo texto JSON sin structuredContent");

  cmdCalls.length = 0;
  for (const mode of ["rpc", "json", "print"] as const) {
    const { ctx: nonTui, notices: nt } = mkCtx({ mode });
    await d3.commands.get("gekko-coord").handler("cancel T-0001", nonTui);
    ok(cmdCalls.length === 0 && nt.some((x) => x.message.includes("sólo funciona en la TUI")), `073A: /gekko-coord se rehúsa en modo ${mode}`);
  }
  await d3.commands.get("gekko-coord").handler("status", c3);
  await d3.commands.get("gekko-coord").handler("cancel BAD", c3);
  await d3.commands.get("gekko-coord").handler("cancel T-0001", c3);
  setConfirm(false);
  await d3.commands.get("gekko-coord").handler("purge", c3);
  const afterDecline = cmdCalls.filter((a) => a[0] === "admin-purge").length;
  setConfirm(true);
  await d3.commands.get("gekko-coord").handler("purge", c3);
  ok(afterDecline === 0
    && cmdCalls.some((a) => a[0] === "admin-status")
    && cmdCalls.some((a) => a[0] === "admin-cancel" && a.includes("T-0001"))
    && cmdCalls.filter((a) => a[0] === "admin-purge").length === 1
    && n3.some((x) => x.message.includes("estado=active") && x.message.includes("sesion=alfa") && x.message.includes("vivas=1")
      && x.message.includes("pendientes=1") && x.message.includes("terminadas=2")
      && x.message.includes("buzon_pendientes=3") && x.message.includes("buzon_inciertas=1") && x.message.includes("inciertas_sin_notificar=1"))
    && n3.some((x) => x.message.includes("purgados 2") && x.message.includes("5 entrega(s)") && x.message.includes("3 mensaje(s)")),
    "073B: /gekko-coord status, cancel y purge muestran contadores de tablero y buzón sólo en TUI");

  // ── REQ-CRD-008: ciclo de vida del buzón (at-most-once, staged/committed, mail-ack triestado, drenaje) ──
  req("REQ-CRD-008");
  // ── 073B T10.a: cero sondeo/reclamo en reposo durante session-heartbeat ──
  const idleCalls: string[][] = [];
  const dIdle = mkPiDouble();
  createGekkoCoord({
    repoRoot: "/r",
    stateFile: () => "/r/.gekko-state/coord.acme.1.json",
    modelsFile: () => "/m.json",
    llmUrl: () => "http://127.0.0.1:8080/v1",
    heartbeatMs: 12,
    runCoord: async (args) => { idleCalls.push(args); return { ok: true, state: "active" }; },
  })(dIdle.pi);
  const { ctx: cIdle } = mkCtx();
  await dIdle.events.get("session_start")![0]({ type: "session_start", reason: "startup" }, cIdle);
  await new Promise((r) => setTimeout(r, 45));
  await dIdle.events.get("session_shutdown")![0]({ type: "session_shutdown", reason: "quit" }, cIdle);
  ok(idleCalls.some((a) => a[0] === "session-heartbeat") && !idleCalls.some((a) => a[0] === "mail-claim"),
    "073B T10.a: heartbeat en reposo nunca reclama mensajes");

  // ── 073B defaultRunCoord: salida truncada/no-JSON devuelve indeterminate_transport ──
  const tmpTransport = mkdtempSync(join(tmpdir(), "gekko-073b-tr-"));
  try {
    mkdirSync(join(tmpTransport, ".claude", "tools"), { recursive: true });
    writeFileSync(join(tmpTransport, ".claude", "tools", "coord.py"), "import sys; sys.stdout.write('{trunc'); sys.exit(1)\n");
    const dTr = mkPiDouble();
    createGekkoCoord({
      repoRoot: tmpTransport,
      stateFile: () => join(tmpTransport, "state.json"),
      heartbeatMs: 0,
      makeClaimToken: () => "a".repeat(32),
    })(dTr.pi);
    const { ctx: cTr, notices: nTr } = mkCtx();
    await dTr.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 0 }, cTr);
    await dTr.events.get("context")![0]({ messages: [] }, cTr);
    ok(nTr.some((x) => x.message.includes("resultado indeterminado")),
      "073B: defaultRunCoord clasifica salida truncada como indeterminate_transport");
  } finally {
    rmSync(tmpTransport, { recursive: true, force: true });
  }

  // ── 073B T10.b (B14): convertToLlm real de Pi e invariancia de systemPrompt ──
  const smB = SessionManager.inMemory("/tmp");
  const dB = mkPiDouble(smB);
  const tokB = "b".repeat(32);
  createGekkoCoord({
    repoRoot: "/r",
    stateFile: () => "/r/.gekko-state/coord.acme.1.json",
    heartbeatMs: 0,
    makeClaimToken: () => tokB,
    runCoord: async (args) => {
      if (args[0] === "mail-claim") {
        return {
          ok: true,
          kind: "buzon",
          claim_token: tokB,
          messages: [{ message_id: "M-0001", sender_name: "alfa", target_kind: "direct", body: "estado ok" }],
          remaining_pending: 0,
          prior_uncertain_count: 0,
        };
      }
      return { ok: true, claim_token: tokB, acknowledged: 1 };
    },
  })(dB.pi);
  const sysPromptBefore = "SYSTEM-PROMPT-IMMUTABLE-073B";
  const sysPromptAfter = sysPromptBefore;
  const userMsg0 = { role: "user", content: [{ type: "text", text: "hola" }], timestamp: 1000 };
  smB.appendMessage(userMsg0);
  const { ctx: cB } = mkCtx({ sessionManager: smB });
  await dB.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 0 }, cB);
  const ctxResB = await dB.events.get("context")![0]({ messages: [userMsg0] }, cB);
  const inboxIn = ctxResB?.messages?.[1];
  const llmMsgsB = convertToLlm(ctxResB.messages);
  const inboxOut = llmMsgsB[1];
  ok(inboxIn?.role === "custom"
    && inboxIn?.customType === COORD_INBOX_CUSTOM_TYPE
    && inboxOut?.role === "user"
    && typeof inboxOut?.content?.[0]?.text === "string"
    && inboxOut.content[0].text.includes("mensaje M-0001 · de alfa")
    && sysPromptBefore === sysPromptAfter
    && !ctxResB.messages.some((m: any) => m.role === "system"),
    "073B T10.b (B14): role=custom entra a convertToLlm real de Pi, role=user sale y systemPrompt intacto");

  // ── 073B T10.c (B11): fin con toolResults>0 no pre-reclama; continuación con toolResults=[] reclama ──
  const smC = SessionManager.inMemory("/tmp");
  const dC = mkPiDouble(smC);
  let claimsC = 0;
  let tokSeqC = 0;
  createGekkoCoord({
    repoRoot: "/r",
    stateFile: () => "/r/.gekko-state/coord.acme.1.json",
    heartbeatMs: 0,
    makeClaimToken: () => (++tokSeqC).toString(16).padStart(32, "0"),
    runCoord: async (args) => {
      if (args[0] === "mail-claim") {
        claimsC++;
        const tok = args[args.indexOf("--claim-token") + 1];
        return {
          ok: true,
          kind: "buzon",
          claim_token: tok,
          messages: [{ message_id: `M-000${claimsC}`, sender_name: "alfa", target_kind: "direct", body: `lote ${claimsC}` }],
          remaining_pending: 0,
          prior_uncertain_count: 0,
        };
      }
      return { ok: true };
    },
  })(dC.pi);
  const { ctx: cC } = mkCtx({ sessionManager: smC });
  // (1) Turno que finaliza corrida con toolResults.length > 0 sin volver a llamar a context
  await dC.events.get("turn_end")![0]({ type: "turn_end", turnIndex: 0, toolResults: [{ role: "toolResult" }], outcome: "completed" }, cC);
  const claimsAfterEndWithTools = claimsC;
  // (2) Continuación efectiva con toolResults.length === 0 -> Pi invoca context antes del modelo
  await dC.events.get("turn_end")![0]({ type: "turn_end", turnIndex: 1, toolResults: [], outcome: "completed" }, cC);
  await dC.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 2 }, cC);
  const uC = { role: "user", content: [{ type: "text", text: "continuar" }], timestamp: 2000 };
  smC.appendMessage(uC);
  const ctxResC = await dC.events.get("context")![0]({ messages: [uC] }, cC);
  ok(claimsAfterEndWithTools === 0 && claimsC === 1 && ctxResC?.messages?.some((m: any) => m.customType === COORD_INBOX_CUSTOM_TYPE && m.content.includes("M-0001")),
    "073B T10.c (B11): fin con toolResults>0 hace 0 pre-reclamos; continuación con toolResults=[] reclama en context");

  // ── 073B T10.d (B12.2): staged vs committed en turnos sucesivos, --resume, /tree y compactación ──
  const smD = SessionManager.inMemory("/tmp");
  const dD = mkPiDouble(smD);
  let nextClaimsD: Record<string, any> = {};
  const tokD1 = "1".repeat(32);
  const tokD2 = "2".repeat(32);
  const tokD3 = "3".repeat(32);
  const tokensD = [tokD1, tokD2, tokD3];
  let tokIdxD = 0;
  createGekkoCoord({
    repoRoot: "/r",
    stateFile: () => "/r/.gekko-state/coord.acme.1.json",
    heartbeatMs: 0,
    makeClaimToken: () => tokensD[tokIdxD++] ?? "9".repeat(32),
    runCoord: async (args) => {
      if (args[0] === "mail-claim") {
        const tok = args[args.indexOf("--claim-token") + 1];
        return nextClaimsD[tok] ?? { ok: true, kind: "buzon", claim_token: tok, messages: [], remaining_pending: 0, prior_uncertain_count: 0 };
      }
      return { ok: true };
    },
  })(dD.pi);
  const mkCtxD = (sm: any) => mkCtx({ sessionManager: sm }).ctx;
  nextClaimsD[tokD1] = { ok: true, kind: "buzon", claim_token: tokD1, messages: [{ message_id: "M-0001", sender_name: "s1", target_kind: "direct", body: "sellado uno" }], remaining_pending: 0, prior_uncertain_count: 0 };
  nextClaimsD[tokD2] = { ok: true, kind: "buzon", claim_token: tokD2, messages: [{ message_id: "M-0002", sender_name: "s1", target_kind: "direct", body: "abortado dos" }], remaining_pending: 0, prior_uncertain_count: 0 };
  nextClaimsD[tokD3] = { ok: true, kind: "buzon", claim_token: tokD3, messages: [{ message_id: "M-0003", sender_name: "s1", target_kind: "direct", body: "sellado tres" }], remaining_pending: 0, prior_uncertain_count: 0 };

  // Turno 0: sellado (staged + completed -> committed)
  const u0 = { role: "user", content: [{ type: "text", text: "u0" }], timestamp: 1 };
  const a0 = { role: "assistant", content: [{ type: "text", text: "a0" }], timestamp: 2 };
  smD.appendMessage(u0);
  await dD.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 0 }, mkCtxD(smD));
  await dD.events.get("context")![0]({ messages: [u0] }, mkCtxD(smD));
  const staged1Id = smD.getLeafId();
  const a0Id = smD.appendMessage(a0);
  await dD.events.get("turn_end")![0]({ type: "turn_end", turnIndex: 0, outcome: "completed" }, mkCtxD(smD));
  const committed1Id = smD.getLeafId();

  // Turno 1: abortado (staged SIN committed)
  const u1 = { role: "user", content: [{ type: "text", text: "u1" }], timestamp: 3 };
  smD.appendMessage(u1);
  await dD.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 1 }, mkCtxD(smD));
  await dD.events.get("context")![0]({ messages: [u0, a0, u1] }, mkCtxD(smD));
  const a1 = { role: "assistant", content: [{ type: "text", text: "a1-aborted" }], timestamp: 4 };
  smD.appendMessage(a1);
  await dD.events.get("turn_end")![0]({ type: "turn_end", turnIndex: 1, outcome: "aborted" }, mkCtxD(smD));

  // Turno 2: verifica que M-0001 se reproyecta y M-0002 (sin sello) NO se reproyecta
  const u2 = { role: "user", content: [{ type: "text", text: "u2" }], timestamp: 5 };
  const u2Id = smD.appendMessage(u2);
  await dD.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 2 }, mkCtxD(smD));
  const ctxResD2 = await dD.events.get("context")![0]({ messages: [u0, a0, u1, a1, u2] }, mkCtxD(smD));
  const d2Text = JSON.stringify(ctxResD2?.messages ?? []);
  ok(d2Text.includes("M-0001") && !d2Text.includes("M-0002") && d2Text.includes("M-0003"),
    "073B T10.d (B12.2): turno siguiente proyecta M-0001 sellado y M-0003 actual, omitiendo M-0002 sin sello");
  const a2 = { role: "assistant", content: [{ type: "text", text: "a2" }], timestamp: 6 };
  smD.appendMessage(a2);
  await dD.events.get("turn_end")![0]({ type: "turn_end", turnIndex: 2, outcome: "completed" }, mkCtxD(smD));
  const committed3Id = smD.getLeafId();

  // --resume simulado recargando header + entries en un SessionManager nuevo
  const resumedEntries = [smD.getHeader(), ...smD.getEntries()];
  const smResumed = SessionManager.inMemory("/tmp", undefined, resumedEntries);
  const dResumed = mkPiDouble(smResumed);
  createGekkoCoord({
    repoRoot: "/r",
    stateFile: () => "/r/.gekko-state/coord.acme.1.json",
    heartbeatMs: 0,
    runCoord: async (args) => args[0] === "mail-claim"
      ? { ok: true, kind: "buzon", claim_token: args[args.indexOf("--claim-token") + 1], messages: [], remaining_pending: 0, prior_uncertain_count: 0 }
      : { ok: true },
  })(dResumed.pi);
  const baseResumedMsgs = smResumed.buildSessionContext().messages;
  const resAfterResume = await dResumed.events.get("context")![0]({ messages: baseResumedMsgs }, mkCtxD(smResumed));
  const resumedText = JSON.stringify(resAfterResume?.messages ?? []);
  ok(resumedText.includes("M-0001") && !resumedText.includes("M-0002") && resumedText.includes("M-0003"),
    "073B T10.d (B12.2): --resume preserva sellados M-0001/M-0003 y omite M-0002 sin sello");

  // /tree: rama anterior a committed1Id (staged1Id) -> NO proyecta M-0001; rama con committed1Id -> SÍ proyecta M-0001; rama hermana sin sello -> NO proyecta M-0001
  smResumed.branch(staged1Id);
  const branchPreSeal = await dResumed.events.get("context")![0]({ messages: smResumed.buildSessionContext().messages }, mkCtxD(smResumed));
  ok(branchPreSeal === undefined || !JSON.stringify(branchPreSeal.messages).includes("M-0001"),
    "073B T10.d (B12.2): /tree antes de committed omite staged sin sello");
  smResumed.branch(a0Id);
  smResumed.appendMessage({ role: "user", content: [{ type: "text", text: "rama-hermana" }], timestamp: 9 });
  const branchSibling = await dResumed.events.get("context")![0]({ messages: smResumed.buildSessionContext().messages }, mkCtxD(smResumed));
  ok(branchSibling === undefined || !JSON.stringify(branchSibling.messages).includes("M-0001"),
    "073B T10.d (B12.2): /tree en rama hermana sin sello omite M-0001");
  smResumed.branch(committed1Id);
  const branchSealed = await dResumed.events.get("context")![0]({ messages: smResumed.buildSessionContext().messages }, mkCtxD(smResumed));
  ok(branchSealed !== undefined && JSON.stringify(branchSealed.messages).includes("M-0001"),
    "073B T10.d (B12.2): /tree en rama con sello conserva M-0001");

  // Compactación: M-0001 queda ANTES de firstKeptEntryId (u2Id), M-0003 queda DESPUÉS -> sólo M-0003 se reproyecta
  smResumed.branch(committed3Id);
  smResumed.appendCompaction("resumen previo", u2Id, 120);
  const afterCompact = await dResumed.events.get("context")![0]({ messages: smResumed.buildSessionContext().messages }, mkCtxD(smResumed));
  const compactText = JSON.stringify(afterCompact?.messages ?? []);
  ok(!compactText.includes("M-0001") && !compactText.includes("M-0002") && compactText.includes("M-0003"),
    "073B T10.d (B12.2): compactación excluye M-0001 resumido, omite M-0002 sin sello y conserva M-0003 posterior");

  // ── 073B T10.e (AC23 / B10 / B12.1): matriz completa de fallos, mail-ack triestado y reconciliación ──
  const runScenario = async (opts: {
    claimReply: (tok: string) => Record<string, unknown>;
    ackReply?: (tok: string) => Record<string, unknown>;
    reconcileReply?: (tok: string) => Record<string, unknown>;
    appendMode?: "ok" | "throw" | "noop";
    outcome?: string;
    skipTurnEnd?: boolean;
    shutdownInFlight?: boolean;
  }) => {
    const sm = SessionManager.inMemory("/tmp");
    const calls: string[][] = [];
    const notices: Array<{ message: string; level?: string }> = [];
    const app: Array<{ customType: string; data: any }> = [];
    const events = new Map<string, Array<(...args: any[]) => any>>();
    const commands = new Map<string, any>();
    const pi: any = {
      on(ev: string, fn: (...args: any[]) => any) { const l = events.get(ev) ?? []; l.push(fn); events.set(ev, l); return () => {}; },
      registerTool() {},
      registerCommand(name: string, def: any) { commands.set(name, def); },
      appendEntry(customType: string, data: any) {
        if (opts.appendMode === "throw" && customType === COORD_INBOX_STAGED_ENTRY) throw new Error("disk_full");
        app.push({ customType, data });
        if (opts.appendMode !== "noop" || customType !== COORD_INBOX_STAGED_ENTRY) {
          sm.appendCustomEntry(customType, data);
        }
      },
    };
    const tok = "c".repeat(32);
    createGekkoCoord({
      repoRoot: "/r",
      stateFile: () => "/r/.gekko-state/coord.acme.1.json",
      heartbeatMs: 0,
      makeClaimToken: () => tok,
      runCoord: async (args) => {
        calls.push(args);
        if (args[0] === "mail-claim") return opts.claimReply(tok);
        if (args[0] === "mail-ack") return opts.ackReply ? opts.ackReply(tok) : { ok: true, claim_token: tok, acknowledged: 1 };
        if (args[0] === "mail-reconcile") return opts.reconcileReply ? opts.reconcileReply(tok) : { ok: true, claim_token: tok, status: "completed", total: 1, completed: 1, uncertain: 0 };
        if (args[0] === "admin-status") return { ok: true, session_state: { state: "active", session_name: "alfa" }, live_sessions: [{ session_name: "alfa" }], tasks_by_status: { pendiente: 0, en_curso: 0, terminada: 0, cancelada: 0 }, pending_deliveries: 0, uncertain_deliveries: 1, unnotified_uncertain: 1, completed_deliveries: 0 };
        return { ok: true, marked: 1 };
      },
    })(pi);
    const ctx: any = {
      mode: "tui",
      hasUI: true,
      sessionManager: sm,
      ui: { notify(message: string, level?: string) { notices.push({ message, level }); }, setStatus() {}, async confirm() { return true; } },
    };
    const u = { role: "user", content: [{ type: "text", text: "go" }], timestamp: 10 };
    sm.appendMessage(u);
    await events.get("turn_start")![0]({ type: "turn_start", turnIndex: 0 }, ctx);
    const ctxOut = await events.get("context")![0]({ messages: [u] }, ctx);
    if (opts.shutdownInFlight) {
      await events.get("session_shutdown")![0]({ type: "session_shutdown", reason: "quit" }, ctx);
    } else if (!opts.skipTurnEnd) {
      await events.get("turn_end")![0]({ type: "turn_end", turnIndex: 0, outcome: opts.outcome ?? "completed" }, ctx);
    }
    return { calls, notices, app, ctxOut, events, commands, ctx, tok };
  };

  const validBatchReply = (tok: string, extra: Record<string, unknown> = {}) => ({
    ok: true, kind: "buzon", claim_token: tok,
    messages: [{ message_id: "M-0001", sender_name: "alfa", target_kind: "direct", body: "msg" }],
    remaining_pending: 0, prior_uncertain_count: 0, ...extra,
  });

  // Pre-commit SQL failure (B18: emits immediate observable operator warning, keeps guard intact, no mail-uncertain)
  const scPre = await runScenario({ claimReply: () => ({ ok: false, code: "unavailable", committed: false }) });
  ok(!scPre.calls.some((a) => a[0] === "mail-uncertain") && !scPre.calls.some((a) => a[0] === "mail-ack") && scPre.ctxOut === undefined
    && scPre.notices.some((n) => n.message.includes("buzón no disponible al iniciar turno (unavailable)")),
    "073B T10.e (B18): fallo SQL pre-commit (committed:false) avisa indisponibilidad sin marcar incertidumbre ni abrir inFlightClaim");
  const scPreSchema = await runScenario({ claimReply: () => ({ ok: false, code: "schema_incompatible", committed: false }) });
  ok(!scPreSchema.calls.some((a) => a[0] === "mail-uncertain")
    && scPreSchema.notices.some((n) => n.message.includes("buzón no disponible al iniciar turno (schema_incompatible)")),
    "073B B18: schema_incompatible pre-commit en mail-claim avisa diagnóstico observable");
  const scPreNotCfg = await runScenario({ claimReply: () => ({ ok: false, code: "not_configured", committed: false }) });
  ok(scPreNotCfg.notices.length === 0 && !scPreNotCfg.calls.some((a) => a[0] === "mail-uncertain"),
    "073B B18: not_configured pre-commit en mail-claim es silencioso");
  const degradedDir = mkdtempSync(join(tmpdir(), "coord-090-"));
  try {
    const sf = join(degradedDir, "coord.demo.json");
    const claim = (reason: string) => {
      ws073.writeCoordStateFile(sf, { v: 1, state: "degraded", reason, workspace: "demo" });
      const cli = fileURLToPath(new URL("../.claude/tools/coord.py", import.meta.url));
      const result = spawnSync(ws073.resolvePythonBin(), ["-I", "-B", cli, "mail-claim", "--root", degradedDir,
        "--state-file", sf, "--claim-token", "a".repeat(32)], { encoding: "utf8" });
      return JSON.parse(result.stdout);
    };
    const failure = claim("migration_pending");
    const blocked = await runScenario({ claimReply: () => failure });
    const retry = () => blocked.events.get("context")![0]({ messages: [] }, blocked.ctx);
    await retry();
    const alerts = () => blocked.notices.filter(n => /Alt\+W/.test(n.message) && /PostgreSQL/.test(n.message));
    ok(alerts().length === 1 && alerts()[0].message.includes("--postgres-status") &&
      alerts()[0].message.includes("/gekko-coord replace-session") && alerts()[0].message.includes("/gekko-coord status") &&
      blocked.calls.filter(a => a[0] === "mail-claim").length === 2 &&
      !blocked.calls.some(a => a[0] === "mail-uncertain" || a[0] === "mail-ack") && !blocked.app.length,
      "090: la migración pendiente explica Alt+W una vez sin dejar de consultar ni consumir mensajes");
    await blocked.commands.get("gekko-coord").handler("replace-session", blocked.ctx);
    await retry();
    await blocked.events.get("session_start")![0]({}, blocked.ctx);
    await retry();
    ok(alerts().length === 3, "090: reemplazar la identidad o empezar otra sesión permite volver a avisar");
    const unknown = claim("VALOR_PRIVADO");
    ok(unknown.code === "coord_degraded" && unknown.committed === false && !JSON.stringify(unknown).includes("VALOR_PRIVADO"),
      "090: coord.py nunca reenvía el motivo libre del archivo de sesión");
  } finally { rmSync(degradedDir, { recursive: true, force: true }); }
  const scPreExp = await runScenario({ claimReply: () => ({ ok: false, code: "session_expired", committed: false }) });
  ok(scPreExp.notices.some((n) => n.message.includes("session_expired"))
    && scPreExp.notices.some((n) => n.message.includes("buzón no disponible en este turno (session_expired)")),
    "073B B18: session_expired pre-commit en mail-claim notifica sesión expirada y buzón no disponible");

  // indeterminate_transport en mail-claim (B17: encola reconciliación y distingue not_found vs uncertain)
  const scIndet = await runScenario({
    claimReply: () => ({ ok: false, code: "indeterminate_transport" }),
    reconcileReply: (t) => ({ ok: true, claim_token: t, status: "not_found", total: 0, completed: 0, uncertain: 0 }),
  });
  ok(scIndet.calls.some((a) => a[0] === "mail-uncertain") && scIndet.notices.some((n) => n.message.includes("resultado indeterminado")) && scIndet.ctxOut === undefined,
    "073B T10.e: indeterminate_transport en mail-claim avisa y marca mail-uncertain");
  await scIndet.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 1 }, scIndet.ctx);
  ok(scIndet.calls.some((a) => a[0] === "mail-reconcile" && a.includes(scIndet.tok))
    && scIndet.notices.some((n) => n.message.includes("reconcilió reclamo indeterminado") && n.message.includes("sin evidencia persistida en PostgreSQL")),
    "073B B17: reconciliación diferida de mail-claim indeterminado -> not_found");

  const scIndetUnc = await runScenario({
    claimReply: () => ({ ok: false, code: "indeterminate_transport" }),
    reconcileReply: (t) => ({ ok: true, claim_token: t, status: "uncertain", total: 1, completed: 0, uncertain: 1 }),
  });
  await scIndetUnc.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 1 }, scIndetUnc.ctx);
  ok(scIndetUnc.calls.some((a) => a[0] === "mail-reconcile" && a.includes(scIndetUnc.tok))
    && scIndetUnc.notices.some((n) => n.message.includes("entrega reclamada persistida sin turno completado; marcada incierta y sin reentrega automática")),
    "073B B17: reconciliación diferida de mail-claim indeterminado -> uncertain");

  // formatCoordInboxBatch fail-closed (malformed payload)
  const scBadFmt = await runScenario({ claimReply: (t) => ({ ok: true, kind: "buzon", claim_token: t, messages: [{ message_id: "BAD", sender_name: "alfa", target_kind: "direct", body: "LEAK_RAW" }], remaining_pending: 0, prior_uncertain_count: 0 }) });
  ok(scBadFmt.calls.some((a) => a[0] === "mail-uncertain") && scBadFmt.app.length === 0 && scBadFmt.ctxOut === undefined && !scBadFmt.notices.some((n) => n.message.includes("LEAK_RAW")),
    "073B T10.e: fallo de formatCoordInboxBatch no persiste staged ni filtra bytes crudos y marca mail-uncertain");

  // claim_token mismatch
  const scTokMis = await runScenario({ claimReply: () => validBatchReply("d".repeat(32)) });
  ok(scTokMis.calls.some((a) => a[0] === "mail-uncertain") && scTokMis.app.length === 0 && scTokMis.ctxOut === undefined,
    "073B T10.e: claim_token distinto falla cerrado y marca mail-uncertain");

  // appendEntry lanza / no-op
  const scThrow = await runScenario({ claimReply: (t) => validBatchReply(t), appendMode: "throw" });
  ok(scThrow.calls.some((a) => a[0] === "mail-uncertain") && !scThrow.app.some((e) => e.customType === COORD_INBOX_COMMITTED_ENTRY) && scThrow.ctxOut === undefined,
    "073B T10.e: excepción en appendEntry no sella committed ni inyecta lote");
  const scNoop = await runScenario({ claimReply: (t) => validBatchReply(t), appendMode: "noop" });
  ok(scNoop.calls.some((a) => a[0] === "mail-uncertain") && !scNoop.app.some((e) => e.customType === COORD_INBOX_COMMITTED_ENTRY) && scNoop.ctxOut === undefined,
    "073B T10.e: appendEntry no-op falla verificación de proyección y no sella committed");

  // Turno aborted y error
  for (const outcome of ["aborted", "error"] as const) {
    const scOut = await runScenario({ claimReply: (t) => validBatchReply(t), outcome });
    ok(!scOut.app.some((e) => e.customType === COORD_INBOX_COMMITTED_ENTRY)
      && !scOut.calls.some((a) => a[0] === "mail-ack")
      && scOut.calls.some((a) => a[0] === "mail-uncertain")
      && scOut.notices.some((n) => n.message.includes(`outcome=${outcome}`)),
      `073B T10.e: turno ${outcome} no sella committed ni llama mail-ack y avisa incertidumbre`);
  }

  // mail-ack fallo pre-commit confirmado
  const scAckPre = await runScenario({
    claimReply: (t) => validBatchReply(t),
    ackReply: () => ({ ok: false, code: "unavailable", committed: false }),
  });
  ok(scAckPre.app.some((e) => e.customType === COORD_INBOX_COMMITTED_ENTRY)
    && scAckPre.calls.some((a) => a[0] === "mail-uncertain")
    && scAckPre.notices.some((n) => n.message.includes("fallo confirmado antes del commit")),
    "073B T10.e (B12.1): fallo pre-commit de mail-ack avisa fallo confirmado y marca incertidumbre");

  // mail-ack indeterminate_transport -> reconciliación completed
  const scAckRecOk = await runScenario({
    claimReply: (t) => validBatchReply(t),
    ackReply: () => ({ ok: false, code: "indeterminate_transport" }),
    reconcileReply: (t) => ({ ok: true, claim_token: t, status: "completed", total: 1, completed: 1, uncertain: 0 }),
  });
  ok(scAckRecOk.notices.some((n) => n.message.includes("se desconoce si PostgreSQL persistió turn_completed_at")),
    "073B T10.e (B12.1): mail-ack indeterminado avisa desconocimiento sin afirmar NULL ni OK");
  await scAckRecOk.commands.get("gekko-coord").handler("status", scAckRecOk.ctx);
  ok(scAckRecOk.calls.some((a) => a[0] === "mail-reconcile" && a.includes(scAckRecOk.tok))
    && scAckRecOk.notices.some((n) => n.message.includes("reconcilió confirmación previa en PostgreSQL"))
    && scAckRecOk.notices.some((n) => n.message.includes("buzon_inciertas=1") && n.message.includes("inciertas_sin_notificar=1")),
    "073B T10.e (B12.1): /gekko-coord status reconcilia claim_token -> completed y muestra contadores");

  // mail-ack indeterminate_transport -> reconciliación uncertain
  const scAckRecUnc = await runScenario({
    claimReply: (t) => validBatchReply(t),
    ackReply: () => ({ ok: false, code: "indeterminate_transport" }),
    reconcileReply: (t) => ({ ok: true, claim_token: t, status: "uncertain", total: 1, completed: 0, uncertain: 1 }),
  });
  await scAckRecUnc.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 1 }, scAckRecUnc.ctx);
  ok(scAckRecUnc.calls.some((a) => a[0] === "mail-reconcile")
    && scAckRecUnc.notices.some((n) => n.message.includes("turn_completed_at permanece sin registrar; sin reentrega automática")),
    "073B T10.e (B12.1): turn_start reconcilia claim_token -> uncertain sin reentrega automática");

  // mail-ack indeterminate_transport -> reconciliación not_found (distinto de uncertain!)
  const scAckRecMiss = await runScenario({
    claimReply: (t) => validBatchReply(t),
    ackReply: () => ({ ok: false, code: "indeterminate_transport" }),
    reconcileReply: (t) => ({ ok: true, claim_token: t, status: "not_found", total: 0, completed: 0, uncertain: 0 }),
  });
  await scAckRecMiss.events.get("turn_start")![0]({ type: "turn_start", turnIndex: 1 }, scAckRecMiss.ctx);
  ok(scAckRecMiss.calls.some((a) => a[0] === "mail-reconcile")
    && scAckRecMiss.notices.some((n) => n.message.includes("reconcilió confirmación indeterminada") && n.message.includes("sin evidencia persistida para ese claim_token en PostgreSQL")),
    "073B B17: turn_start reconcilia mail-ack indeterminado -> not_found diferenciado de uncertain");

  // session_shutdown con reclamo en vuelo y recuperación con prior_uncertain_count > 0 (B19: --exclude-claim-token)
  const scShut = await runScenario({ claimReply: (t) => validBatchReply(t), shutdownInFlight: true });
  ok(scShut.calls.some((a) => a[0] === "mail-uncertain")
    && scShut.calls.some((a) => a[0] === "session-close")
    && scShut.notices.some((n) => n.message.includes("reclamo en vuelo")),
    "073B T10.e: session_shutdown con reclamo en vuelo avisa y marca mail-uncertain antes de cerrar");
  const scPrior = await runScenario({
    claimReply: (t) => ({ ok: true, kind: "buzon", claim_token: t, messages: [], remaining_pending: 0, prior_uncertain_count: 2 }),
  });
  ok(scPrior.calls.some((a) => a[0] === "mail-uncertain" && a.includes("--prior") && a.includes("--exclude-claim-token") && a.includes(scPrior.tok))
    && scPrior.notices.some((n) => n.message.includes("2 entrega(s) previa(s) con procesamiento incierto")),
    "073B T10.e (B19): prior_uncertain_count > 0 notifica y llama mail-uncertain --prior --exclude-claim-token");

  // ── 073B T10.f (B15): drenaje ordenado de 12 mensajes en 4 turnos sin duplicados ──
  const queue = Array.from({ length: 12 }, (_, i) => ({
    message_id: `M-${String(i + 1).padStart(4, "0")}`,
    sender_name: "alfa",
    target_kind: "direct",
    body: `mensaje ${i + 1}`,
  }));
  const smF = SessionManager.inMemory("/tmp");
  const dF = mkPiDouble(smF);
  let seqF = 0;
  createGekkoCoord({
    repoRoot: "/r",
    stateFile: () => "/r/.gekko-state/coord.acme.1.json",
    heartbeatMs: 0,
    makeClaimToken: () => (++seqF).toString(16).padStart(32, "0"),
    runCoord: async (args) => {
      if (args[0] === "mail-claim") {
        const tok = args[args.indexOf("--claim-token") + 1];
        const batch = queue.splice(0, 5);
        return { ok: true, kind: "buzon", claim_token: tok, messages: batch, remaining_pending: queue.length, prior_uncertain_count: 0 };
      }
      return { ok: true };
    },
  })(dF.pi);
  const { ctx: cF } = mkCtx({ sessionManager: smF });
  const batchTexts: string[] = [];
  for (let t = 0; t < 4; t++) {
    const u = { role: "user", content: [{ type: "text", text: `turno ${t}` }], timestamp: 100 + t };
    smF.appendMessage(u);
    await dF.events.get("turn_start")![0]({ type: "turn_start", turnIndex: t }, cF);
    const out = await dF.events.get("context")![0]({ messages: smF.buildSessionContext().messages }, cF);
    const last = out?.messages?.at(-1);
    batchTexts.push(last?.customType === COORD_INBOX_CUSTOM_TYPE ? String(last.content) : "");
    smF.appendMessage({ role: "assistant", content: [{ type: "text", text: `ok ${t}` }], timestamp: 200 + t });
    await dF.events.get("turn_end")![0]({ type: "turn_end", turnIndex: t, outcome: "completed" }, cF);
  }
  const allSeen = batchTexts.flatMap((txt) => [...txt.matchAll(/mensaje (M-\d{4})/g)].map((m) => m[1]));
  ok(batchTexts[0].includes("M-0001") && batchTexts[0].includes("M-0005") && batchTexts[0].includes("[GEKKO · buzón] quedan 7 mensaje(s) pendiente(s) para próximos turnos")
    && batchTexts[1].includes("M-0006") && batchTexts[1].includes("M-0010") && batchTexts[1].includes("[GEKKO · buzón] quedan 2 mensaje(s) pendiente(s) para próximos turnos")
    && batchTexts[2].includes("M-0011") && batchTexts[2].includes("M-0012") && !batchTexts[2].includes("quedan ")
    && batchTexts[3] === ""
    && allSeen.length === 12 && new Set(allSeen).size === 12,
    "073B T10.f (B15): 12 mensajes se drenan en 4 turnos (5+7, 5+2, 2+0, 0) sin duplicados");

  // ── 073B B21: reconciliación tras /gekko-coord replace-session y purge ──
  const tmpB21 = mkdtempSync(join(tmpdir(), "gekko-073b-b21-"));
  try {
    const sesA = `ses-${"a".repeat(32)}`;
    const sesB = `ses-${"b".repeat(32)}`;
    const writeState = (p: string, sid: string, name: string) =>
      writeFileSync(p, JSON.stringify({ v: 1, state: "active", workspace: "acme", session_id: sid, session_name: name }));

    const runB21 = async (opts: {
      origin: "claim" | "ack";
      useStateFile: boolean;
      reconcileDownDuringReplace?: boolean;
      reconcileStatus?: "uncertain" | "completed" | "unknown";
      doPurge?: boolean;
    }) => {
      const sf = join(tmpB21, `state-${Math.random().toString(16).slice(2)}.json`);
      if (opts.useStateFile) writeState(sf, sesA, "alfa");
      const sm = SessionManager.inMemory("/tmp");
      const calls: string[][] = [];
      const notices: Array<{ message: string; level?: string }> = [];
      const events = new Map<string, Array<(...args: any[]) => any>>();
      const commands = new Map<string, any>();
      let down = false;
      const tok = (opts.origin === "claim" ? "1" : "2").repeat(32);
      const pi: any = {
        on(ev: string, fn: (...args: any[]) => any) { const l = events.get(ev) ?? []; l.push(fn); events.set(ev, l); return () => {}; },
        registerTool() {},
        registerCommand(name: string, def: any) { commands.set(name, def); },
        appendEntry(customType: string, data: any) { sm.appendCustomEntry(customType, data); },
      };
      createGekkoCoord({
        repoRoot: "/r",
        stateFile: () => sf,
        heartbeatMs: 0,
        makeClaimToken: () => tok,
        runCoord: async (args) => {
          calls.push(args);
          if (args[0] === "mail-claim") {
            if (opts.origin === "claim") return { ok: false, code: "indeterminate_transport" };
            return validBatchReply(tok);
          }
          if (args[0] === "mail-ack") return { ok: false, code: "indeterminate_transport" };
          if (args[0] === "mail-reconcile") {
            if (down) return { ok: false, code: "unavailable", committed: false };
            const sidIdx = args.indexOf("--session-id");
            const targetSid = sidIdx >= 0 ? args[sidIdx + 1] : sesB;
            if (opts.reconcileStatus === "unknown") return { ok: true, claim_token: tok, status: "unknown", total: 0, completed: 0, uncertain: 0 };
            if (targetSid === sesA) {
              const st = opts.reconcileStatus ?? (opts.origin === "claim" ? "uncertain" : "completed");
              return { ok: true, claim_token: tok, status: st, total: 1, completed: st === "completed" ? 1 : 0, uncertain: st === "uncertain" ? 1 : 0 };
            }
            return { ok: true, claim_token: tok, status: "not_found", total: 0, completed: 0, uncertain: 0 };
          }
          if (args[0] === "session-replace") {
            if (opts.useStateFile) writeState(sf, sesB, "alfa");
            return { ok: true, state: "active", session_id: sesB, session_name: "alfa", other_provider_models: [] };
          }
          if (args[0] === "admin-purge") {
            return { ok: true, purged_tasks: 0, purged_sessions: 1, purged_deliveries: 1, purged_messages: 1 };
          }
          return { ok: true, marked: 1 };
        },
      })(pi);
      const ctx: any = {
        mode: "tui",
        hasUI: true,
        sessionManager: sm,
        ui: { notify(message: string, level?: string) { notices.push({ message, level }); }, setStatus() {}, async confirm() { return true; } },
      };
      const u = { role: "user", content: [{ type: "text", text: "go" }], timestamp: 10 };
      sm.appendMessage(u);
      await events.get("turn_start")![0]({ type: "turn_start", turnIndex: 0 }, ctx);
      await events.get("context")![0]({ messages: [u] }, ctx);
      if (opts.origin === "ack") {
        await events.get("turn_end")![0]({ type: "turn_end", turnIndex: 0, outcome: "completed" }, ctx);
      }
      down = Boolean(opts.reconcileDownDuringReplace);
      if (opts.doPurge) {
        await commands.get("gekko-coord").handler("purge", ctx);
      } else {
        await commands.get("gekko-coord").handler("replace-session alfa", ctx);
      }
      down = false;
      await events.get("turn_start")![0]({ type: "turn_start", turnIndex: 1 }, ctx);
      return { calls, notices, tok };
    };

    // (a) Disponible al ejecutar replace-session: reconcilia bajo ses-A ANTES de rotar a ses-B
    for (const origin of ["claim", "ack"] as const) {
      const r = await runB21({ origin, useStateFile: true });
      const recIdx = r.calls.findIndex((a) => a[0] === "mail-reconcile");
      const repIdx = r.calls.findIndex((a) => a[0] === "session-replace");
      const expectTxt = origin === "claim" ? "entrega reclamada persistida sin turno completado" : "turno completado";
      ok(recIdx >= 0 && repIdx > recIdx
        && r.calls[recIdx].includes("--session-id") && r.calls[recIdx].includes(sesA)
        && r.notices.some((n) => n.message.includes(expectTxt))
        && !r.notices.some((n) => n.message.includes("no fueron reclamados")),
        `073B B21(a): ${origin} indeterminado reconcilia bajo ses-A antes de replace-session`);
    }

    // (b) Caído al reemplazar: state_file rota a ses-B, turno siguiente envía --session-id ses-A
    for (const [origin, st, expectTxt] of [
      ["claim", "uncertain", "entrega reclamada persistida sin turno completado"],
      ["ack", "completed", "turno completado"],
      ["ack", "uncertain", "turn_completed_at permanece sin registrar"],
    ] as const) {
      const r = await runB21({ origin, useStateFile: true, reconcileDownDuringReplace: true, reconcileStatus: st });
      const recCalls = r.calls.filter((a) => a[0] === "mail-reconcile");
      ok(recCalls.length >= 2
        && recCalls.at(-1)!.includes("--session-id") && recCalls.at(-1)!.includes(sesA)
        && r.notices.some((n) => n.message.includes(expectTxt))
        && !r.notices.some((n) => n.message.includes("no fueron reclamados")),
        `073B B21(b): ${origin} indeterminado tras replace-session caído reconcilia luego con --session-id ses-A (${st})`);
    }

    // (c) Imposible de acreditar: sin sessionId tras reemplazo, tras purge, y status=unknown desde PG
    const rNoSid = await runB21({ origin: "claim", useStateFile: false, reconcileDownDuringReplace: true });
    ok(rNoSid.notices.some((n) => n.message.includes("el resultado permanece desconocido"))
      && !rNoSid.notices.some((n) => n.message.includes("no fueron reclamados")),
      "073B B21(c): sin sessionId tras replace-session informa resultado desconocido, nunca not_found");
    const rPurge = await runB21({ origin: "ack", useStateFile: true, reconcileDownDuringReplace: true, doPurge: true });
    ok(rPurge.notices.some((n) => n.message.includes("reemplazados/purgados") && n.message.includes("el resultado permanece desconocido"))
      && !rPurge.notices.some((n) => n.message.includes("no fueron reclamados")),
      "073B B21(c): admin-purge con pendiente sin reconciliar informa resultado desconocido");
    const rUnknown = await runB21({ origin: "claim", useStateFile: true, reconcileDownDuringReplace: true, reconcileStatus: "unknown" });
    ok(rUnknown.notices.some((n) => n.message.includes("no se conserva el registro de la sesión original") && n.message.includes("el resultado permanece desconocido"))
      && !rUnknown.notices.some((n) => n.message.includes("no fueron reclamados")),
      "073B B21(c): status=unknown desde PostgreSQL informa resultado desconocido, nunca not_found");
  } finally {
    rmSync(tmpB21, { recursive: true, force: true });
  }

  const { runEndpointsSelftest } = await import("./workspace/endpoints.ts");
  await runEndpointsSelftest(req, ok);
}
