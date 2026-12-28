// Pruebas de Alt+W con el diálogo real y E/S del operador, DNS y Docker inyectadas.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { fakeRun, netInspectOf } from "./gekko-workspace-selftest.ts";
import {
  configureWorkspace, readWorkspaceNetwork, reviewWorkspace, writeExecMode, writeWorkspaceNetwork,
  type ExecMode, type Run,
} from "./gekko-workspace.ts";

export async function runOnboardingSelftest(req: (id: string) => void, ok: (c: boolean, m: string) => void, tmp: string) {
  const root = mkdtempSync(join(tmp, "onboarding-"));
  const name = "demo090", dir = join(root, "engagements", name);
  const scope = join(dir, "scope.txt"), exec = join(dir, "exec");
  const decision = join(root, ".gekko-state", "onboarding", name);
  const vpn = join(root, "local.ovpn");
  const stored = () => existsSync(decision) ? readFileSync(decision, "utf8").split(" ")[0] : "";
  const fromDisk = () => readFileSync(scope, "utf8");
  mkdirSync(dir, { recursive: true });
  writeFileSync(scope, "");
  writeFileSync(join(dir, "workspace-type"), "CLIENT 2026-12-25T00:00:00.000Z\n");
  writeFileSync(join(dir, ".gekko-onboarding"), "f".repeat(32) + "\n");
  writeFileSync(vpn, "dev tun\nremote 192.0.2.99 1194 udp\n");
  const watched = ["GEKKO_WORKSPACE", "GEKKO_WS_ROOT", "GEKKO_WORKSPACE_DIR", "GEKKO_OVPN", "GEKKO_PYTHON", "GEKKO_COORD_STATE", "HOME"];
  const saved = watched.map(k => process.env[k]);
  Object.assign(process.env, { GEKKO_WORKSPACE: name, GEKKO_WS_ROOT: root, GEKKO_WORKSPACE_DIR: dir });
  const isolatedHome = join(root, "home");
  mkdirSync(isolatedHome, { recursive: true });
  process.env.HOME = isolatedHome;
  delete process.env.GEKKO_OVPN;
  let calls: string[] = [], prompts: string[] = [], notices: string[] = [];
  const docker: Run = (_file, args) => {
    calls.push(args[0]);
    return { code: 1, out: "", err: "Error: No such container" };
  };
  const initial = { pending: true, scope: "", mode: null, egress: null };
  // Una ruta relativa falla en el CLI antes de Docker sólo si llegó a validar el bloqueo y la decisión.
  const child = (fd?: number) => spawnSync(process.execPath, [
    "--no-warnings", "--experimental-strip-types", fileURLToPath(new URL("./gekko-workspace.ts", import.meta.url)), "toolbox", name,
  ], {
    env: { GEKKO_WS_ROOT: root, PATH: process.env.PATH, GEKKO_EGRESS_SCOPE: "192.0.2.11", GEKKO_OVPN: "invalida.ovpn", GEKKO_CONFIG_LOCK: fd ? "3" : "" },
    stdio: ["ignore", "pipe", "pipe", fd ?? "ignore"], encoding: "utf8", timeout: 5000,
  }).stderr;
  async function dialog(steps: string[], inputs: string[] = [], opts: {
    confirm?: () => void; fail?: boolean; current?: ExecMode; approved?: string; run?: Run; busy?: boolean;
  } = {}) {
    calls = []; prompts = []; notices = [];
    const read = async () => inputs.shift();
    const ui = {
      select: async (title: string, options: string[]) => {
        prompts.push(title, ...options);
        const step = steps.shift();
        if (step?.startsWith("Confirmar")) opts.confirm?.();
        if (!step) return undefined;
        const choice = options.find(opt => opt.startsWith(step));
        if (!choice) throw new Error(`Paso '${step}' ausente en ${options.join(" / ")}`);
        return choice;
      },
      input: read, editor: read,
      notify: (s: string) => { notices.push(s); },
    };
    const session = opts.current ? { pending: false, scope: opts.approved ?? fromDisk(), mode: opts.current, egress: "scope" as const } : initial;
    return configureWorkspace(ui, () => !opts.busy, async (_text, mode, fd) => {
      calls.push("apply-" + mode);
      if (opts.fail) {
        ok(/ruta absoluta/.test(child(fd)), "090: el CLI hijo reutiliza el bloqueo del padre durante la aplicación");
        throw new Error("fallo simulado de Docker");
      }
      writeExecMode(dir, mode);
    }, { ...session, run: opts.run ?? docker, resolve: async host => host === "demo.test" ? ["192.0.2.1", "192.0.2.1", "192.0.2.2"] : null });
  }
  const failed = async (task: Promise<unknown>, match: RegExp) => {
    try { await task; return false; } catch (e) { return match.test(String(e)); }
  };
  const activate = () => ["Ejecución", "Toolbox", "Activar", "Confirmar"];
  try {
    req("REQ-WS-021");
    ok(!await dialog(["Activar", "Cancelar"]) && !existsSync(exec) && notices.length > 0,
      "090: no hay modo ni alcance implícitos");
    ok(!await dialog(["Objetivos", "Cancelar"], ["999.1.2.3"]) && notices.length > 0 && !fromDisk(),
      "090: se explica un objetivo inválido sin guardarlo");
    ok(!await dialog(["Objetivos", "Cancelar", "Cancelar"], ["demo.test"]) && !fromDisk() &&
      prompts.some(s => s.includes("192.0.2.1") && s.includes("192.0.2.2")), "090: DNS se revisa y se puede rechazar");
    ok(!await dialog(["Objetivos", "Ejecución", "OS", "Activar", "Cancelar"], ["192.0.2.8"]) &&
      !fromDisk() && !stored() && !calls.length && prompts.some(s => s.includes("demo090") && s.includes("CLIENT")) &&
      prompts.some(s => s.includes("host") && s.split("192.0.2.8").length === 2),
      "090: el resumen identifica el workspace, advierte OS y cancelar descarta todos los cambios");
    ok(!await dialog(["Ejecución", "Toolbox", "Red", "VPN", "Cancelar"], ["relativa.ovpn"]) && notices.length > 0 &&
      readWorkspaceNetwork(root, name).kind === "scope", "090: se rechaza una ruta VPN relativa sin cambiar la red");
    req("REQ-EGR-008");
    const downloads = join(isolatedHome, "Downloads"), discoveredVpn = join(downloads, "auto099.ovpn");
    mkdirSync(downloads, { recursive: true });
    writeFileSync(discoveredVpn, "dev tun\nremote 192.0.2.99 1194 udp\n");
    ok(!await dialog(["Ejecución", "Toolbox", "Red", "VPN", "~/Downloads/auto099.ovpn", "Cancelar"]) &&
      prompts.some(s => s.includes("~/Downloads/auto099.ovpn") && s.includes("remote 192.0.2.99:1194/udp")) &&
      prompts.includes("Escribir otra ruta…") && prompts.includes("Cancelar"),
      "099-AC1: Alt+W autodetecta HOME/Downloads y ofrece candidato, ruta manual y cancelar");
    unlinkSync(discoveredVpn);
    const legacy = join(dir, ".gekko-onboarding");
    const marker = readFileSync(legacy);
    unlinkSync(legacy);
    try {
      ok(!await dialog(["Cancelar"], [], { current: "os" }) &&
        prompts.some(s => s.includes("En uso · OS") && s.includes("sin filtro")) && !prompts.some(s => s.includes("Restringida")),
        "090: la vista de OS no promete el filtro de Toolbox");
    } finally { writeFileSync(legacy, marker); }
    writeFileSync(scope, "192.0.2.10\n");
    req("REQ-WS-020");
    const first = reviewWorkspace(name), second = reviewWorkspace(name);
    const release = first.lock();
    try {
      let busy = false;
      try { second.lock()(); } catch (e) { busy = /proceso|ocupado/.test(String(e)); }
      ok(busy, "090: otro escritor no puede aplicar bajo el mismo bloqueo");
    } finally { release(); }
    ok(await failed(dialog(activate(), [], { confirm: () => writeFileSync(scope, "192.0.2.11\n") }), /cambi|revis/i) &&
      !calls.some(c => c === "rm" || c.startsWith("apply")) && !stored() && fromDisk() === "192.0.2.11\n",
      "090: otra sesión cambia el alcance y la confirmación obsoleta no lo pisa ni reemplaza contenedores");
    ok(await failed(dialog(activate(), [], { confirm: () => writeWorkspaceNetwork(root, name, { kind: "internet" }) }), /cambi|revis/i) &&
      readWorkspaceNetwork(root, name).kind === "internet" && !stored() && !existsSync(exec),
      "090: la red modificada tras la revisión se conserva y no hay activación");
    writeWorkspaceNetwork(root, name, { kind: "scope" });
    ok(await failed(dialog(activate(), [], { confirm: () => writeFileSync(scope, fromDisk()) }), /cambi|revis/i) &&
      !stored(), "090: una nueva versión con igual contenido también exige revisar");
    req("REQ-WS-022");
    ok(await failed(dialog(["Ejecución", "Toolbox", "Red", "VPN", "Activar", "Confirmar"], [vpn], {
      confirm: () => writeFileSync(vpn, "dev tun\nremote 192.0.2.98 1194 udp\n"),
    }), /cambi|revis/i) && !stored() && !calls.includes("apply-toolbox"),
      "090: si cambia la VPN elegida tras el resumen, se pide otra revisión sin activar");
    const mismatch = fakeRun({ net: { code: 0, out: netInspectOf(true, [{ Source: vpn, Destination: "/vpn/target.ovpn", RW: false }]), err: "" } });
    ok(!await dialog([...activate(), "Cancelar"], [], { run: mismatch.run }) && !stored() &&
      !mismatch.calls.some(c => c[1] === "rm") && prompts.some(p => p.includes("gekko-net-demo090") && p.includes("shells")),
      "090: rechazar el reemplazo de VPN conserva los contenedores y el bloqueo");
    ok(await failed(dialog([...activate(), "Reemplazar"], [], { run: mismatch.run, confirm: () => writeFileSync(scope, fromDisk()) }), /cambi|revis/i) &&
      !mismatch.calls.some(c => c[1] === "rm") && !stored(), "090: no se retiran contenedores si la confirmación dejó de ser vigente");
    const foreign = fakeRun({ net: { code: 0, out: netInspectOf(true, [{ Source: vpn, Destination: "/vpn/target.ovpn", RW: false }]).replace("sha256:test", "sha256:other"), err: "" } });
    ok(await failed(dialog(activate(), [], { run: foreign.run }), /lateral|ajeno|adopt|reemplaz|aislamiento|imagen/i) &&
      !foreign.calls.some(c => c[1] === "rm") && !calls.includes("apply-toolbox") && !stored(),
      "090: Alt+W rechaza el lateral ajeno sin reemplazarlo ni activar");
    const inode = statSync(scope).ino;
    ok(await failed(dialog(activate(), [], { fail: true }), /Docker/) && stored() === "applying" &&
      !existsSync(exec), "090: el fallo de Toolbox no elige OS y deja una operación recuperable");
    ok(/pendiente/.test(child()), "090: un CLI independiente no puede iniciar Toolbox durante una activación interrumpida");
    ok(!await dialog(["Cancelar"]) && prompts.some(p => p.includes("incompleta")) && stored() === "applying",
      "090: la reapertura identifica la activación incompleta y sigue pendiente");
    const markerPg = join(root, ".gekko-state", "findings-installation.json");
    const python = join(root, "python090");
    const applied = join(root, "pg-applied");
    writeFileSync(python, `#!/usr/bin/env python3
import fcntl, json, os, sys
from pathlib import Path
args = sys.argv
root = Path(args[args.index("--root")+1])
assert root == Path(__file__).parent
action = args[args.index("migration")+1]
if "--workspace" in args:
    assert args[args.index("--workspace")+1] == "demo090"
target = root / "pg-applied"
if action == "status":
    state = "ready" if "--workspace" not in args or target.exists() else "migration_pending"
    print(json.dumps({"state": state, "pending": "workspace" if state != "ready" else None}))
elif action == "check":
    assert "--review" in args
    print((root / "pg-source").read_text())
elif action == "activate":
    assert (root / ".gekko-state/onboarding/demo090").read_text().startswith("active ")
    assert args[args.index("--review")+1] == json.loads((root / "pg-source").read_text())["review"]
    fd = os.open(root / "engagements" / "demo090", os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    source = args[args.index("--source")+1]
    target.write_text(source)
    print(json.dumps({"state": "active", "source": source}))
`, { mode: 0o700 });
    process.env.GEKKO_PYTHON = python;
    writeFileSync(markerPg, "{}");
    const fixture = (source = "new", rows = 0, review = "a".repeat(64)) =>
      writeFileSync(join(root, "pg-source"), JSON.stringify({ source, rows, review }));
    fixture();
    ok(await dialog(["Objetivos", "Confirmar", "Ejecución", "OS", ...activate(), "Más tarde"], ["demo.test, *.example.test"]) &&
      stored() === "active" && calls.includes("apply-toolbox") && !calls.includes("apply-os") &&
      fromDisk().includes("192.0.2.1  # demo.test") && fromDisk().includes("192.0.2.2  # demo.test") && fromDisk().includes("*.example.test") &&
      statSync(scope).ino === inode && fromDisk().includes("# (reemplazado"),
      "090: reintentar activa el último modo elegido con DNS confirmado, wildcard e historial sin cambiar el inodo");
    req("REQ-WS-023");
    const combined = "Confirmar y preparar PostgreSQL", postpone = "Confirmar y dejar PostgreSQL para después";
    ok(!prompts.includes(combined) && prompts.some(p => p.includes("PostgreSQL") && p.includes(name)) && !existsSync(applied) &&
      notices.some(n => n.includes("Workspace activado") && n.includes("Alt+W")),
      "092: recuperar applying exige revisar PostgreSQL por separado y permite posponerlo");
    const source = "file:" + "b".repeat(64);
    fixture(source, 3);
    process.env.GEKKO_COORD_STATE = join(root, ".gekko-state", "coord.demo090.json");
    const pg = (...steps: string[]) => dialog(["PostgreSQL", ...steps], [], { current: "toolbox" });
    await pg("Más tarde");
    ok(!existsSync(applied) && prompts.some(p => p.includes("3") && p.includes("copia") && !p.includes(source)),
      "090: un JSONL previo exige revisión de cantidad y copia, sin revelar el token");
    ok(prompts.indexOf("PostgreSQL · Hallazgos y buzón") > prompts.findIndex(p => p.startsWith("Red · ")) &&
      prompts.indexOf("PostgreSQL · Hallazgos y buzón") < prompts.indexOf("Guardar") &&
      prompts.indexOf("Guardar") < prompts.indexOf("Cancelar"),
      "REQ-WS-023: Alt+W agrupa PostgreSQL con las opciones configurables antes de Guardar y Cancelar");
    await dialog(["PostgreSQL", "Activar PostgreSQL"], [], { current: "toolbox", busy: true });
    ok(!existsSync(applied) && notices.some(n => n.includes("turno")), "090: no se migra durante un turno en curso");
    await pg("Activar PostgreSQL");
    ok(existsSync(applied) && readFileSync(applied, "utf8") === source && !calls.length &&
      notices.some(n => n.includes("PostgreSQL") && n.includes("replace-session") && n.includes("/gekko-coord status") && n.includes("active")),
      "090: Alt+W usa el origen revisado sin volver a guardar el modo ni renovar la identidad");
    await pg();
    ok(!prompts.includes("Activar PostgreSQL") && notices.some(n => /activ|list/i.test(n)),
      "090: un espacio ya migrado no propone una segunda activación");
    if (existsSync(applied)) unlinkSync(applied);
    writeFileSync(join(root, "pg-source"), JSON.stringify({ source: "TEXTO_PRIVADO", rows: 7 }));
    await pg();
    ok(!existsSync(applied) && notices.length > 0 && ![...prompts, ...notices].join("").includes("TEXTO_PRIVADO"),
      "090: un origen inválido falla cerrado sin mostrar la salida del CLI");
    delete process.env.GEKKO_COORD_STATE;
    const pending = readFileSync(decision, "utf8").replace(/^active /, "pending ");
    const setup = (step: string) => ["Ejecución", "Toolbox", "Activar", step];
    fixture();
    writeFileSync(decision, pending);
    ok(!await dialog(setup("Cancelar")) && stored() === "pending" && !existsSync(applied) && prompts.includes(postpone),
      "092: el resumen ofrece posponer y cancelar conserva el alta y el registro pendientes");
    ok(await failed(dialog(setup(combined), [], { fail: true }), /Docker/) && stored() === "applying" && !existsSync(applied),
      "092: si falla el alta no arranca PostgreSQL");
    writeFileSync(decision, pending);
    ok(await dialog(setup(postpone)) && stored() === "active" && !existsSync(applied) && !prompts.includes("Activar PostgreSQL"),
      "092: posponer completa el alta sin una segunda pregunta ni importación");
    writeFileSync(decision, pending);
    fixture(source);
    ok(await dialog([...setup("Confirmar"), "Más tarde"]) && !prompts.includes(combined) &&
      prompts.some(p => p.includes("copia") && p.includes("0")) && !existsSync(applied),
      "092: un archivo vacío se revisa por separado con su copia");
    writeFileSync(decision, pending);
    fixture();
    ok(await dialog(setup(combined), [], { confirm: () => fixture(source, 0, "f".repeat(64)) }) &&
      stored() === "active" && !existsSync(applied) && notices.some(n => n.includes("Alt+W")) &&
      !notices.join("").includes("AssertionError"), "092: un origen nuevo tras confirmar exige otra revisión sin revertir el alta");
    writeFileSync(decision, pending);
    fixture();
    ok(await dialog(setup(combined)) && stored() === "active" && readFileSync(applied, "utf8") === "new" &&
      prompts.some(p => p.includes("registro vacío") && p.includes(name)) && !prompts.includes("Activar PostgreSQL") &&
      notices.some(n => n.includes("reabrir") && !n.includes("replace-session")),
      "092: la primera confirmación anticipa el registro nuevo y lo prepara una vez, sin bloqueo ni cambio de sesión");
    unlinkSync(markerPg);
    req("REQ-WS-022");
    const modeInode = statSync(exec).ino;
    ok(!await dialog(["Activar", "Cancelar"]) && !calls.some(c => c.startsWith("apply")) &&
      prompts.some(p => p.includes("192.0.2.1")), "090: otra sesión pendiente revisa en lugar de heredar la activación");
    ok(await dialog(["Red", "VPN", "Guardar", "Confirmar"], [vpn], { current: "toolbox" }) &&
      readWorkspaceNetwork(root, name).kind === "vpn" && statSync(exec).ino === modeInode,
      "090: Alt+W de un workspace activo configura VPN y conserva el inodo de exec");
    ok(!await dialog(["Guardar", "Cancelar"], [], { current: "toolbox", approved: "192.0.2.1\n" }) &&
      prompts.some(s => s.includes("192.0.2.2") && s.includes("+")), "090: una ampliación ajena se compara con lo aprobado por esta sesión");
  } finally {
    watched.forEach((k, i) => { if (saved[i] === undefined) delete process.env[k]; else process.env[k] = saved[i]; });
  }
}
