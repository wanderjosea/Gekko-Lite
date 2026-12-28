// Acceso del operador a la red de la toolbox (spec 051, REQ-OP-004..005).
import { isAbsolute, join, resolve, sep } from "node:path";
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync, realpathSync } from "node:fs";
import { t } from "../panel/i18n.ts";
import { CliError, type EgressMode, checkWorkspace, readRegularFile, requireName, rootDir, workspaceDir } from "./base.ts";
import {
  type ImageDefaults, type NetConflictResult, type ToolboxFs, isRegularFile, netIsolationOk, parseImageDefaults, realToolboxFs, requireGuardedPaths, same,
  toolboxIsolationOk, toolboxMountsOk, toolboxPlan, vpnRemotes,
} from "./containers.ts";
import {
  CONTAINER_ID, type InspectEntry, type Run, type RunResult, firstLine, inspectNamed, parseInspect, realRun, requireContainerId,
} from "./docker.ts";
import { type VpnRemote, egressEntries, egressEntry, egressRules, netRunArgs } from "./egress.ts";
import {
  type ExecMode, OVPN_DEST, SESSIONS_DIR, SESSIONS_TMPFS_OPTIONS, guardedFiles, netName, opName, readExecMode, realPathOrParent,
  toolboxName,
} from "./exec.ts";
import { validateNftRuleset } from "./nft.ts";
import { onboarding } from "./onboarding.ts";
import { hostsUpdate, scopeEntries, scopeName, scopePairs } from "./targets.ts";
import { DEFAULT_PUBLIC_DNS, type WorkspaceNetwork, parsePublicDns, realOrResolved, resolvUpdate, resolveEffectiveOvpn } from "./vpn.ts";

export const OP_SOCK_DEST = "/run/gekko-op";
export const OP_BIN_DEST = "/usr/local/libexec/gekko-op";
const POLICY_MAX_BYTES = 64 * 1024;

export function policySnapshot(egress: EgressMode, entries: string[], pairs: [string, string][]): string {
  if (egress !== "scope" && egress !== "internet") throw new Error(`modo de salida inválido '${String(egress)}'`);
  for (const entry of entries) if (egressEntry(entry) !== entry) throw new Error(`entrada de policy no normalizada '${entry}'`);
  for (const [ip, name] of pairs) {
    if (egressEntry(ip) !== ip || ip.includes("/") || scopeName(name) !== name) throw new Error(`par de policy inválido '${ip} ${name}'`);
  }
  const json = JSON.stringify({ version: 1, egress, entries, pairs });
  if (Buffer.byteLength(json) > POLICY_MAX_BYTES) throw new Error(`snapshot de policy excede ${POLICY_MAX_BYTES} bytes`);
  return Buffer.from(json).toString("base64url");
}

export function opSockDir(root: string, ws: string): string {
  return join(root, ".gekko-state", "op-socks", ws);
}

export function opBinDir(root: string): string {
  return join(root, ".gekko-state", "op-bin");
}

export function opRunArgs(o: { name: string; image: string; root: string; wsDir: string; net: string; sockDir: string; binDir?: string; authorization?: boolean }): string[] {
  if (!CONTAINER_ID.test(o.net)) throw new Error("opRunArgs necesita el ID de 64 hex del lateral de red");
  const binDir = o.binDir ?? opBinDir(o.root);
  for (const p of [o.root, o.wsDir, o.sockDir, binDir]) {
    if (p.includes(":")) throw new Error(`la ruta '${p}' contiene ':' y no se puede montar`);
  }
  if (o.wsDir.includes(",")) throw new Error(`la ruta '${o.wsDir}' contiene ',' y no sirve como destino de tmpfs`);
  const tools = `${o.root}/.claude/tools`;
  return ["run", "-d", "--init", "--name", o.name, "--network", `container:${o.net}`, "--cap-drop=MKNOD",
    "-v", `${o.wsDir}:${o.wsDir}`,
    ...guardedFiles(o.authorization === true).flatMap((file) => ["-v", `${o.wsDir}/${file}:${o.wsDir}/${file}:ro`]),
    "--mount", `type=tmpfs,destination=${o.wsDir}/${SESSIONS_DIR},${SESSIONS_TMPFS_OPTIONS}`,
    "-v", `${tools}:${tools}:ro`,
    "-v", `${o.sockDir}:${OP_SOCK_DEST}`,
    "-v", `${binDir}:${OP_BIN_DEST}:ro`,
    "-w", o.wsDir, o.image, "sleep", "infinity"];
}

export function opMountsOk(inspectJson: string, root: string, wsDir: string, sockDir: string, authorization = false, binDir = opBinDir(root)): boolean {
  const mounts = parseInspect(inspectJson)?.Mounts;
  if (!Array.isArray(mounts)) return false;
  const tools = `${root}/.claude/tools`;
  const rest = mounts.map((m) => `${m.Type}|${m.Source}|${m.Destination}|${m.RW}`).sort();
  const expected = [`bind|${wsDir}|${wsDir}|true`, `bind|${tools}|${tools}|false`, `bind|${sockDir}|${OP_SOCK_DEST}|true`,
    `bind|${binDir}|${OP_BIN_DEST}|false`,
    `tmpfs||${wsDir}/${SESSIONS_DIR}|true`,
    ...guardedFiles(authorization).map((file) => `bind|${wsDir}/${file}|${wsDir}/${file}|false`)].sort();
  return same(rest, expected);
}

export function opIsolationOk(entry: InspectEntry, image: ImageDefaults, net: string): boolean {
  return toolboxIsolationOk(entry, image, net);
}

// Al adjuntarse a un lateral YA en marcha sin repetir GEKKO_OVPN, se acepta un único montaje `:ro` en /vpn/target.ovpn
// cuyo origen en el host esté fuera del workspace (el lateral lo levantó Pi con VPN). Con `ovpn` explícito rige netIsolationOk.
export function netAttachOk(entry: InspectEntry, image: ImageDefaults, wsDir: string, ovpn?: string, realPath?: (p: string) => string): boolean {
  if (ovpn !== undefined) return netIsolationOk(entry, image, ovpn);
  if (netIsolationOk(entry, image, undefined)) return true;
  const mounts = entry.Mounts ?? [];
  if (mounts.length !== 1) return false;
  const m = mounts[0];
  if (m.Type !== "bind" || m.Destination !== OVPN_DEST || m.RW !== false || !m.Source || !isAbsolute(m.Source)) return false;
  const resolveReal = realPath ?? realpathSync;
  const toReal = (p: string) => { try { return realPathOrParent(p, resolveReal); } catch { return resolve(p); } };
  if ((toReal(m.Source) + sep).startsWith(toReal(wsDir) + sep)) return false;
  return netIsolationOk(entry, image, m.Source);
}

// Valida la forma exacta de `nft list ruleset` de la spec 030 (y 052 en modo `internet`): tablas, 4 ganchos en drop, sin
// accept extraños, con tun* bajo VPN y @private completo en ambas tablas + established,related bajo internet (sin VPN).
export function rulesetValid(listed: RunResult, vpnActive = false, mode: EgressMode = "scope"): boolean {
  return listed.code === 0 && validateNftRuleset(listed.out, vpnActive, mode, true);
}

function ensurePrivateDirChain(dirs: string[], uid: number): string {
  for (const p of dirs) {
    try { lstatSync(p); }
    catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      mkdirSync(p, { mode: 0o700 });
    }
    let fd: number;
    try { fd = openSync(p, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW); }
    catch { throw new CliError(`'${p}' debe ser un directorio real (no un enlace simbólico)`); }
    try {
      const st = fstatSync(fd);
      if (!st.isDirectory()) throw new CliError(`'${p}' debe ser un directorio real (no un enlace simbólico)`);
      if (st.uid !== uid) throw new CliError(`'${p}' no pertenece al usuario del operador`);
      fchmodSync(fd, 0o700);
    } finally { closeSync(fd); }
  }
  return dirs[dirs.length - 1];
}

function realEnsureOpSockDir(root: string, ws: string, uid: number): string {
  const stateDir = join(root, ".gekko-state");
  const baseDir = join(stateDir, "op-socks");
  return ensurePrivateDirChain([stateDir, baseDir, opSockDir(root, ws)], uid);
}

export function realEnsureOpBinDir(root: string, uid: number): string {
  const stateDir = join(root, ".gekko-state");
  return ensurePrivateDirChain([stateDir, opBinDir(root)], uid);
}

/** Perfil de ZAP del workspace. Fuera de la carpeta montada: un complemento plantado desde el contenedor correría en el host. */
export function ensureZapDir(root: string, ws: string, uid: number): string {
  const stateDir = join(root, ".gekko-state"), base = join(stateDir, "zap");
  return ensurePrivateDirChain([stateDir, base, join(base, requireName(ws))], uid);
}

export type EnsureOpOpts = {
  root: string; ws: string; mode: ExecMode; image: string; ovpn?: string;
  scope?: string[]; hosts?: [string, string][]; egress?: EgressMode; dns?: string[]; uid: number; run: Run;
  fs?: ToolboxFs; ensureSockDir?: (root: string, ws: string, uid: number) => string;
  ensureBinDir?: (root: string, uid: number) => string;
};

export function ensureOperator(o: EnsureOpOpts): { opId: string; netId: string; sockDir: string; vpnActive: boolean } {
  if (o.mode !== "toolbox") throw new CliError(`el workspace '${o.ws}' está en modo '${o.mode}': el acceso del operador sólo aplica en modo 'toolbox'`);
  const name = opName(o.ws), net = netName(o.ws), tb = toolboxName(o.ws);
  const wsDir = workspaceDir(o.root, o.ws);
  const fs = o.fs ?? realToolboxFs;
  const egress: EgressMode = o.egress ?? "scope";
  if (egress !== "scope" && egress !== "internet") throw new CliError(`modo de salida inválido '${String(egress)}'`);
  if (egress === "internet" && o.ovpn !== undefined) throw new CliError(`GEKKO_OVPN='${o.ovpn}' está definida y no se puede combinar con salida 'internet' (mutuamente excluyentes: quita GEKKO_OVPN o cambia la salida a 'scope')`);
  let resolvArgs: string[] | null = null;
  if (egress === "internet") {
    try { resolvArgs = resolvUpdate(o.dns ?? [...DEFAULT_PUBLIC_DNS]); } catch (e) { throw new CliError((e as Error).message); }
  }
  if (o.ovpn !== undefined && !isAbsolute(o.ovpn)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' debe ser una ruta absoluta`);
  const { authorization } = requireGuardedPaths(wsDir, fs);
  const sockDir = opSockDir(o.root, o.ws);
  const binDir = opBinDir(o.root);
  const opArgs = (netId: string) => opRunArgs({ name, image: o.image, root: o.root, wsDir, net: netId, sockDir, binDir, authorization });
  let netArgs: string[];
  try { opArgs("0".repeat(64)); netArgs = netRunArgs({ name: net, image: o.image, ovpn: o.ovpn }); } catch (e) { throw new CliError((e as Error).message); }
  if (o.ovpn !== undefined && !isRegularFile(o.ovpn)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' no es un archivo existente`);
  const realOr = (p: string): string => { try { return realPathOrParent(p, realpathSync); } catch { return resolve(p); } };
  if (o.ovpn !== undefined && (realOr(o.ovpn) + sep).startsWith(realOr(wsDir) + sep)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' está dentro del workspace, que el modelo puede escribir: muévelo fuera`);
  // Se validan los directorios privados ANTES de llamar a docker (un enlace simbólico falla sin invocar nada).
  (o.ensureSockDir ?? realEnsureOpSockDir)(o.root, o.ws, o.uid);
  (o.ensureBinDir ?? realEnsureOpBinDir)(o.root, o.uid);
  const entries = egressEntries(o.scope ?? []);
  const docker = o.run("docker", ["version", "--format", "{{.Server.Version}}"]);
  if (docker.code === 127) throw new CliError("docker no está instalado o no está en el PATH");
  if (docker.code !== 0) {
    throw new CliError(/permission denied/i.test(docker.err) ? "sin permiso para usar docker (¿tu usuario está en el grupo docker?)" : `docker no responde: ${firstLine(docker.err)}`);
  }
  const imageInspect = o.run("docker", ["image", "inspect", "--format", "{{.Id}}\t{{json .Config}}", o.image]);
  if (imageInspect.code !== 0) throw new CliError(`falta la imagen ${o.image}: constrúyela con 'make -C toolbox build'`);
  const image = parseImageDefaults(imageInspect.out);
  const netSeen = inspectNamed(o.run, net), opSeen = inspectNamed(o.run, name);
  const netRunning = netSeen?.entry.State?.Running === true, opRunning = opSeen?.entry.State?.Running === true;
  let netId = "";
  if (netSeen !== null) {
    const netOk = netRunning ? netAttachOk(netSeen.entry, image, wsDir, o.ovpn) : netIsolationOk(netSeen.entry, image, o.ovpn);
    if (!netOk) throw new CliError(`ya existe un contenedor '${net}' con otros montajes o aislamiento/imagen distintos: no se adopta (bórralo con 'docker rm -f ${net}')`);
    netId = requireContainerId(netSeen.entry.Id ?? "", `docker inspect ${net}`);
  }
  const plan = opSeen === null ? toolboxPlan("absent", false)
    : toolboxPlan(opRunning ? "running" : "stopped", netSeen !== null && opMountsOk(opSeen.raw, o.root, wsDir, sockDir, authorization) && opIsolationOk(opSeen.entry, image, netId));
  if (plan === "refuse") throw new CliError(`ya existe un contenedor '${name}' con otros montajes, red o aislamiento/imagen distintos: no se adopta (bórralo con 'docker rm -f ${name}')`);
  const existingId = plan === "run" ? "" : requireContainerId(opSeen!.entry.Id ?? "", `docker inspect ${name}`);

  let remotes: VpnRemote[] | null = null, rules = "";
  if (!netRunning) {
    remotes = o.ovpn === undefined ? null : vpnRemotes(o.ovpn, o.run);
    try { rules = egressRules(entries, remotes, egress); } catch (e) { throw new CliError((e as Error).message); }
  }

  let vpnActive = false;
  if (netRunning) {
    // D1(a): el lateral ya está arriba (p. ej. con Pi abierto): se verifica el filtro vivo SIN pisarlo con scope.txt de disco.
    vpnActive = (netSeen!.entry.Mounts ?? []).some((m) => m.Destination === OVPN_DEST);
    if (egress === "internet" && vpnActive) throw new CliError(`el lateral '${net}' lleva VPN montada y no es compatible con salida 'internet'`);
    const listed = o.run("docker", ["exec", netId, "nft", "list", "ruleset"]);
    if (!rulesetValid(listed, vpnActive, egress)) throw new CliError(`el filtro de salida de '${net}' no está activo o no es el esperado (${firstLine(listed.err) || "reglas inválidas"}): sin filtro no hay acceso del operador`);
  }
  for (const dir of [wsDir, ...fs.ownedSubdirs(wsDir, o.uid)]) {
    const acl = o.run("setfacl", ["-m", `d:u:${o.uid}:rwx,u:${o.uid}:rwx`, dir]);
    if (acl.code !== 0) throw new CliError(`no se pudo aplicar la ACL a '${dir}' (${acl.code === 127 ? "falta setfacl" : firstLine(acl.err)})`);
  }
  if (!netRunning) {
    if (opRunning) {
      const stopped = o.run("docker", ["stop", existingId]);
      if (stopped.code !== 0) throw new CliError(`docker stop ${name} falló: ${firstLine(stopped.err)}`);
    }
    if (netSeen !== null) {
      const staleTb = inspectNamed(o.run, tb);
      if (staleTb?.entry.State?.Running === true && staleTb.entry.HostConfig?.NetworkMode === `container:${netId}` && CONTAINER_ID.test(staleTb.entry.Id ?? "")) {
        const stoppedTb = o.run("docker", ["stop", staleTb.entry.Id!]);
        if (stoppedTb.code !== 0) throw new CliError(`docker stop ${tb} falló: ${firstLine(stoppedTb.err)}`);
      }
    }
    const up = netSeen === null ? o.run("docker", netArgs) : o.run("docker", ["start", netId]);
    if (up.code !== 0) throw new CliError(`docker ${netSeen === null ? "run" : "start"} de '${net}' falló: ${firstLine(up.err)}`);
    if (netSeen === null) netId = requireContainerId(up.out.trim(), "docker run");
    vpnActive = o.ovpn !== undefined;
    const loaded = o.run("docker", ["exec", netId, "nft", rules]);
    const listed = loaded.code === 0 ? o.run("docker", ["exec", netId, "nft", "list", "ruleset"]) : loaded;
    if (!rulesetValid(listed, vpnActive, egress)) {
      o.run("docker", ["stop", netId]);
      throw new CliError(`no se pudo cargar el filtro de salida en '${net}' (${loaded.code === 127 ? "falta nft en la imagen: reconstrúyela con 'make -C toolbox build'" : firstLine(listed.err) || "el filtro releído no es el esperado"}): sin filtro no hay acceso del operador`);
    }
    if (resolvArgs !== null) {
      const dnsWritten = o.run("docker", ["exec", netId, ...resolvArgs]);
      if (dnsWritten.code !== 0) {
        o.run("docker", ["stop", netId]);
        throw new CliError(`no se pudo configurar /etc/resolv.conf en '${net}': ${firstLine(dnsWritten.err)}`);
      }
    }
    if (o.hosts !== undefined && o.hosts.length > 0) {
      const named = o.run("docker", ["exec", netId, ...hostsUpdate(o.hosts)]);
      if (named.code !== 0) throw new CliError(`no se pudieron escribir los nombres del scope en /etc/hosts de '${net}': ${firstLine(named.err)}`);
    }
    if (o.ovpn !== undefined && o.run("docker", ["exec", netId, "pgrep", "-x", "openvpn"]).code !== 0) {
      for (const r of (remotes ?? []).filter((x, i, all) => x.host !== undefined && all.findIndex((y) => y.host === x.host) === i)) {
        const pinned = o.run("docker", ["exec", netId, "sh", "-c", 'printf "%s %s\\n" "$1" "$2" >> /etc/hosts', "_", r.ip, r.host!]);
        if (pinned.code !== 0) throw new CliError(`no se pudo fijar '${r.host}' en /etc/hosts de '${net}': ${firstLine(pinned.err)}`);
      }
      const vpn = o.run("docker", ["exec", "-d", netId, "openvpn", "--config", OVPN_DEST, "--script-security", "1", "--log", "/tmp/openvpn.log"]);
      if (vpn.code !== 0) throw new CliError(`no se pudo arrancar OpenVPN en '${net}': ${firstLine(vpn.err)}`);
    }
  }

  if (plan === "reuse" && netRunning) return { opId: existingId, netId, sockDir, vpnActive };
  const started = plan === "run" ? o.run("docker", opArgs(netId)) : o.run("docker", ["start", existingId]);
  if (started.code !== 0) throw new CliError(`docker ${plan === "run" ? "run" : "start"} de '${name}' falló: ${firstLine(started.err)}`);
  const opId = plan === "run" ? requireContainerId(started.out.trim(), "docker run") : existingId;
  return { opId, netId, sockDir, vpnActive };
}

// Spec 053 (A1a): comprueba si `gekko-net-<ws>` existe con una configuración de VPN distinta a `next`.
// Compartir la red no acredita que un contenedor pertenezca al workspace. Verificar también imagen y montajes.
export function inspectNetConflict(o: { root: string; ws: string; image: string; next: WorkspaceNetwork; run: Run }): NetConflictResult {
  const net = netName(o.ws), tb = toolboxName(o.ws), op = opName(o.ws);
  let netSeen: { entry: InspectEntry; raw: string } | null;
  try { netSeen = inspectNamed(o.run, net); }
  catch { return { kind: "none" }; } // docker ausente o sin respuesta: no bloquea el menú, ensureToolbox decidirá al lanzar
  if (netSeen === null) return { kind: "none" };
  const ovpnMount = (netSeen.entry.Mounts ?? []).find((m) => m.Destination === OVPN_DEST);
  const currentOvpn = ovpnMount?.Source;
  const nextOvpn = o.next.kind === "vpn" ? o.next.ovpn : undefined;
  if (currentOvpn === undefined && nextOvpn === undefined) return { kind: "none" };
  if (currentOvpn !== undefined && nextOvpn !== undefined && realOrResolved(currentOvpn) === realOrResolved(nextOvpn)) return { kind: "none" };
  const imageInspect = o.run("docker", ["image", "inspect", "--format", "{{.Id}}\t{{json .Config}}", o.image]);
  if (imageInspect.code !== 0) return { kind: "foreign", reason: t("falta la imagen {image}: constrúyela con 'make -C toolbox build'", { image: o.image }) };
  const image = parseImageDefaults(imageInspect.out);
  if (!netIsolationOk(netSeen.entry, image, currentOvpn) || !CONTAINER_ID.test(netSeen.entry.Id ?? "")) {
    return { kind: "foreign", reason: t("ya existe un contenedor '{net}' con otros montajes o aislamiento/imagen distintos: no se reemplaza automáticamente (bórralo con 'docker rm -f {net}')", { net }) };
  }
  const netId = netSeen.entry.Id!;
  const ids: string[] = [], names: string[] = [];
  const dir = workspaceDir(o.root, o.ws);
  const authorization = realToolboxFs.kind(join(dir, "AUTHORIZATION.md")) === "file";
  for (const cname of [tb, op]) {
    const seen = inspectNamed(o.run, cname);
    if (!seen) continue;
    const valid = cname === tb
      ? toolboxIsolationOk(seen.entry, image, netId) && toolboxMountsOk(seen.raw, o.root, dir, authorization)
      : opIsolationOk(seen.entry, image, netId) && opMountsOk(seen.raw, o.root, dir, opSockDir(o.root, o.ws), authorization);
    if (!valid || !CONTAINER_ID.test(seen.entry.Id ?? "")) {
      return { kind: "foreign", reason: t("No se verificó la identidad, imagen, red o montajes de '{name}'. No se reemplaza ningún contenedor.", { name: cname }) };
    }
    ids.push(seen.entry.Id!);
    names.push(cname);
  }
  ids.push(netId);
  names.push(net);
  return { kind: "vpn-mismatch", ids, names };
}

export function opBinDirCommand(): string {
  return realEnsureOpBinDir(rootDir(), process.getuid!());
}

export function opCommand(ws: string | undefined): string {
  const valid = requireName(ws);
  const wsDir = checkWorkspace(valid);
  if (onboarding(rootDir(), valid)?.active === false) throw new CliError("Configuración pendiente. Activá el workspace con Alt+W.");
  const mode = readExecMode(wsDir);
  const { egress, ovpn } = resolveEffectiveOvpn(rootDir(), valid, process.env.GEKKO_OVPN);
  let dns: string[] | undefined;
  if (egress === "internet") {
    try { dns = parsePublicDns(process.env.GEKKO_DNS); } catch (e) { throw new CliError((e as Error).message); }
  }
  const scopeText = readRegularFile(join(wsDir, "scope.txt")) ?? "";
  const entries = egressEntries(scopeEntries(scopeText));
  const pairs = scopePairs(scopeText);
  const res = ensureOperator({
    root: rootDir(), ws: valid, mode, image: process.env.GEKKO_TOOLBOX_IMAGE || "gekko-toolbox:latest",
    ovpn, egress, dns, uid: process.getuid!(), run: realRun,
    scope: entries,
    hosts: pairs,
  });
  return `${res.opId}\t${res.netId}\t${res.sockDir}\t${res.vpnActive ? "vpn" : "novpn"}\t${policySnapshot(egress, entries, pairs)}`;
}
