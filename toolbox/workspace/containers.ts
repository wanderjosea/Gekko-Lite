// Contenedores del workspace: crear, reutilizar o rechazar gekko-tb-<ws> y gekko-net-<ws>.
import { lstatSync, readdirSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";
import { t } from "../panel/i18n.ts";
import { CliError, type EgressMode, checkWorkspace, readRegularFile, requireName, rootDir, workspaceDir } from "./base.ts";
import { CONTAINER_ID, type InspectEntry, type Run, firstLine, inspectNamed, parseInspect, realRun, requireContainerId } from "./docker.ts";
import { type VpnRemote, egressEntries, egressEntry, egressRules, netRunArgs } from "./egress.ts";
import { OVPN_DEST, SESSIONS_DIR, guardedFiles, netName, opName, toolboxName, toolboxRunArgs } from "./exec.ts";
import { egressRulesetOk } from "./nft.ts";
import { hostsUpdate, scopeEntries, scopePairs } from "./targets.ts";
import { ensureWorkspaceScreenshotDirs } from "./image-paste.ts";
import {
  DEFAULT_PUBLIC_DNS, ovpnDevOk, ovpnDirectivesSafe, parseOvpnRemotes, parsePublicDns, resolvUpdate,
  resolveEffectiveOvpn,
} from "./vpn.ts";

export function toolboxPlan(state: "absent" | "stopped" | "running", mountsOk: boolean): "run" | "start" | "reuse" | "refuse" {
  if (state === "absent") return "run";
  if (!mountsOk) return "refuse";
  return state === "stopped" ? "start" : "reuse";
}
export type ImageDefaults = { id: string; entrypoint: string[] | null; user: string };

// Montajes exactos: workspace (rw); exec, scope.txt y —si existe— AUTHORIZATION.md (ro) sobre sí mismos; el tmpfs que
// enmascara .pi-sessions; .claude/tools (ro) en sus mismas rutas; nada más (el .ovpn vive en el lateral, spec 030).
export function toolboxMountsOk(inspectJson: string, root: string, wsDir: string, authorization = false): boolean {
  const mounts = parseInspect(inspectJson)?.Mounts;
  if (!Array.isArray(mounts)) return false;
  const tools = `${root}/.claude/tools`;
  const rest = mounts.map((m) => `${m.Type}|${m.Source}|${m.Destination}|${m.RW}`).sort();
  const expected = [`bind|${wsDir}|${wsDir}|true`, `bind|${tools}|${tools}|false`, `tmpfs||${wsDir}/${SESSIONS_DIR}|true`,
    ...guardedFiles(authorization).map((file) => `bind|${wsDir}/${file}|${wsDir}/${file}|false`)].sort();
  return same(rest, expected);
}

const sameJson = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

// Lo común a los dos contenedores del workspace; red, capacidades de más y dispositivos los decide cada uno.
function baseIsolationOk(entry: InspectEntry, image: ImageDefaults): boolean {
  const h = entry.HostConfig;
  return entry.Image === image.id && image.id.startsWith("sha256:") && !!h
    && !(h.DeviceCgroupRules?.length) && h.Privileged === false && h.Init === true
    && same((h.CapDrop ?? []).map((cap) => cap.replace(/^CAP_/, "")), ["MKNOD"]) // sin MKNOD el root del contenedor no planta un dispositivo que el host abra
    && h.PidMode === "" && h.IpcMode === "private" && h.UsernsMode === "" && !(h.SecurityOpt?.length)
    && Object.keys(h.PortBindings ?? {}).length === 0 && h.PublishAllPorts === false
    && !(h.ExtraHosts?.length) && !(h.Dns?.length) && !(h.DeviceRequests?.length) && ["", "no"].includes(h.RestartPolicy?.Name ?? "")
    && sameJson(entry.Config?.Cmd, ["sleep", "infinity"]) && sameJson(entry.Config?.Entrypoint, image.entrypoint) && (entry.Config?.User ?? "") === image.user
    && Array.isArray(entry.Mounts) && entry.Mounts.every((m) => m.Type !== "bind" || m.Propagation === "rprivate");
}

// El contenedor del modelo: sin capacidades de más, sin dispositivos y sin red propia, unido a la del lateral `net` (ID).
// Uno creado antes de la spec 030 (NET_ADMIN, en bridge) no pasa.
export function toolboxIsolationOk(entry: InspectEntry, image: ImageDefaults, net: string): boolean {
  const h = entry.HostConfig;
  return baseIsolationOk(entry, image) && !!h && CONTAINER_ID.test(net) && h.NetworkMode === `container:${net}`
    && Object.keys(entry.NetworkSettings?.Networks ?? {}).length === 0 && !(h.CapAdd?.length) && !(h.Devices?.length);
}

// El lateral: bridge por defecto, NET_ADMIN y /dev/net/tun, y como único montaje el .ovpn (sólo lectura) si se dio.
export function netIsolationOk(entry: InspectEntry, image: ImageDefaults, ovpn?: string): boolean {
  const h = entry.HostConfig, mounts = entry.Mounts ?? [];
  return baseIsolationOk(entry, image) && !!h
    && same(Object.keys(entry.NetworkSettings?.Networks ?? {}), ["bridge"]) && (h.NetworkMode === "default" || h.NetworkMode === "bridge")
    && same((h.CapAdd ?? []).map((cap) => cap.replace(/^CAP_/, "")), ["NET_ADMIN"]) // docker 29 informa CAP_NET_ADMIN
    && h.Devices?.length === 1 && h.Devices[0].PathOnHost === "/dev/net/tun" && h.Devices[0].PathInContainer === "/dev/net/tun" && h.Devices[0].CgroupPermissions === "rwm"
    && (ovpn === undefined ? mounts.length === 0
      : mounts.length === 1 && mounts[0].Type === "bind" && mounts[0].Source === ovpn && mounts[0].Destination === OVPN_DEST && mounts[0].RW === false);
}

export function same(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

export type NetConflictResult =
  | { kind: "none" }
  | { kind: "vpn-mismatch"; ids: string[]; names: string[] }
  | { kind: "foreign"; reason: string };

// Lo que ensureToolbox necesita saber del disco del workspace; inyectable para probar sin crear archivos.
export type ToolboxFs = {
  kind(path: string): "file" | "dir" | "other" | "missing"; // sin seguir enlaces simbólicos
  ownedSubdirs(wsDir: string, uid: number): string[];       // directorios de primer nivel del workspace que son del operador
};

export const realToolboxFs: ToolboxFs = {
  kind(path) {
    try {
      const stat = lstatSync(path);
      return stat.isFile() ? "file" : stat.isDirectory() ? "dir" : "other";
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return "missing";
      throw e;
    }
  },
  ownedSubdirs(wsDir, uid) {
    return readdirSync(wsDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && lstatSync(join(wsDir, entry.name)).uid === uid)
      .map((entry) => join(wsDir, entry.name));
  },
};

// ¿Existe ya gekko-tb-<nombre>? null = docker ausente, sin permiso o sin respuesta (REQ-TBX-013).
export function dockerContainerExists(name: string, run: Run = realRun): boolean | null {
  const r = run("docker", ["inspect", "--type", "container", toolboxName(name)]);
  return r.code === 0 ? true : /no such (object|container)/i.test(r.err) ? false : null;
}

export const containerClashText = (name: string) =>
  `ya existe el contenedor '${toolboxName(name)}' (de un workspace anterior): bórralo con 'docker rm -f ${toolboxName(name)}' o elige otro nombre`;

// `scope` = las líneas de scope.txt que entran al filtro (las que no son IPv4/CIDR se ignoran, como en el guard).
type EnsureOpts = { root: string; ws: string; image: string; ovpn?: string; scope?: string[]; hosts?: [string, string][]; egress?: EgressMode; dns?: string[]; uid: number; run: Run; fs?: ToolboxFs };

// `docker image inspect --format '{{.Id}}\t{{json .Config}}'`; Entrypoint y User no existen en la salida cuando la imagen no los define.
export function parseImageDefaults(out: string): ImageDefaults {
  const [id = "", config = "{}"] = out.trim().split("\t");
  try {
    const parsed = JSON.parse(config) as { Entrypoint?: string[] | null; User?: string };
    return { id, entrypoint: parsed.Entrypoint ?? null, user: parsed.User ?? "" };
  } catch {
    return { id: "", entrypoint: null, user: "" };
  }
}

// Archivos que deciden modo/scope y el almacén de sesiones: docker crearía un directorio (de root) donde falte un
// archivo o el directorio, así que se exige que existan antes de crear el contenedor.
export function requireGuardedPaths(wsDir: string, fs: ToolboxFs): { authorization: boolean } {
  for (const file of ["exec", "scope.txt"]) {
    if (fs.kind(join(wsDir, file)) !== "file") throw new CliError(`'${join(wsDir, file)}' debe ser un archivo regular (se monta de sólo lectura en el contenedor)`);
  }
  if (fs.kind(join(wsDir, SESSIONS_DIR)) !== "dir") throw new CliError(`falta el directorio '${join(wsDir, SESSIONS_DIR)}' (lo crea el lanzador; el contenedor lo enmascara con un tmpfs)`);
  return { authorization: fs.kind(join(wsDir, "AUTHORIZATION.md")) === "file" };
}

// Los `remote` del .ovpn como IP:puerto. Un nombre se resuelve aquí, en el host, una vez: el filtro sólo conoce direcciones.
export function vpnRemotes(ovpn: string, run: Run): VpnRemote[] {
  const text = readRegularFile(ovpn) ?? "";
  const safe = ovpnDirectivesSafe(text);
  if (!safe.ok) throw new CliError(`GEKKO_OVPN='${ovpn}' contiene una configuración OpenVPN no permitida: ${safe.reason}`);
  if (!ovpnDevOk(text)) throw new CliError(`GEKKO_OVPN='${ovpn}' debe usar un túnel 'dev tun' (el filtro de salida sólo cubre tun*; 'tap' u otro nombre no se admite)`);
  const parsed = parseOvpnRemotes(text);
  if (parsed.length === 0) throw new CliError(`GEKKO_OVPN='${ovpn}' no tiene ninguna línea 'remote': no se puede permitir el servidor de la VPN en el filtro`);
  const remotes: VpnRemote[] = [];
  for (const r of parsed) {
    if (!Number.isInteger(r.port) || r.port < 1 || r.port > 65535) throw new CliError(`GEKKO_OVPN: puerto inválido en 'remote ${r.host}'`);
    let ips = egressEntry(r.host) === r.host && !r.host.includes("/") ? [r.host] : [];
    if (ips.length === 0) {
      if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(r.host)) throw new CliError("GEKKO_OVPN: una línea 'remote' nombra un host inválido");
      const resolved = run("getent", ["ahostsv4", r.host]);
      ips = [...new Set(resolved.out.split("\n").map((line) => line.split(/\s+/)[0]).filter((ip) => egressEntry(ip) === ip && !ip.includes("/")))];
      if (resolved.code !== 0 || ips.length === 0) throw new CliError(`GEKKO_OVPN: no se pudo resolver el servidor de la VPN '${r.host}'`);
    }
    for (const ip of ips) remotes.push({ ip, port: r.port, proto: r.proto, ...(ips[0] === r.host ? {} : { host: r.host }) });
  }
  return remotes;
}

// Deja arriba los dos contenedores del workspace y devuelve el ID del contenedor del modelo, ya validado (todo `docker
// exec` posterior usa el ID: un contenedor reemplazado bajo Pi falla cerrado). Orden (spec 030): lateral → filtro cargado
// y releído → VPN → contenedor del modelo, que sólo existe unido a esa red. Las comprobaciones que rehúsan ocurren antes
// de crear, arrancar o detener nada.
export function ensureToolbox(o: EnsureOpts): string {
  const name = toolboxName(o.ws), net = netName(o.ws);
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
  const tbArgs = (netId: string) => toolboxRunArgs({ name, image: o.image, root: o.root, wsDir, net: netId, authorization });
  let netArgs: string[];
  try { tbArgs("0".repeat(64)); netArgs = netRunArgs({ name: net, image: o.image, ovpn: o.ovpn }); } catch (e) { throw new CliError((e as Error).message); }
  if (o.ovpn !== undefined && !isRegularFile(o.ovpn)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' no es un archivo existente`);
  // El workspace está montado en escritura en el contenedor del modelo: un .ovpn ahí lo reescribe el modelo (otro
  // `remote` = una salida; un `up` = una orden en el lateral).
  const realOr = (p: string): string => { try { return realpathSync(p); } catch { return resolve(p); } };
  if (o.ovpn !== undefined && (realOr(o.ovpn) + sep).startsWith(realOr(wsDir) + sep)) throw new CliError(`GEKKO_OVPN='${o.ovpn}' está dentro del workspace, que el modelo puede escribir: muévelo fuera`);
  const entries = egressEntries(o.scope ?? []);
  const docker = o.run("docker", ["version", "--format", "{{.Server.Version}}"]);
  if (docker.code === 127) throw new CliError("docker no está instalado o no está en el PATH");
  if (docker.code !== 0) {
    throw new CliError(/permission denied/i.test(docker.err) ? "sin permiso para usar docker (¿tu usuario está en el grupo docker?)" : `docker no responde: ${firstLine(docker.err)}`);
  }
  const imageInspect = o.run("docker", ["image", "inspect", "--format", "{{.Id}}\t{{json .Config}}", o.image]);
  if (imageInspect.code !== 0) throw new CliError(`falta la imagen ${o.image}: constrúyela con 'make -C toolbox build'`);
  const image = parseImageDefaults(imageInspect.out);
  const netSeen = inspectNamed(o.run, net), tbSeen = inspectNamed(o.run, name);
  let netId = "";
  if (netSeen !== null) {
    if (!netIsolationOk(netSeen.entry, image, o.ovpn)) throw new CliError(`ya existe un contenedor '${net}' con otros montajes o aislamiento/imagen distintos: no se adopta (bórralo con 'docker rm -f ${net}')`);
    netId = requireContainerId(netSeen.entry.Id ?? "", `docker inspect ${net}`);
  }
  const netRunning = netSeen?.entry.State?.Running === true, tbRunning = tbSeen?.entry.State?.Running === true;
  const plan = tbSeen === null ? toolboxPlan("absent", false)
    : toolboxPlan(tbRunning ? "running" : "stopped", netSeen !== null && toolboxMountsOk(tbSeen.raw, o.root, wsDir, authorization) && toolboxIsolationOk(tbSeen.entry, image, netId));
  if (plan === "refuse") throw new CliError(`ya existe un contenedor '${name}' con otros montajes, red o aislamiento/imagen distintos: no se adopta (bórralo con 'docker rm -f ${name}'; desde la spec 030 no lleva NET_ADMIN y se une a la red de '${net}')`);
  const existingId = plan === "run" ? "" : requireContainerId(tbSeen!.entry.Id ?? "", `docker inspect ${name}`);
  const remotes = o.ovpn === undefined ? null : vpnRemotes(o.ovpn, o.run);
  let rules: string;
  try { rules = egressRules(entries, remotes, egress); } catch (e) { throw new CliError((e as Error).message); }
  for (const dir of [wsDir, ...fs.ownedSubdirs(wsDir, o.uid)]) {
    const acl = o.run("setfacl", ["-m", `d:u:${o.uid}:rwx,u:${o.uid}:rwx`, dir]);
    if (acl.code !== 0) throw new CliError(`no se pudo aplicar la ACL a '${dir}' (${acl.code === 127 ? "falta setfacl" : firstLine(acl.err)})`);
  }
  if (!netRunning) {
    // La red de un lateral detenido murió con él: un contenedor del modelo que siga en marcha se detiene y vuelve a
    // arrancar DESPUÉS de cargar el filtro en la red nueva.
    if (tbRunning) {
      const stopped = o.run("docker", ["stop", existingId]);
      if (stopped.code !== 0) throw new CliError(`docker stop ${name} falló: ${firstLine(stopped.err)}`);
    }
    if (netSeen !== null) {
      const staleOp = inspectNamed(o.run, opName(o.ws));
      if (staleOp?.entry.State?.Running === true && staleOp.entry.HostConfig?.NetworkMode === `container:${netId}` && CONTAINER_ID.test(staleOp.entry.Id ?? "")) {
        const stoppedOp = o.run("docker", ["stop", staleOp.entry.Id!]);
        if (stoppedOp.code !== 0) throw new CliError(`docker stop ${opName(o.ws)} falló: ${firstLine(stoppedOp.err)}`);
      }
    }
    const up = netSeen === null ? o.run("docker", netArgs) : o.run("docker", ["start", netId]);
    if (up.code !== 0) throw new CliError(`docker ${netSeen === null ? "run" : "start"} de '${net}' falló: ${firstLine(up.err)}`);
    if (netSeen === null) netId = requireContainerId(up.out.trim(), "docker run");
  }
  const loaded = o.run("docker", ["exec", netId, "nft", rules]);
  const listed = loaded.code === 0 ? o.run("docker", ["exec", netId, "nft", "list", "ruleset"]) : loaded;
  if (listed.code !== 0 || !egressRulesetOk(listed.out, egress, o.ovpn !== undefined)) {
    if (!netRunning) o.run("docker", ["stop", netId]); // recién arrancado y sin filtro: no se deja una red abierta arriba
    else if (loaded.code === 0 && tbRunning) o.run("docker", ["stop", existingId]); // cargó pero lo releído no es el filtro: no se sabe qué rige, el modelo no sigue con red
    throw new CliError(`no se pudo cargar el filtro de salida en '${net}' (${loaded.code === 127 ? "falta nft en la imagen: reconstrúyela con 'make -C toolbox build'" : firstLine(listed.err) || "el filtro releído no es el esperado"}): sin filtro no hay toolbox`);
  }
  if (resolvArgs !== null) {
    const dnsWritten = o.run("docker", ["exec", netId, ...resolvArgs]);
    if (dnsWritten.code !== 0) {
      if (!netRunning) o.run("docker", ["stop", netId]);
      else {
        // Lateral ya en marcha: revertir a `scope` para no dejar internet abierto tras fallar; si la reversión falla, detener el lateral.
        const rev = o.run("docker", ["exec", netId, "nft", egressRules(entries, null, "scope")]);
        const revList = rev.code === 0 ? o.run("docker", ["exec", netId, "nft", "list", "ruleset"]) : rev;
        if (revList.code !== 0 || !egressRulesetOk(revList.out, "scope", false)) o.run("docker", ["stop", netId]);
      }
      throw new CliError(`no se pudo configurar /etc/resolv.conf en '${net}': ${firstLine(dnsWritten.err)}`);
    }
  }
  // Spec 034: los nombres del scope resuelven por /etc/hosts (el lateral y el contenedor del modelo comparten el archivo). Va
  // después del filtro: nombra direcciones que el filtro ya permite. Sin pares no se llama a docker.
  if (o.hosts !== undefined && o.hosts.length > 0) {
    const named = o.run("docker", ["exec", netId, ...hostsUpdate(o.hosts)]);
    if (named.code !== 0) throw new CliError(`no se pudieron escribir los nombres del scope en /etc/hosts de '${net}': ${firstLine(named.err)}`);
  }
  if (o.ovpn !== undefined && o.run("docker", ["exec", netId, "pgrep", "-x", "openvpn"]).code !== 0) {
    // OpenVPN resuelve el `remote` dentro del lateral, donde no hay DNS: se le deja el nombre ya resuelto (y validado).
    for (const r of (remotes ?? []).filter((x, i, all) => x.host !== undefined && all.findIndex((y) => y.host === x.host) === i)) {
      const pinned = o.run("docker", ["exec", netId, "sh", "-c", 'printf "%s %s\\n" "$1" "$2" >> /etc/hosts', "_", r.ip, r.host!]);
      if (pinned.code !== 0) throw new CliError(`no se pudo fijar '${r.host}' en /etc/hosts de '${net}': ${firstLine(pinned.err)}`);
    }
    const vpn = o.run("docker", ["exec", "-d", netId, "openvpn", "--config", OVPN_DEST, "--script-security", "1", "--log", "/tmp/openvpn.log"]);
    if (vpn.code !== 0) throw new CliError(`no se pudo arrancar OpenVPN en '${net}': ${firstLine(vpn.err)}`);
  }
  if (plan === "reuse" && netRunning) return existingId;
  const started = plan === "run" ? o.run("docker", tbArgs(netId)) : o.run("docker", ["start", existingId]);
  if (started.code !== 0) throw new CliError(`docker ${plan === "run" ? "run" : "start"} falló: ${firstLine(started.err)}`);
  return plan === "run" ? requireContainerId(started.out.trim(), "docker run") : existingId;
}

export function isRegularFile(path: string): boolean {
  try { return statSync(path).isFile(); } catch { return false; }
}

export function replaceNetContainers(ids: string[], run: Run): { ok: true } | { ok: false; error: string } {
  if (ids.length === 0 || !ids.every((id) => CONTAINER_ID.test(id))) {
    return { ok: false, error: t("IDs de contenedor inválidos: no se elimina nada") };
  }
  const r = run("docker", ["rm", "-f", ...ids]);
  return r.code === 0 ? { ok: true } : { ok: false, error: firstLine(r.err) || t("docker rm falló ({code})", { code: String(r.code) }) };
}

const TOOLBOX_IMAGE = () => process.env.GEKKO_TOOLBOX_IMAGE || "gekko-toolbox:latest";

// chown dentro de un contenedor sin red: un enlace plantado desde la toolbox se resuelve ahí y nunca alcanza el host.
export function screenshotOwnerArgs(wsDir: string, dirs: string[], image: string, uid: number, gid: number): string[] {
  return ["run", "--rm", "--network", "none", "--cap-drop=ALL", "--cap-add=CHOWN", "--cap-add=DAC_OVERRIDE",
    "-v", `${wsDir}:${wsDir}`, "--entrypoint", "chown", image, "-h", `${uid}:${gid}`, "--", ...dirs];
}

// La toolbox corre como root: si creó screenshots/ antes que el host, se devuelve al operador (REQ-TBX-014).
export function prepareScreenshotDirs(wsDir: string, run: Run = realRun): void {
  try { ensureWorkspaceScreenshotDirs(wsDir); return; } catch { /* se intenta reparar el dueño */ }
  const screenshots = join(wsDir, "screenshots");
  const isRootDir = (path: string): boolean => {
    try { const st = lstatSync(path); return st.isDirectory() && st.uid === 0; } catch { return false; }
  };
  const dirs = lstatSync(screenshots, { throwIfNoEntry: false })?.isDirectory()
    ? [screenshots, ...["browser", "generated", "original"].map((name) => join(screenshots, name))].filter(isRootDir) : [];
  const fixed = dirs.length > 0 ? run("docker", screenshotOwnerArgs(wsDir, dirs, TOOLBOX_IMAGE(), process.getuid!(), process.getgid!())) : null;
  try { ensureWorkspaceScreenshotDirs(wsDir); }
  catch {
    const why = fixed !== null && fixed.code !== 0 ? ` (no se pudo reparar: ${firstLine(fixed.err)})` : "";
    throw new CliError(`screenshots/ del workspace no es un directorio real del operador: corregí su dueño o quitá el enlace${why}`);
  }
}

export function toolboxCommand(ws: string | undefined): string {
  const valid = requireName(ws);
  checkWorkspace(valid);
  prepareScreenshotDirs(workspaceDir(rootDir(), valid));
  const { egress, ovpn } = resolveEffectiveOvpn(rootDir(), valid, process.env.GEKKO_OVPN);
  let dns: string[] | undefined;
  if (egress === "internet") {
    try { dns = parsePublicDns(process.env.GEKKO_DNS); } catch (e) { throw new CliError((e as Error).message); }
  }
  return ensureToolbox({
    root: rootDir(), ws: valid, image: TOOLBOX_IMAGE(),
    ovpn, egress, dns, uid: process.getuid!(), run: realRun,
    // Un Pi en marcha manda su scope APROBADO (GEKKO_EGRESS_SCOPE): un host que el operador rechazó sigue en el archivo y no debe
    // entrar al filtro. El lanzador no la define: un proceso nuevo toma el archivo tal cual (REQ-SCP-002).
    scope: process.env.GEKKO_EGRESS_SCOPE !== undefined ? process.env.GEKKO_EGRESS_SCOPE.split("\n")
      : scopeEntries(readRegularFile(join(workspaceDir(rootDir(), valid), "scope.txt")) ?? ""),
    // Igual con los nombres (spec 034): un Pi en marcha manda los pares de su scope aprobado, "ip nombre" por línea.
    hosts: process.env.GEKKO_EGRESS_HOSTS !== undefined
      ? process.env.GEKKO_EGRESS_HOSTS.split("\n").filter((line) => line !== "").map((line) => line.split(" ") as [string, string])
      : scopePairs(readRegularFile(join(workspaceDir(rootDir(), valid), "scope.txt")) ?? ""),
  });
}
