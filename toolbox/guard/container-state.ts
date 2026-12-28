import type { Cidr } from "./scope.ts";

export const containerLocalIps: Cidr[] = [];
export const containerNetIps: { toolboxIp: string | null; vpnIp: string | null } = { toolboxIp: null, vpnIp: null };
export function setContainerLocalIps(ips: Cidr[]): void { containerLocalIps.splice(0, containerLocalIps.length, ...ips); }
export function getContainerLocalIps(): Cidr[] { return containerLocalIps; }
export function getContainerNetIps(): { toolboxIp: string | null; vpnIp: string | null } { return containerNetIps; }
export function setContainerNetIps(ips: { toolboxIp: string | null; vpnIp: string | null }): void {
  containerNetIps.toolboxIp = ips.toolboxIp;
  containerNetIps.vpnIp = ips.vpnIp;
}
