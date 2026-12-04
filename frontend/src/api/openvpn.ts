import type { Inventory } from "./inventory.ts";

export const openvpnMtu = { min: 1280, max: 9000, initial: 1500 };
export const openvpnMtuError = `OpenVPN MTU must be an integer between ${openvpnMtu.min} and ${openvpnMtu.max}.`;
export const validOpenvpnMtu = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= openvpnMtu.min && value <= openvpnMtu.max;

export function occupiedLinkAddresses(data: Inventory) {
  const used = new Set<string | null | undefined>();
  for (const t of data.openvpn_tunnels ?? []) used.add(t.listener_address).add(t.dialer_address);
  for (const t of data.tunnels) used.add(t.address_peer1).add(t.address_peer2);
  for (const t of data.l2tp_v2_tunnels) used.add(t.address_peer1).add(t.address_peer2);
  for (const tunnels of [data.l2tp_v2_tunnels, data.l2tp_tunnels]) {
    for (const t of tunnels) used.add(t.endpoint_peer1).add(t.endpoint_peer2);
  }
  return used;
}

export function openvpnAddressPair(data: Inventory): [string, string] | undefined {
  const used = occupiedLinkAddresses(data);
  for (let pair = 0; pair < 254 * 128; pair++) {
    const prefix = `169.254.${1 + (pair >>> 7)}.`;
    const host = (pair & 127) * 2;
    const first = prefix + host, second = prefix + (host + 1);
    if (!used.has(first) && !used.has(second)) return [first, second];
  }
}
