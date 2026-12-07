// ponytail: no installed Node typings; native server imports are runtime-tested.
// Remove these import suppressions when Node typings are otherwise needed.
// @ts-ignore -- native Node API, also supported by Bun
import { randomBytes } from "node:crypto";
// @ts-ignore -- native Node API, also supported by Bun
import type { IncomingMessage, ServerResponse } from "node:http";
// @ts-ignore -- native Node API, also supported by Bun
import { Buffer } from "node:buffer";
import type { Inventory } from "../src/api/inventory.ts";
import { occupiedLinkAddresses, openvpnAddressPair } from "../src/api/openvpn.ts";

const positive = (v: unknown): v is number =>
  Number.isSafeInteger(v) && (v as number) > 0;
const uint = (v: unknown): v is number =>
  Number.isSafeInteger(v) && (v as number) >= 0;
const openvpnMtu = (v: unknown): v is number =>
  uint(v) && v >= 1280 && v <= 9000;
const defaultOpenvpnMtu = 1500;
const name = (v: unknown): v is string =>
  typeof v === "string" &&
  !!v.trim() &&
  !/[\p{Cc}]/u.test(v) &&
  Buffer.byteLength(v) <= 256;
const stamp = () => new Date().toISOString();
type Reply = { status: number; body: Record<string, unknown> };
type Receipt = Reply & {
  fingerprint: string;
  mesh?: number | null;
  invite?: number;
};
class Rejection extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}
const requireValue = (
  ok: unknown,
  status = 409,
  message = "Mock prerequisite conflict",
) => {
  if (!ok) throw new Rejection(status, message);
};
function fields(body: Record<string, unknown>, keys: string[]) {
  requireValue(
    Object.keys(body).length === keys.length &&
      keys.every((k) => Object.hasOwn(body, k)),
    400,
    "Invalid fields",
  );
}

function normalizePin(value: unknown) {
  if (typeof value !== "string" || !/^(?:[0-9a-f]{64}|(?:[0-9a-f]{2}:){31}[0-9a-f]{2})$/i.test(value)) return undefined;
  return value.replaceAll(":", "").toLowerCase().match(/../g)!.join(":");
}

function reportedOpenvpnPins(listener: Inventory["nodes"][number], dialer: Inventory["nodes"][number]): [string, string] {
  const first = listener.features?.openvpn, second = dialer.features?.openvpn;
  if (first?.role !== "client" || second?.role !== "client") throw new Rejection(409, "Both nodes must report an OpenVPN certificate fingerprint");
  const pins: [string, string] = [first.fingerprint, second.fingerprint];
  requireValue(pins[0] !== pins[1], 409, "OpenVPN peers must use different certificates");
  return pins;
}

export function createMockApi({ expanded = false } = {}) {
  const now = Date.now();
  const demoPin = (id: number) => Array(32).fill(id.toString(16).padStart(2, "0")).join(":");
  const inventory: Inventory = {
    server_features: { wireguard: true, l2tp_v2: true, l2tp_v3: true, faketcp: true, fec: true, openvpn: { role: "controller" }, openvpn_dns: true },
    enrollment_endpoints: ["controller.example:9000"],
    nodes: [1, 2, 3].map((id) => ({
      id,
      name: ["edge-london", "edge-tokyo", "lab-offline"][id - 1],
      created_at: stamp(),
      last_seen: id === 3 ? null : stamp(),
      ...(id !== 3 ? { client_version: "0.2.1-demo", openvpn_listener_ports: { ipv4: [51820, 51822], ipv6: id === 2 ? [51820, 51822] : [] } } : {}),
      features: { wireguard: true, l2tp_v2: true, l2tp_v3: true, faketcp: true, fec: true,
        ...(id !== 3 ? {
          openvpn: { role: "client" as const, fingerprint: demoPin(id) }, openvpn_dns: true,
          openvpn_reachability: id === 1 ? { ipv4: { ip: "192.0.2.10", configured: true } }
            : { ipv4: { ip: "198.51.100.20", configured: true }, ipv6: { ip: "2001:db8::20", configured: true } },
        } : {}) },
    })),
    meshes: [
      { id: 1, name: "Demo mesh", topology: "full", auto_wireguard: true, auto_openvpn: false, mtu: 1420, fec: false, faketcp: false, wireguard_family: "ipv4" },
    ],
    memberships: [
      { mesh_id: 1, node_id: 1, group: null },
      { mesh_id: 1, node_id: 2, group: null },
    ],
    invites: [
      {
        id: 1,
        created_at: stamp(),
        expires_at: null,
        used_count: 0,
        max_uses: 5,
        mesh_id: 1,
        group: null,
      },
    ],
    tunnels: [
      {
        id: 1,
        node_id_peer1: 1,
        node_id_peer2: 2,
        ipv6: false,
        endpoint_peer1: "192.0.2.10:51820",
        endpoint_peer2: null,
        peer1_answered: "Answered",
        peer2_answered: "RejectedNoIpStack",
        live_peer1: {
          peer_endpoint: "198.51.100.20:60432", local_bridge: false,
          last_handshake_ms: now - 240_000, reported_at_ms: now - 210_000,
          tx_bytes: "2489760", rx_bytes: "927840",
        },
        address_peer1: "169.254.1.0", address_peer2: "169.254.1.1",
        mtu: 1420,
        refresh_mode: "current",
        intents: [
          { kind: "mesh", mesh_id: 1 },
          { kind: "legacy", mesh_id: null },
          { kind: "manual", mesh_id: null },
        ],
      },
    ],
    l2tp_tunnels: [],
    l2tp_v2_tunnels: [],
    openvpn_tunnels: [],
  };
  let meshId = 2, inviteId = 2, tunnelId = 2;
  if (expanded) {
    const names = ["edge-oslo", "edge-sydney", "branch-paris", "branch-toronto", "lab-spare"];
    for (const [index, name] of names.entries()) {
      inventory.nodes.push({ id: index + 4, name, created_at: stamp(),
        last_seen: index === 4 ? null : new Date(now - index * 48_000).toISOString(),
        ...(index === 4 ? {} : { client_version: "0.3.0-demo" }),
        features: { wireguard: true, l2tp_v2: true, l2tp_v3: true, fec: index < 2, faketcp: index === 0,
          ...(index < 2 ? { openvpn: { role: "client", fingerprint: demoPin(index + 4) } } : {}) } });
    }
    const full = meshId++, split = meshId++, empty = meshId++;
    inventory.meshes.push(
      { id: full, name: "Regional backbone", topology: "full", auto_wireguard: true, wireguard_family: "both", mtu: 1420, fec: false, faketcp: false },
      { id: split, name: "Branch access", topology: "bipartite", auto_wireguard: true, wireguard_family: "ipv4", mtu: 1380, fec: false, faketcp: false },
      { id: empty, name: "Staging (no members)", topology: "full", auto_wireguard: false, mtu: 0, fec: false, faketcp: false },
    );
    for (const id of [1, 2, 4, 5, 6, 7]) inventory.memberships.push({ mesh_id: full, node_id: id });
    for (const [id, group] of [[4, "a"], [5, "a"], [3, "b"], [8, "b"]] as const) {
      inventory.memberships.push({ mesh_id: split, node_id: id, group });
    }
    const addWireguard = (a: number, b: number, ipv6: boolean, mesh: number) => {
      const id = tunnelId++;
      const ready = mesh === full && id % 4 !== 0;
      const endpoint = (node: number) => `${ipv6 ? `[2001:db8::${node}]` : `192.0.2.${node}`}:51820`;
      inventory.tunnels.push({ id, node_id_peer1: a, node_id_peer2: b, ipv6, mtu: mesh === full ? 1420 : 1380,
        endpoint_peer1: ready ? endpoint(a) : null, endpoint_peer2: ready ? endpoint(b) : null,
        peer1_answered: ready ? "Answered" : "Unanswered", peer2_answered: ready ? "Answered" : "Unanswered",
        address_peer1: `169.254.2.${id * 2}`, address_peer2: `169.254.2.${id * 2 + 1}`,
        ...(ready ? { live_peer1: { peer_endpoint: endpoint(b), local_bridge: false, last_handshake_ms: now - 5_000,
          reported_at_ms: now, tx_bytes: "8192", rx_bytes: "4096" } } : {}),
        intents: [{ kind: "mesh", mesh_id: mesh }] });
    };
    for (const a of [1, 2, 4, 5, 6, 7]) for (const b of [1, 2, 4, 5, 6, 7]) {
      if (a >= b) continue;
      if (a === 1 && b === 2) inventory.tunnels[0].intents.push({ kind: "mesh", mesh_id: full });
      else addWireguard(a, b, false, full);
      addWireguard(a, b, true, full);
    }
    for (const a of [4, 5]) for (const b of [3, 8]) addWireguard(Math.min(a, b), Math.max(a, b), false, split);

    const underlay = inventory.tunnels.find(t => t.node_id_peer1 === 1 && t.node_id_peer2 === 5 && !t.ipv6)!;
    inventory.l2tp_tunnels.push({ id: tunnelId++, construction: "static", node_id_peer1: 1, node_id_peer2: 5,
      endpoint_peer1: underlay.address_peer1!, endpoint_peer2: underlay.address_peer2!, udp_port_peer1: 51701, udp_port_peer2: 51702,
      session_id_peer1: 101, session_id_peer2: 102, cookie_peer1: "0123456789abcdef", cookie_peer2: "fedcba9876543210",
      mtu: 1300, security_mode: "wireguard", wireguard_tunnel_id: underlay.id });
    inventory.l2tp_v2_tunnels.push({ id: tunnelId++, node_id_peer1: 2, node_id_peer2: 4,
      endpoint_peer1: "198.51.100.20", endpoint_peer2: "192.0.2.4", udp_port_peer1: 1701, udp_port_peer2: 1701,
      address_peer1: "169.254.3.0", address_peer2: "169.254.3.1", mtu: 1400, wireguard_tunnel_id: null });
    inventory.openvpn_tunnels!.push(
      { id: tunnelId++, listener_node_id: 2, dialer_node_id: 1, listener_bind: "[::]:51822", endpoint: "[2001:db8::20]:443",
        device: "tun", listener_address: "169.254.3.2", dialer_address: "169.254.3.3", mtu: 1500,
        listener_fingerprint: demoPin(2), dialer_fingerprint: demoPin(1) },
      { id: tunnelId++, listener_node_id: 4, dialer_node_id: 5, listener_bind: null, endpoint: null,
        device: "tun", listener_address: "169.254.3.4", dialer_address: "169.254.3.5", mtu: 1400,
        listener_fingerprint: null, dialer_fingerprint: null, pending_endpoint: true, endpoint_ipv6: false, manual_auto: true },
    );
  }
  const sessions = new Map<string, number>();
  const streams = new Map<ServerResponse, string>();
  const revokeSession = (token: string) => {
    sessions.delete(token);
    for (const [stream, subscriber] of streams) {
      if (subscriber !== token) continue;
      streams.delete(stream);
      stream.end("event: session-expired\ndata: {}\n\n");
    }
  };
  const pruneSessions = () => {
    const now = Date.now();
    for (const [token, expiry] of sessions)
      if (expiry <= now) revokeSession(token);
  };
  const publishInventory = () => {
    pruneSessions();
    for (const stream of streams.keys())
      if (!stream.write("event: inventory\ndata: {}\n\n")) stream.destroy();
  };
  const streamInventory = (res: ServerResponse, token: string) => {
    const timeout = setTimeout(
      () => revokeSession(token),
      sessions.get(token)! - Date.now(),
    );
    streams.set(res, token);
    res.once("close", () => {
      streams.delete(res);
      clearTimeout(timeout);
    });
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-store",
    });
    res.flushHeaders();
  };
  const receipts = new Map<string, Receipt>();
  const state = { inventory, sessions, receipts };
  const node = (id: unknown) => {
    requireValue(positive(id));
    const n = inventory.nodes.find((n) => n.id === id);
    requireValue(n, 404, "Node not found");
    return n!;
  };
  const mesh = (id: unknown) => {
    requireValue(positive(id));
    const m = inventory.meshes.find((m) => m.id === id);
    requireValue(m, 404, "Mesh not found");
    return m!;
  };
  // A/B meshes require group "a" or "b"; full meshes accept no group (absent or null).
  const meshGroup = (m: Inventory["meshes"][number], group: unknown) => {
    if (m.topology === "bipartite") {
      requireValue(group === "a" || group === "b", 400, "A/B mesh requires group a or b");
      return group as "a" | "b";
    }
    requireValue(group === undefined || group === null, 400, "Full mesh does not have groups");
    return null;
  };
  const prune = () => {
    inventory.tunnels = inventory.tunnels.filter((t) => t.intents.length);
    const parentExists = (id?: number | null) => id == null || inventory.tunnels.some(t => t.id === id);
    inventory.l2tp_tunnels = inventory.l2tp_tunnels.filter(t => parentExists(t.wireguard_tunnel_id));
    inventory.l2tp_v2_tunnels = inventory.l2tp_v2_tunnels.filter(t => parentExists(t.wireguard_tunnel_id));
  };

  type Mesh = Inventory["meshes"][number];
  type Wireguard = Inventory["tunnels"][number];
  const ownsWireguard = (t: Wireguard, id: number) => t.intents.some(i => i.kind === "mesh" && i.mesh_id === id);
  const shareableWireguard = (a: number, b: number, ipv6: boolean, mtu: number, faketcp = false) =>
    inventory.tunnels.find(t => t.ipv6 === ipv6 && t.mtu === mtu && (!faketcp || t.refresh_mode !== "proxy") &&
      ((t.node_id_peer1 === a && t.node_id_peer2 === b) || (t.node_id_peer1 === b && t.node_id_peer2 === a)) &&
      !t.intents.some(i => i.kind === "mesh" && inventory.meshes.some(owner => owner.id === i.mesh_id && owner.dedicated_wireguard)));
  const notePeers = (t: Wireguard, affected: Set<number>) => {
    affected.add(t.node_id_peer1);
    affected.add(t.node_id_peer2);
  };
  const detachWireguard = (t: Wireguard, meshId: number, affected: Set<number>) => {
    t.intents = t.intents.filter(i => i.kind !== "mesh" || i.mesh_id !== meshId);
    notePeers(t, affected);
  };
  const includesFamily = (family: Mesh["wireguard_family"], ipv6: boolean) =>
    family == null || family === "both" || family === (ipv6 ? "ipv6" : "ipv4");

  function applyMeshWireguard(
    policy: Pick<Mesh, "id" | "mtu" | "dedicated_wireguard" | "faketcp">,
    requested: { a: number; b: number; ipv6: boolean; old?: Wireguard }[],
    affected: Set<number>,
  ) {
    if (!requested.length) return;
    const { id, mtu, dedicated_wireguard: dedicated, faketcp } = policy;
    const originalCount = inventory.tunnels.length;
    const originalId = tunnelId;
    const replacements: { old?: Wireguard; link: Wireguard }[] = [];
    try {
      for (const { a, b, ipv6, old } of requested) {
        let link = dedicated ? undefined : shareableWireguard(a, b, ipv6, mtu, faketcp);
        if (!link && old && !dedicated && old.mtu === mtu && !(faketcp && old.refresh_mode === "proxy")) continue;
        if (!link) {
          const pair = openvpnAddressPair(inventory);
          if (!pair) throw new Rejection(409, "Shared link-local pool exhausted");
          link = { id: tunnelId++, mtu, ipv6, node_id_peer1: a, node_id_peer2: b,
            address_peer1: pair[0], address_peer2: pair[1], peer1_answered: "Unanswered", peer2_answered: "Unanswered", intents: [] };
          inventory.tunnels.push(link);
        }
        if (link !== old) replacements.push({ old, link });
      }
    } catch (error) {
      inventory.tunnels.length = originalCount;
      tunnelId = originalId;
      throw error;
    }
    for (const { old, link } of replacements) {
      if (!ownsWireguard(link, id)) link.intents.push({ kind: "mesh", mesh_id: id });
      if (old) detachWireguard(old, id, affected);
      notePeers(link, affected);
    }
  }

  function meshPairs(m: Mesh, families: boolean[], joining?: Inventory["memberships"][number]) {
    const pairs: { a: number; b: number; ipv6: boolean }[] = [];
    if (!families.length) return pairs;
    const members = inventory.memberships.filter(member => member.mesh_id === m.id);
    for (const a of joining ? [joining] : members) {
      for (const b of members) {
        if (a.node_id === b.node_id || (!joining && a.node_id > b.node_id) || (m.topology === "bipartite" && a.group === b.group)) continue;
        for (const ipv6 of families) {
          if (!inventory.tunnels.some(t => t.ipv6 === ipv6 && ownsWireguard(t, m.id) &&
            ((t.node_id_peer1 === a.node_id && t.node_id_peer2 === b.node_id) || (t.node_id_peer1 === b.node_id && t.node_id_peer2 === a.node_id)))) {
            pairs.push({ a: a.node_id, b: b.node_id, ipv6 });
          }
        }
      }
    }
    return pairs;
  }

  const tcpManagedLinks = new Set<number>();
  const dedicatedOpenvpn = new Set<number>();

  function reconcileOpenvpn(affected: Set<number>) {
    type Family = "ipv4" | "ipv6";
    const families = ["ipv4", "ipv6"] as const;
    const pairKey = (a: number, b: number, family: Family) => `${Math.min(a, b)}:${Math.max(a, b)}:${family}`;
    const pairs = new Map<string, { ids: [number, number]; family: Family; mtu: number }>();
    for (const mesh of inventory.meshes) {
      if (!mesh.auto_openvpn) continue;
      const mtu = mesh.openvpn_mtu ?? defaultOpenvpnMtu;
      const members = inventory.memberships.filter(m => m.mesh_id === mesh.id);
      for (const a of members) {
        for (const b of members) {
          if (a.node_id >= b.node_id || (mesh.topology === "bipartite" && a.group === b.group)) continue;
          for (const family of families) {
            if ((mesh.openvpn_family ?? "both") === "both" || mesh.openvpn_family === family) {
              const key = pairKey(a.node_id, b.node_id, family);
              const pair = pairs.get(key);
              if (pair) pair.mtu = Math.min(pair.mtu, mtu);
              else pairs.set(key, { ids: [a.node_id, b.node_id], family, mtu });
            }
          }
        }
      }
    }

    const managed = new Map<string, NonNullable<Inventory["openvpn_tunnels"]>[number]>();
    const tunnels = inventory.openvpn_tunnels = inventory.openvpn_tunnels!.filter(t => {
      if (!t.mesh_managed) return true;
      const key = pairKey(t.listener_node_id, t.dialer_node_id, (t.endpoint_ipv6 ?? t.listener_bind?.startsWith("[")) ? "ipv6" : "ipv4");
      if (pairs.has(key) && (!t.manual_auto || pairs.get(key)?.mtu === t.mtu)) {
        managed.set(key, t);
        return true;
      }
      if (t.manual_auto) { t.mesh_managed = false; return true; }
      tcpManagedLinks.delete(t.id);
      affected.add(t.listener_node_id);
      affected.add(t.dialer_node_id);
      return false;
    });
    for (const t of tunnels) {
      if (!t.manual_auto || t.mesh_managed) continue;
      const family = t.endpoint_ipv6 ? "ipv6" : "ipv4";
      const ids: [number, number] = [Math.min(t.listener_node_id, t.dialer_node_id), Math.max(t.listener_node_id, t.dialer_node_id)];
      const key = pairKey(...ids, family);
      const mesh = pairs.get(key);
      if (!dedicatedOpenvpn.has(t.id) && mesh?.mtu === t.mtu && !managed.has(key)) {
        t.mesh_managed = true;
        managed.set(key, t);
      } else {
        pairs.set(`manual:${t.id}`, { ids, family, mtu: t.mtu });
        managed.set(`manual:${t.id}`, t);
      }
    }

    for (const [key, { ids, family, mtu }] of pairs) {
      const ipv6 = family === "ipv6";
      const peers = ids.map(id => node(id));
      const [first, second] = peers.map(n => n.features?.openvpn);
      const existing = managed.get(key);
      if (existing && existing.mtu !== mtu) {
        existing.mtu = mtu;
        ids.forEach(id => affected.add(id));
      }
      const pending = () => {
        if (existing && !existing.pending_endpoint) {
          existing.pending_endpoint = true;
          ids.forEach(id => affected.add(id));
        }
      };
      if (first?.role !== "client" || second?.role !== "client" || first.fingerprint === second.fingerprint) {
        pending();
        continue;
      }
      const candidates = peers.flatMap((n, side) => {
        const reported = n.openvpn_listener_ports;
        const occupied = new Set(tunnels.filter(t => t !== existing && t.listener_node_id === n.id)
          .map(t => Number(t.listener_bind?.split(":").at(-1))));
        const currentPort = existing?.listener_node_id === n.id && existing.listener_bind ? Number(existing.listener_bind.split(":").at(-1)) : undefined;
        const available = (port: number) => !occupied.has(port) && !reported?.unavailable?.includes(port);
        const currentAvailable = currentPort !== undefined && available(currentPort);
        const directPort = currentAvailable && (!existing?.pending_endpoint || reported?.[family]?.includes(currentPort))
          ? currentPort : reported?.[family]?.find(available);
        const address = n.features?.openvpn_reachability?.[family];
        const direct = address && directPort !== undefined
          ? [{ side, port: directPort, endpoint: `${ipv6 ? `[${address.ip}]` : address.ip}:${directPort}`, priority: address.configured ? 0 : 2 }]
          : [];
        const tcp = (reported?.[ipv6 ? "tcp_ipv6" : "tcp_ipv4"] ?? [])
          .filter(offer => available(offer.local_port) &&
            (reported?.[family]?.includes(offer.local_port) || (currentAvailable && !existing?.pending_endpoint && offer.local_port === currentPort)))
          .map(offer => ({ side, port: offer.local_port, endpoint: offer.endpoint, priority: 1 }));
        if (currentAvailable && existing?.endpoint && !existing.pending_endpoint && tcpManagedLinks.has(existing.id)) {
          tcp.unshift({ side, port: currentPort, endpoint: existing.endpoint, priority: 1 });
        }
        return [...direct, ...tcp].map(candidate => ({ ...candidate,
          current: candidate.port === currentPort && candidate.endpoint === existing?.endpoint }));
      });
      candidates.sort((a, b) => a.priority - b.priority || Number(b.current) - Number(a.current) || a.side - b.side);
      const candidate = candidates[0];
      if (!candidate) { pending(); continue; }
      const { side, endpoint, port, priority } = candidate;
      const listener_bind = `${ipv6 ? "[::]" : "0.0.0.0"}:${port}`;
      if (existing) {
        if (priority === 1) tcpManagedLinks.add(existing.id);
        else tcpManagedLinks.delete(existing.id);
        if (candidate.current && !existing.pending_endpoint) continue;
      }
      const listener_node_id = ids[side], dialer_node_id = ids[1 - side];
      if (existing) {
        const pins = [first.fingerprint, second.fingerprint];
        if (existing.listener_node_id !== listener_node_id) {
          [existing.listener_address, existing.dialer_address] = [existing.dialer_address, existing.listener_address];
          [existing.listener_fingerprint, existing.dialer_fingerprint] = [existing.dialer_fingerprint, existing.listener_fingerprint];
        }
        existing.listener_fingerprint ??= pins[side];
        existing.dialer_fingerprint ??= pins[1 - side];
        Object.assign(existing, { listener_node_id, dialer_node_id, listener_bind, endpoint, pending_endpoint: false });
      } else {
        const addresses = openvpnAddressPair(inventory);
        if (!addresses) continue;
        const pins = [first.fingerprint, second.fingerprint];
        const id = tunnelId++;
        if (priority === 1) tcpManagedLinks.add(id);
        tunnels.push({ id, listener_node_id, dialer_node_id, listener_bind, endpoint,
          device: "tun", mtu, listener_address: addresses[0], dialer_address: addresses[1],
          listener_fingerprint: pins[side], dialer_fingerprint: pins[1 - side], mesh_managed: true });
      }
      affected.add(listener_node_id);
      affected.add(dialer_node_id);
    }
  }

  function automaticOuter(body: Record<string, unknown>) {
    if (body.endpoint_peer1 !== "" || body.endpoint_peer2 !== "" || body.wireguard_tunnel_id == null) return;
    const link = inventory.tunnels.find(t => t.id === body.wireguard_tunnel_id);
    if (!link) return;
    const pair = link.address_peer1 && link.address_peer2 ? [link.address_peer1, link.address_peer2] : openvpnAddressPair(inventory);
    if (!pair) throw new Rejection(409, "Tunnel IPv4 address pool exhausted");
    [link.address_peer1, link.address_peer2] = pair;
    [body.endpoint_peer1, body.endpoint_peer2] = link.node_id_peer1 === body.node_id_peer1 ? pair : [...pair].reverse();
  }

  function mutate(
    path: string,
    b: Record<string, unknown>,
  ): Record<string, unknown> {
    if (path === "/admin/invites") {
      fields(b, ["expires_at", "max_uses", "join_mesh", ...(Object.hasOwn(b, "group") ? ["group"] : [])]);
      requireValue(
        b.expires_at === null ||
          (positive(b.expires_at) && b.expires_at > Date.now()),
      );
      requireValue(b.max_uses === null || positive(b.max_uses));
      const group = b.join_mesh === null
        ? (requireValue(b.group == null, 400, "Group requires a mesh"), null)
        : meshGroup(mesh(b.join_mesh), b.group);
      inventory.invites.push({
        id: inviteId++,
        created_at: stamp(),
        expires_at:
          b.expires_at === null
            ? null
            : new Date(b.expires_at as number).toISOString(),
        max_uses: b.max_uses as number | null,
        mesh_id: b.join_mesh as number | null,
        group: group,
        used_count: 0,
      });
      return {
        success: true,
        invite_code: `demo-invite-${randomBytes(8).toString("hex")}`,
      };
    }
    const affected = new Set<number>();
    switch (b.action) {
      case "create_auto_openvpn_tunnel": {
        fields(b, ["action", "node_id_peer1", "node_id_peer2", "ipv6", "mtu", ...(Object.hasOwn(b, "force_duplicate") ? ["force_duplicate"] : [])]);
        const first = node(b.node_id_peer1), second = node(b.node_id_peer2);
        const mtu = b.mtu;
        requireValue(first.id !== second.id && typeof b.ipv6 === "boolean" && openvpnMtu(mtu));
        const ids = [first.id, second.id].sort((a, z) => a - z);
        const existing = !b.force_duplicate && inventory.openvpn_tunnels!.find(t =>
          (t.mesh_managed || t.manual_auto) && !dedicatedOpenvpn.has(t.id) && t.mtu === mtu && ids.includes(t.listener_node_id) && ids.includes(t.dialer_node_id) &&
          !!(t.endpoint_ipv6 ?? t.listener_bind?.startsWith("[")) === b.ipv6);
        if (existing) existing.manual_auto = true;
        else {
          const pair = openvpnAddressPair(inventory);
          if (!pair) throw new Rejection(409, "Tunnel IPv4 address pool exhausted");
          const id = tunnelId++;
          if (b.force_duplicate) dedicatedOpenvpn.add(id);
          inventory.openvpn_tunnels!.push({ id, listener_node_id: ids[0], dialer_node_id: ids[1], mtu: mtu as number, endpoint_ipv6: b.ipv6 as boolean,
            listener_address: pair[0], dialer_address: pair[1], listener_bind: null, endpoint: null, device: "tun",
            listener_fingerprint: null, dialer_fingerprint: null, manual_auto: true, pending_endpoint: true });
        }
        reconcileOpenvpn(affected);
        break;
      }
      case "create_openvpn_tunnel": {
        fields(b, ["action", "listener_node_id", "dialer_node_id", "link"]);
        const listener = node(b.listener_node_id), dialer = node(b.dialer_node_id);
        requireValue(listener.id !== dialer.id);
        requireValue(b.link && typeof b.link === "object" && !Array.isArray(b.link), 400, "Invalid OpenVPN link");
        const link = b.link as Record<string, unknown>;
        const pinFields = ["listener_fingerprint", "dialer_fingerprint"];
        fields(link, ["listener_bind", "endpoint", "device", "listener_address", "dialer_address", "mtu", ...pinFields.filter(key => Object.hasOwn(link, key))]);
        requireValue([link.listener_bind, link.endpoint, link.listener_address, link.dialer_address].every(v => typeof v === "string" && v.length > 0));
        const listenerPort = /:(\d+)$/.exec(link.listener_bind as string)?.[1];
        const remotePort = /:(\d+)$/.exec(link.endpoint as string)?.[1];
        const port = Number(listenerPort);
        requireValue([port, Number(remotePort)].every(value => Number.isInteger(value) && value >= 1 && value <= 65535), 400, "Invalid OpenVPN TCP port");
        requireValue(!inventory.openvpn_tunnels!.some(t => t.listener_node_id === listener.id && Number(t.listener_bind?.split(":").at(-1)) === port), 409, "OpenVPN listener TCP port is already allocated on this node");
        const addresses = [link.listener_address, link.dialer_address];
        if (addresses.some(ip => String(ip).startsWith("169.254."))) {
          const used = occupiedLinkAddresses(inventory);
          requireValue(!addresses.some(ip => used.has(String(ip))), 409, "OpenVPN link address pair is already reserved in the shared link-local pool");
        }
        requireValue(!inventory.openvpn_tunnels!.some(t =>
          [t.listener_node_id, t.dialer_node_id].some(id => id === listener.id || id === dialer.id) &&
          (addresses.includes(t.listener_address) || addresses.includes(t.dialer_address))), 409, "OpenVPN link address pair is already used on this node");
        const pins = reportedOpenvpnPins(listener, dialer);
        requireValue(pinFields.every((key, i) => link[key] == null || normalizePin(link[key]) === pins[i]), 409, "Reported OpenVPN fingerprints changed");
        requireValue(link.device === "tun" || link.device === "tap");
        requireValue(openvpnMtu(link.mtu));
        inventory.openvpn_tunnels!.push({ id: tunnelId++, listener_node_id: listener.id, dialer_node_id: dialer.id,
          listener_bind: link.listener_bind as string, endpoint: link.endpoint as string, device: link.device as "tun" | "tap",
          listener_address: link.listener_address as string, dialer_address: link.dialer_address as string, mtu: link.mtu as number,
          listener_fingerprint: pins[0], dialer_fingerprint: pins[1] });
        affected.add(listener.id); affected.add(dialer.id);
        break;
      }
      case "update_openvpn_pins": {
        fields(b, ["action", "id", "fingerprints"]);
        const link = inventory.openvpn_tunnels!.find(t => t.id === b.id);
        if (!link) throw new Rejection(404, "OpenVPN tunnel not found");
        const pins = reportedOpenvpnPins(node(link.listener_node_id), node(link.dialer_node_id));
        const expected = b.fingerprints;
        requireValue(Array.isArray(expected) && expected.length === 2 && expected.every((p, i) => normalizePin(p) === pins[i]), 409, "Reported OpenVPN fingerprints changed");
        if (link.listener_fingerprint !== pins[0]) affected.add(link.dialer_node_id);
        if (link.dialer_fingerprint !== pins[1]) affected.add(link.listener_node_id);
        [link.listener_fingerprint, link.dialer_fingerprint] = pins;
        break;
      }
      case "delete_openvpn_tunnel": {
        fields(b, ["action", "id"]);
        const link = inventory.openvpn_tunnels!.find(t => t.id === b.id);
        if (!link) throw new Rejection(404, "OpenVPN tunnel not found");
        requireValue(!link.mesh_managed || link.manual_auto, 409, "Mesh-managed OpenVPN tunnels are removed by changing mesh policy or membership");
        if (link.mesh_managed) link.manual_auto = false;
        else {
          inventory.openvpn_tunnels = inventory.openvpn_tunnels!.filter(t => t !== link);
          dedicatedOpenvpn.delete(link.id);
          tcpManagedLinks.delete(link.id);
        }
        affected.add(link.listener_node_id); affected.add(link.dialer_node_id);
        reconcileOpenvpn(affected);
        break;
      }
      case "create_l2tp_v2_tunnel": {
        fields(b, ["action", "node_id_peer1", "node_id_peer2", "endpoint_peer1", "endpoint_peer2", "udp_port_peer1", "udp_port_peer2", "address_peer1", "address_peer2", "secret", "mtu", ...(Object.hasOwn(b, "wireguard_tunnel_id") ? ["wireguard_tunnel_id"] : [])]);
        node(b.node_id_peer1); node(b.node_id_peer2);
        requireValue(b.node_id_peer1 !== b.node_id_peer2);
        automaticOuter(b);
        if (b.address_peer1 === "" && b.address_peer2 === "") {
          const pair = openvpnAddressPair(inventory);
          if (!pair) throw new Rejection(409, "Tunnel IPv4 address pool exhausted");
          [b.address_peer1, b.address_peer2] = pair;
        }
        for (const key of ["endpoint_peer1", "endpoint_peer2", "address_peer1", "address_peer2"]) requireValue(typeof b[key] === "string" && (b[key] as string).length > 0);
        for (const key of ["udp_port_peer1", "udp_port_peer2"]) requireValue(positive(b[key]) && (b[key] as number) <= 65535);
        requireValue(typeof b.secret === "string" && /^[0-9a-f]{32,128}$/.test(b.secret));
        const wireguard = b.wireguard_tunnel_id ?? null;
        if (wireguard !== null) requireValue(positive(wireguard) && inventory.tunnels.some(t => t.id === wireguard && ((t.node_id_peer1 === b.node_id_peer1 && t.node_id_peer2 === b.node_id_peer2) || (t.node_id_peer1 === b.node_id_peer2 && t.node_id_peer2 === b.node_id_peer1))));
        requireValue(uint(b.mtu) && b.mtu >= 1280 && b.mtu <= (wireguard === null ? 1500 : 65000));
        const { action: _, secret: _secret, ...values } = b;
        inventory.l2tp_v2_tunnels.push({ ...values, wireguard_tunnel_id: wireguard, id: tunnelId++ } as Inventory["l2tp_v2_tunnels"][number]);
        return { committed: true };
      }
      case "delete_l2tp_v2_tunnel": {
        fields(b, ["action", "id"]);
        requireValue(inventory.l2tp_v2_tunnels.some(t => t.id === b.id), 404, "L2TPv2 tunnel not found");
        inventory.l2tp_v2_tunnels = inventory.l2tp_v2_tunnels.filter(t => t.id !== b.id);
        return { committed: true };
      }
      case "create_l2tp_tunnel": {
        fields(b, ["action", "node_id_peer1", "node_id_peer2", "endpoint_peer1", "endpoint_peer2", "udp_port_peer1", "udp_port_peer2", "session_id_peer1", "session_id_peer2", "cookie_peer1", "cookie_peer2", "security_mode", "wireguard_tunnel_id", "mtu"]);
        node(b.node_id_peer1); node(b.node_id_peer2);
        requireValue(b.node_id_peer1 !== b.node_id_peer2);
        automaticOuter(b);
        for (const key of ["endpoint_peer1", "endpoint_peer2"]) requireValue(typeof b[key] === "string" && (b[key] as string).length > 0 && (b[key] as string).length <= 45);
        for (const key of ["udp_port_peer1", "udp_port_peer2"]) requireValue(positive(b[key]) && (b[key] as number) <= 65535);
        for (const key of ["session_id_peer1", "session_id_peer2"]) requireValue(positive(b[key]) && (b[key] as number) <= 4294967295);
        for (const key of ["cookie_peer1", "cookie_peer2"]) requireValue(typeof b[key] === "string" && /^[0-9a-f]{16}$/.test(b[key] as string));
        requireValue(uint(b.mtu) && (b.mtu as number) >= 576 && (b.mtu as number) <= 65477);
        requireValue((b.security_mode === "pure" && b.wireguard_tunnel_id === null) || (b.security_mode === "wireguard" && inventory.tunnels.some(t => t.id === b.wireguard_tunnel_id && ((t.node_id_peer1 === b.node_id_peer1 && t.node_id_peer2 === b.node_id_peer2) || (t.node_id_peer1 === b.node_id_peer2 && t.node_id_peer2 === b.node_id_peer1)))));
        const { action: _, ...values } = b;
        inventory.l2tp_tunnels.push({ ...values, id: tunnelId++, construction: "static" } as Inventory["l2tp_tunnels"][number]);
        return { committed: true };
      }
      case "delete_l2tp_tunnel": {
        fields(b, ["action", "id"]);
        requireValue(inventory.l2tp_tunnels.some(t => t.id === b.id), 404, "L2TP tunnel not found");
        inventory.l2tp_tunnels = inventory.l2tp_tunnels.filter(t => t.id !== b.id);
        return { committed: true };
      }
      case "rename_node": {
        fields(b, ["action", "id", "name"]);
        const n = node(b.id);
        requireValue(name(b.name));
        n.name = b.name as string;
        return { committed: true };
      }
      case "rename_mesh": {
        fields(b, ["action", "id", "name"]);
        const m = mesh(b.id);
        requireValue(name(b.name));
        m.name = b.name as string;
        return { committed: true };
      }
      case "invalidate_invite": {
        fields(b, ["action", "id"]);
        requireValue(positive(b.id));
        requireValue(
          inventory.invites.some((i) => i.id === b.id),
          404,
          "Invite not found",
        );
        inventory.invites = inventory.invites.filter((i) => i.id !== b.id);
        for (const r of receipts.values())
          if (r.invite === b.id) {
            r.status = 409;
            r.body = {
              success: false,
              message: "invite invalidated by administrator",
            };
          }
        return { committed: true };
      }
      case "create_mesh": {
        if (!Object.hasOwn(b, "fec")) b.fec = false;
        if (!Object.hasOwn(b, "faketcp")) b.faketcp = false;
        if (!Object.hasOwn(b, "auto_l2tp_v2")) b.auto_l2tp_v2 = false;
        if (!Object.hasOwn(b, "auto_l2tp_v3")) b.auto_l2tp_v3 = false;
        if (!Object.hasOwn(b, "auto_openvpn")) b.auto_openvpn = false;
        fields(b, [
          "action", "name", "auto_wireguard", "auto_openvpn", "auto_l2tp_v2", "auto_l2tp_v3", "mtu", "fec", "faketcp",
          ...["wireguard_family", "openvpn_family", "openvpn_mtu"].filter(key => Object.hasOwn(b, key)),
          ...(Object.hasOwn(b, "dedicated_wireguard") ? ["dedicated_wireguard"] : []),
          ...["auto_l2tp_v2_mtu", "auto_l2tp_v3_mtu", "topology"].filter(key => Object.hasOwn(b, key)),
        ]);
        requireValue(b.topology === undefined || b.topology === "full" || b.topology === "bipartite", 400, "Invalid mesh topology");
        requireValue(typeof b.auto_openvpn === "boolean", 400, "Invalid Auto OpenVPN policy");
        requireValue(!Object.hasOwn(b, "openvpn_family") || (b.auto_openvpn &&
          (b.openvpn_family === "ipv4" || b.openvpn_family === "ipv6" || b.openvpn_family === "both")), 400, "Invalid Auto OpenVPN family");
        requireValue(!Object.hasOwn(b, "openvpn_mtu") || (b.auto_openvpn && openvpnMtu(b.openvpn_mtu)), 400, "Invalid Auto OpenVPN MTU");
        requireValue(
          name(b.name) &&
            typeof b.auto_wireguard === "boolean" &&
            typeof b.auto_l2tp_v2 === "boolean" &&
            typeof b.auto_l2tp_v3 === "boolean" &&
            typeof b.fec === "boolean" &&
            typeof b.faketcp === "boolean" &&
            (b.dedicated_wireguard === undefined || b.dedicated_wireguard === false || (b.auto_wireguard && b.dedicated_wireguard === true)) &&
            (b.auto_wireguard || (!b.fec && !b.faketcp && !b.auto_l2tp_v2 && !b.auto_l2tp_v3)) &&
            (!Object.hasOwn(b,"auto_l2tp_v2_mtu") || (b.auto_l2tp_v2 && uint(b.auto_l2tp_v2_mtu) && b.auto_l2tp_v2_mtu >= 1280 && b.auto_l2tp_v2_mtu <= 65000)) &&
            (!Object.hasOwn(b,"auto_l2tp_v3_mtu") || (b.auto_l2tp_v3 && uint(b.auto_l2tp_v3_mtu) && b.auto_l2tp_v3_mtu >= 576 && b.auto_l2tp_v3_mtu <= 65477)) &&
            (!Object.hasOwn(b, "wireguard_family") || (b.auto_wireguard &&
              (b.wireguard_family === "ipv4" || b.wireguard_family === "ipv6" || b.wireguard_family === "both"))) &&
            uint(b.mtu) &&
            ((b.mtu >= 1280 && b.mtu <= 9000) ||
              (!b.auto_wireguard && b.mtu === 0)),
        );
        const id = meshId++;
        inventory.meshes.push({
          id,
          name: b.name as string,
          topology: (b.topology ?? "full") as "full" | "bipartite",
          auto_wireguard: b.auto_wireguard as boolean,
          auto_openvpn: b.auto_openvpn as boolean,
          ...(b.auto_openvpn ? {
            openvpn_family: (b.openvpn_family ?? "both") as Mesh["openvpn_family"],
            openvpn_mtu: (b.openvpn_mtu as number | undefined) ?? defaultOpenvpnMtu,
          } : {}),
          dedicated_wireguard: b.dedicated_wireguard === true,
          auto_l2tp_v2: b.auto_l2tp_v2 as boolean,
          auto_l2tp_v3: b.auto_l2tp_v3 as boolean,
          auto_l2tp_v2_mtu: b.auto_l2tp_v2_mtu as number | undefined,
          auto_l2tp_v3_mtu: b.auto_l2tp_v3_mtu as number | undefined,
          mtu: b.auto_wireguard ? (b.mtu as number) : 0,
          fec: b.fec as boolean,
          faketcp: b.faketcp as boolean,
          wireguard_family: (b.wireguard_family ?? "both") as Inventory["meshes"][number]["wireguard_family"],
        });
        return { committed: true, mesh_id: id };
      }
      case "update_mesh":
      case "set_mesh_mtu":
      case "set_mesh_wireguard_sharing":
      case "set_mesh_fec":
      case "set_mesh_faketcp": {
        const keys = b.action === "update_mesh"
          ? ["name", "auto_wireguard", "wireguard_family", "mtu", "dedicated_wireguard", "fec", "faketcp",
            "auto_l2tp_v2", "auto_l2tp_v3", "auto_l2tp_v2_mtu", "auto_l2tp_v3_mtu", "auto_openvpn", "openvpn_family", "openvpn_mtu"].filter(key => Object.hasOwn(b, key))
          : [b.action === "set_mesh_wireguard_sharing" ? "dedicated_wireguard" : String(b.action).slice("set_mesh_".length)];
        fields(b, ["action", "id", ...keys]);
        const m = mesh(b.id);
        if (keys.includes("name")) requireValue(name(b.name));
        if (keys.includes("auto_openvpn")) requireValue(typeof b.auto_openvpn === "boolean", 400, "Invalid Auto OpenVPN policy");
        const autoOpenvpn = (b.auto_openvpn ?? m.auto_openvpn) === true;
        if (keys.includes("openvpn_family")) requireValue(autoOpenvpn &&
          (b.openvpn_family === "ipv4" || b.openvpn_family === "ipv6" || b.openvpn_family === "both"), 400, "Invalid Auto OpenVPN family");
        if (keys.includes("openvpn_mtu")) requireValue(autoOpenvpn && openvpnMtu(b.openvpn_mtu), 400, "Invalid Auto OpenVPN MTU");
        if (keys.includes("auto_wireguard")) requireValue(typeof b.auto_wireguard === "boolean", 400, "Invalid Auto WireGuard policy");
        const autoWireguard = (b.auto_wireguard ?? m.auto_wireguard) === true;
        if (keys.includes("wireguard_family")) requireValue(autoWireguard &&
          (b.wireguard_family === "ipv4" || b.wireguard_family === "ipv6" || b.wireguard_family === "both"), 409, "Invalid Auto WireGuard family");
        if (keys.includes("mtu")) requireValue(autoWireguard && uint(b.mtu) && b.mtu >= 1280 && b.mtu <= 9000);
        if (keys.includes("dedicated_wireguard")) {
          requireValue(typeof b.dedicated_wireguard === "boolean", 400, "Invalid sharing policy");
          requireValue(autoWireguard, 409, "WireGuard sharing requires Auto WireGuard");
        }
        for (const key of ["fec", "faketcp"]) {
          if (keys.includes(key)) requireValue(typeof b[key] === "boolean" && (autoWireguard || (b.action !== "update_mesh" && !b[key])));
        }
        const l2tp = ([2, 3] as const).map(version => {
          const enabledKey = `auto_l2tp_v${version}` as const;
          const mtuKey = `auto_l2tp_v${version}_mtu` as const;
          const hasEnabled = keys.includes(enabledKey), hasMtu = keys.includes(mtuKey);
          if (hasEnabled) requireValue(typeof b[enabledKey] === "boolean", 400, "Invalid automatic L2TP policy");
          const enabled = autoWireguard && (hasEnabled ? b[enabledKey] === true : !!m[enabledKey]);
          requireValue(autoWireguard || b[enabledKey] !== true, 409, "Automatic L2TP requires Auto WireGuard");
          const override = b[mtuKey];
          if (hasMtu) requireValue(enabled && uint(override) && override >= (version === 2 ? 1280 : 576) && override <= (version === 2 ? 65000 : 65477));
          return { enabledKey, mtuKey, enabled, mtu: hasMtu ? override as number : hasEnabled ? undefined : m[mtuKey] };
        });
        const changeL2tp = l2tp.some(({ enabledKey, mtuKey, enabled, mtu }) => enabled !== !!m[enabledKey] || mtu !== m[mtuKey]);
        const mtu = autoWireguard ? (b.mtu as number | undefined) ?? (m.auto_wireguard ? m.mtu : 1420) : 0;
        const family = (autoWireguard ? b.wireguard_family ?? m.wireguard_family ?? "both" : "both") as Mesh["wireguard_family"];
        const dedicated = autoWireguard && ((b.dedicated_wireguard as boolean | undefined) ?? !!m.dedicated_wireguard);
        const fec = autoWireguard && ((b.fec as boolean | undefined) ?? m.fec);
        const faketcp = autoWireguard && ((b.faketcp as boolean | undefined) ?? !!m.faketcp);
        const changeSharing = dedicated !== !!m.dedicated_wireguard;
        const changeMtu = mtu !== m.mtu;
        const owned = inventory.tunnels.filter(t => ownsWireguard(t, m.id));
        const retained = (t: Wireguard) => autoWireguard && includesFamily(family, t.ipv6);
        const moves = (t: Wireguard) => changeSharing || (changeMtu && t.mtu !== mtu);
        if (faketcp && !m.faketcp) {
          requireValue(!owned.some(t => retained(t) && !moves(t) && t.refresh_mode === "proxy"), 409, "userspace UDP proxy cannot refresh FakeTCP transport");
        }
        const additions = [false, true].filter(ipv6 => autoWireguard && includesFamily(family, ipv6) &&
          (!m.auto_wireguard || !includesFamily(m.wireguard_family, ipv6)));
        applyMeshWireguard({ id: m.id, mtu, dedicated_wireguard: dedicated, faketcp }, [
          ...owned.filter(t => retained(t) && moves(t)).map(t => ({ a: t.node_id_peer1, b: t.node_id_peer2, ipv6: t.ipv6, old: t })),
          ...meshPairs(m, additions),
        ], affected);
        for (const t of owned) {
          if (!retained(t)) detachWireguard(t, m.id, affected);
          else if (fec !== m.fec || faketcp !== !!m.faketcp || changeL2tp) notePeers(t, affected);
        }
        if (keys.includes("name")) m.name = b.name as string;
        Object.assign(m, { auto_wireguard: autoWireguard, mtu, wireguard_family: family, dedicated_wireguard: dedicated, fec, faketcp });
        for (const { enabledKey, mtuKey, enabled, mtu } of l2tp) {
          m[enabledKey] = enabled;
          if (enabled && mtu !== undefined) m[mtuKey] = mtu;
          else delete m[mtuKey];
        }
        if (keys.includes("auto_openvpn") || keys.includes("openvpn_family") || keys.includes("openvpn_mtu")) {
          m.auto_openvpn = autoOpenvpn;
          if (autoOpenvpn) {
            m.openvpn_family = (b.openvpn_family ?? m.openvpn_family ?? "both") as Mesh["openvpn_family"];
            m.openvpn_mtu = (b.openvpn_mtu as number | undefined) ?? m.openvpn_mtu ?? defaultOpenvpnMtu;
          } else {
            delete m.openvpn_family;
            delete m.openvpn_mtu;
          }
          reconcileOpenvpn(affected);
        }
        break;
      }
      case "add_membership":
      case "remove_membership": {
        const add = b.action === "add_membership";
        fields(b, ["action", "mesh_id", "node_id", ...(add && Object.hasOwn(b, "group") ? ["group"] : [])]);
        const target = mesh(b.mesh_id);
        node(b.node_id);
        const group = add ? meshGroup(target, b.group) : null;
        const current = inventory.memberships.find(
          (m) => m.mesh_id === b.mesh_id && m.node_id === b.node_id,
        );
        const exists = !!current;
        // A node belongs to one group per mesh; moving requires remove then add.
        if (add) requireValue(!current || (current.group ?? null) === group, 409, "Node already belongs to the other group of this mesh");
        if (add && !exists) {
          const joining = { mesh_id: target.id, node_id: b.node_id as number, group };
          if (target.auto_wireguard) {
            const families = [false, true].filter(ipv6 => includesFamily(target.wireguard_family, ipv6));
            applyMeshWireguard(target, meshPairs(target, families, joining), affected);
          }
          inventory.memberships.push(joining);
          affected.add(b.node_id as number);
        }
        if (b.action === "remove_membership" && exists) {
          inventory.memberships = inventory.memberships.filter(
            (m) => m.mesh_id !== b.mesh_id || m.node_id !== b.node_id,
          );
          affected.add(b.node_id as number);
          for (const t of inventory.tunnels) {
            if ((t.node_id_peer1 === b.node_id || t.node_id_peer2 === b.node_id) && ownsWireguard(t, target.id)) {
              detachWireguard(t, target.id, affected);
            }
          }
        }
        if (target.auto_openvpn) reconcileOpenvpn(affected);
        break;
      }
      case "delete_node": {
        fields(b, ["action", "id"]);
        node(b.id);
        affected.add(b.id as number);
        inventory.nodes = inventory.nodes.filter((n) => n.id !== b.id);
        inventory.memberships = inventory.memberships.filter(
          (m) => m.node_id !== b.id,
        );
        inventory.tunnels = inventory.tunnels.filter((t) => {
          const remove = t.node_id_peer1 === b.id || t.node_id_peer2 === b.id;
          if (remove) {
            affected.add(t.node_id_peer1);
            affected.add(t.node_id_peer2);
          }
          return !remove;
        });
        inventory.l2tp_v2_tunnels = inventory.l2tp_v2_tunnels.filter(t => t.node_id_peer1 !== b.id && t.node_id_peer2 !== b.id);
        inventory.openvpn_tunnels = inventory.openvpn_tunnels!.filter(t => {
          if (t.listener_node_id !== b.id && t.dialer_node_id !== b.id) return true;
          tcpManagedLinks.delete(t.id);
          affected.add(t.listener_node_id);
          affected.add(t.dialer_node_id);
          return false;
        });
        reconcileOpenvpn(affected);
        break;
      }
      case "delete_mesh": {
        fields(b, ["action", "id"]);
        const target = mesh(b.id);
        for (const m of inventory.memberships)
          if (m.mesh_id === b.id) affected.add(m.node_id);
        inventory.meshes = inventory.meshes.filter((m) => m.id !== b.id);
        inventory.memberships = inventory.memberships.filter(
          (m) => m.mesh_id !== b.id,
        );
        inventory.invites = inventory.invites.filter((i) => i.mesh_id !== b.id);
        for (const t of inventory.tunnels) {
          if (ownsWireguard(t, target.id)) detachWireguard(t, target.id, affected);
        }
        for (const r of receipts.values())
          if (r.mesh === b.id) {
            r.status = 409;
            r.body = {
              success: false,
              message: "Mock invite invalidated by mesh deletion",
            };
          }
        if (target.auto_openvpn) reconcileOpenvpn(affected);
        break;
      }
      case "set_tunnel_refresh_mode": {
        fields(b, ["action", "tunnel_id", "mode"]);
        requireValue(typeof b.mode === "string" && ["current", "proxy", "dual_link"].includes(b.mode), 400, "Invalid refresh mode");
        requireValue(Number.isInteger(b.tunnel_id) && (b.tunnel_id as number) >= -2147483648 && (b.tunnel_id as number) <= 2147483647, 400, "Invalid tunnel ID");
        const t = inventory.tunnels.find(t => t.id === b.tunnel_id);
        requireValue(t, 404, "Tunnel not found");
        if (b.mode === "proxy") requireValue(!t!.intents.some(i => i.kind === "mesh" && inventory.meshes.some(m => m.id === i.mesh_id && m.faketcp)), 409, "userspace UDP proxy cannot refresh FakeTCP transport");
        if ((t!.refresh_mode ?? "current") !== b.mode) {
          t!.refresh_mode = b.mode as "current" | "proxy" | "dual_link";
          affected.add(t!.node_id_peer1);
          affected.add(t!.node_id_peer2);
        }
        break;
      }
      case "create_wireguard_tunnel": {
        fields(b, ["action", "node_id_peer1", "node_id_peer2", "ipv6", "mtu", ...(Object.hasOwn(b, "force_duplicate") ? ["force_duplicate"] : [])]);
        requireValue(b.force_duplicate === undefined || typeof b.force_duplicate === "boolean");
        const first = node(b.node_id_peer1), second = node(b.node_id_peer2);
        requireValue(first.id !== second.id && typeof b.ipv6 === "boolean" && uint(b.mtu) && b.mtu >= 1280 && b.mtu <= 9000);
        const existing = !b.force_duplicate && shareableWireguard(first.id, second.id, b.ipv6 as boolean, b.mtu as number);
        if (existing) {
          if (!existing.intents.some(intent => intent.kind === "manual")) existing.intents.push({ kind: "manual", mesh_id: null });
        } else {
          const id = tunnelId++;
          const pair = openvpnAddressPair(inventory);
          if (!pair) throw new Rejection(409, "Shared link-local pool exhausted");
          inventory.tunnels.push({ id, node_id_peer1: first.id, node_id_peer2: second.id, ipv6: b.ipv6 as boolean, mtu: b.mtu as number,
            address_peer1: pair[0], address_peer2: pair[1],
            intents: [{ kind: "manual", mesh_id: null }] });
        }
        affected.add(first.id);
        affected.add(second.id);
        break;
      }
      case "delete_wireguard_tunnel": {
        fields(b, ["action", "tunnel_id"]);
        const t = inventory.tunnels.find(t => t.id === b.tunnel_id);
        requireValue(t, 404, "Tunnel not found");
        requireValue(!t!.intents.some(intent => intent.kind === "mesh"), 409, "WireGuard tunnel is owned by a mesh");
        t!.intents = [];
        affected.add(t!.node_id_peer1);
        affected.add(t!.node_id_peer2);
        break;
      }
      case "remove_tunnel_intent": {
        fields(b, ["action", "tunnel_id", "kind"]);
        requireValue(
          positive(b.tunnel_id) &&
            ["legacy", "manual"].includes(b.kind as string),
        );
        const t = inventory.tunnels.find((t) => t.id === b.tunnel_id);
        requireValue(t, 404, "Tunnel not found");
        if (t!.intents.some((i) => i.kind === b.kind)) {
          t!.intents = t!.intents.filter((i) => i.kind !== b.kind);
          affected.add(t!.node_id_peer1);
          affected.add(t!.node_id_peer2);
        }
        break;
      }
      default:
        throw new Rejection(400, "Unknown action");
    }
    prune();
    return {
      committed: true,
      convergence: "polling",
      affected_nodes: [...affected],
    };
  }

  async function handle(req: IncomingMessage, res: ServerResponse) {
    const send = (
      status: number,
      body: Record<string, unknown> | Inventory,
    ) => {
      res.writeHead(status, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify(body));
    };
    try {
      const path = (req.url ?? "").split("?")[0];
      const routes: Record<string, string> = {
        "/admin/login": "POST",
        "/admin/logout": "POST",
        "/admin/me": "GET",
        "/admin/inventory": "GET",
        "/admin/inventory/events": "GET",
        "/admin/actions": "POST",
        "/admin/invites": "POST",
      };
      requireValue(routes[path], 404, "Unknown mock endpoint");
      requireValue(req.method === routes[path], 405, "Method not allowed");
      const token = req.headers.cookie
        ?.split(";")
        .map((c: string) => c.trim())
        .find((c: string) => c.startsWith("cat4igp_mock_session="))
        ?.slice("cat4igp_mock_session=".length);
      pruneSessions();
      if (path !== "/admin/login")
        requireValue(token && sessions.has(token), 401, "Sign in required");
      if (req.method !== "GET" || path === "/admin/inventory/events")
        requireValue(
          !req.headers.origin ||
            req.headers.origin === `http://${req.headers.host}` ||
            req.headers.origin === `https://${req.headers.host}`,
          403,
          "Origin rejected",
        );
      if (path === "/admin/inventory/events") {
        streamInventory(res, token!);
        return;
      }
      if (req.method === "GET") {
        send(
          200,
          path === "/admin/me" ? { subject: "administrator:1" } : inventory,
        );
        return;
      }
      requireValue(
        req.headers["content-type"]?.split(";")[0] === "application/json",
        415,
        "JSON required",
      );
      let length = 0;
      const chunks: Uint8Array[] = [];
      for await (const chunk of req) {
        length += Buffer.byteLength(chunk);
        if (length > 4096) {
          send(413, { success: false, message: "Body exceeds 4096 bytes" });
          req.resume();
          return;
        }
        chunks.push(Buffer.from(chunk));
      }
      const raw = Buffer.concat(chunks).toString("utf8");
      let b: Record<string, unknown>;
      try {
        b = JSON.parse(raw);
      } catch {
        throw new Rejection(400, "Invalid JSON");
      }
      requireValue(
        b && typeof b === "object" && !Array.isArray(b),
        400,
        "JSON object required",
      );
      // ponytail: HTTP-only dev mock cookie deliberately lacks Secure; this is NOT production authentication. Real backend auth remains unchanged.
      const cookie = (value: string, age: number) =>
        res.setHeader(
          "Set-Cookie",
          `cat4igp_mock_session=${value}; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=${age}`,
        );
      if (path === "/admin/login") {
        fields(b, ["username", "password"]);
        requireValue(
          b.username === "administrator" && b.password === "demo-password",
          401,
          "Invalid demo credentials",
        );
        if (token) revokeSession(token);
        const next = randomBytes(32).toString("hex");
        sessions.set(next, Date.now() + 900000);
        cookie(next, 900);
        send(200, { success: true, subject: "administrator:1" });
        return;
      }
      if (path === "/admin/logout") {
        fields(b, []);
        revokeSession(token!);
        cookie("", 0);
        send(200, { success: true });
        return;
      }
      const key = req.headers["idempotency-key"];
      requireValue(
        typeof key === "string" && /^[\x21-\x7e]{1,100}$/.test(key),
        400,
        "Invalid retry key",
      );
      const scope = `${path}:${key}`;
      const old = receipts.get(scope);
      if (old) {
        requireValue(old.fingerprint === raw, 409, "Retry payload conflict");
        send(old.status, old.body);
        return;
      }
      let reply: Reply;
      try {
        reply = { status: 200, body: mutate(path, b) };
      } catch (e) {
        if (!(e instanceof Rejection)) throw e;
        reply = {
          status: e.status,
          body: { success: false, message: e.message },
        };
      }
      receipts.set(scope, {
        ...reply,
        fingerprint: raw,
        ...(path === "/admin/invites" && reply.status === 200
          ? { mesh: b.join_mesh as number | null, invite: inviteId - 1 }
          : {}),
      });
      if (reply.status === 200) publishInventory();
      send(reply.status, reply.body);
    } catch (e) {
      if (!res.headersSent)
        send(e instanceof Rejection ? e.status : 500, {
          success: false,
          message: e instanceof Rejection ? e.message : "Mock request failed",
        });
      else res.destroy(e instanceof Error ? e : undefined);
      if (!(e instanceof Rejection))
        console.error(
          "Mock API internal/transport failure",
          e instanceof Error ? e.name : "unknown",
        );
    }
  }
  return { handle, state };
}
