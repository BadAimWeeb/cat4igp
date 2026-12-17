import { validOpenvpnMtu } from "./openvpn.ts";

type OpenvpnSupport = { role: "controller" } | { role: "client"; fingerprint: string };
type OpenvpnReachableAddress = { ip: string; configured: boolean };
type OpenvpnReachability = { ipv4?: OpenvpnReachableAddress | null; ipv6?: OpenvpnReachableAddress | null };
type Features = { wireguard: boolean; l2tp_v2: boolean; l2tp_v3: boolean; faketcp: boolean; fec: boolean; openvpn?: OpenvpnSupport; openvpn_dns?: boolean; openvpn_reachability?: OpenvpnReachability | null };
type OpenvpnTcpCandidate = { local_port: number; endpoint: string };
type OpenvpnListenerPorts = { ipv4?: number[]; ipv6?: number[]; unavailable?: number[]; tcp_ipv4?: OpenvpnTcpCandidate[]; tcp_ipv6?: OpenvpnTcpCandidate[] };
type Node = {
  id: number;
  name: string;
  created_at: string;
  last_seen: string | null;
  client_version?: string;
  openvpn_listener_ports?: OpenvpnListenerPorts;
  features?: Features | null;
};
export type MeshTopology = "full" | "bipartite";
export type MeshGroup = "a" | "b";
type EndpointFamily = "ipv4" | "ipv6" | "both";
type Mesh = MeshPolicies & { id: number; name: string; topology?: MeshTopology; auto_wireguard: boolean; auto_openvpn?: boolean; openvpn_family?: EndpointFamily; openvpn_mtu?: number; mtu: number; fec: boolean; faketcp?: boolean; wireguard_family?: EndpointFamily };
type MeshPolicies = { dedicated_wireguard?: boolean; auto_l2tp_v2?: boolean; auto_l2tp_v3?: boolean; auto_l2tp_v2_mtu?: number; auto_l2tp_v3_mtu?: number };
type Membership = { mesh_id: number; node_id: number; group?: MeshGroup | null };
type Invite = {
  id: number;
  created_at: string;
  expires_at: string | null;
  used_count: number;
  max_uses: number | null;
  mesh_id: number | null;
  group?: MeshGroup | null;
};
type Intent = { kind: "mesh" | "legacy" | "manual"; mesh_id: number | null };
type WireguardLive = {
  peer_endpoint: string | null;
  local_bridge: boolean;
  last_handshake_ms: number | null;
  reported_at_ms: number;
  rx_bytes: string;
  tx_bytes: string;
};
const wireguardAnswers = ["Unanswered", "Answered", "RejectedGeneric", "RejectedNoIpStack", "RejectedFakeTCPNotSupported", "RejectedPortExhausted", "Unknown"] as const;
type WireguardAnswer = typeof wireguardAnswers[number] | `UnknownCode${number}`;

function isWireguardAnswer(value: unknown): value is WireguardAnswer {
  return typeof value === "string" && (wireguardAnswers.some(answer => answer === value) || /^UnknownCode-?\d+$/.test(value));
}

type Tunnel = {
  id: number;
  node_id_peer1: number;
  node_id_peer2: number;
  endpoint_peer1?: string | null;
  endpoint_peer2?: string | null;
  peer1_answered?: WireguardAnswer;
  peer2_answered?: WireguardAnswer;
  live_peer1?: WireguardLive;
  live_peer2?: WireguardLive;
  address_peer1?: string | null;
  address_peer2?: string | null;
  ipv6: boolean;
  mtu: number;
  refresh_mode?: "current" | "proxy" | "dual_link";
  intents: Intent[];
};
type L2tpTunnel = {
  id: number; construction: "static"; node_id_peer1: number; node_id_peer2: number;
  endpoint_peer1: string; endpoint_peer2: string; udp_port_peer1: number; udp_port_peer2: number;
  session_id_peer1: number; session_id_peer2: number; cookie_peer1: string; cookie_peer2: string;
  security_mode: "pure" | "wireguard"; wireguard_tunnel_id: number | null; mtu: number;
};
type L2tpV2Tunnel = {
  id: number; node_id_peer1: number; node_id_peer2: number;
  endpoint_peer1: string; endpoint_peer2: string; udp_port_peer1: number; udp_port_peer2: number;
  address_peer1: string; address_peer2: string; mtu: number; wireguard_tunnel_id?: number | null;
};
type OpenvpnTunnel = {
  id: number; listener_node_id: number; dialer_node_id: number;
  listener_bind: string | null; endpoint: string | null; device: "tun" | "tap";
  listener_address: string; dialer_address: string; mtu: number;
  listener_fingerprint: string | null; dialer_fingerprint: string | null;
  mesh_managed?: boolean;
  manual_auto?: boolean;
  endpoint_ipv6?: boolean;
  pending_endpoint?: boolean;
};
export type Inventory = {
  server_features?: Features;
  enrollment_endpoints?: string[];
  nodes: Node[];
  meshes: Mesh[];
  memberships: Membership[];
  invites: Invite[];
  tunnels: Tunnel[];
  l2tp_tunnels: L2tpTunnel[];
  l2tp_v2_tunnels: L2tpV2Tunnel[];
  openvpn_tunnels?: OpenvpnTunnel[];
};
export const integer = (x: unknown): x is number =>
  typeof x === "number" && Number.isSafeInteger(x);
/** Operator-facing mesh type; an absent topology is a legacy full mesh. */
export const meshTypeLabel = (topology?: MeshTopology) =>
  topology === "bipartite" ? "A/B mesh group" : "Full-mesh group";
/** Group-scoped mesh reference such as `#3A`; plain `#3` without a group. */
export const meshRef = (id: number, group?: MeshGroup | null) =>
  `#${id}${group ? group.toUpperCase() : ""}`;
export const meshGroups: readonly MeshGroup[] = ["a", "b"];
const groupValues: unknown[] = [undefined, null, ...meshGroups];
const text = (x: unknown): x is string => typeof x === "string";
const nullableText = (x: unknown) => x === null || text(x);
const nullableInteger = (x: unknown) => x === null || integer(x);
const fingerprint = (x: unknown) => typeof x === "string" && /^(?:[0-9a-f]{2}:){31}[0-9a-f]{2}$/.test(x);
const openvpnSupport = (x: unknown) => {
  if (x === undefined) return true;
  if (!x || typeof x !== "object" || Array.isArray(x)) return false;
  const value = x as Record<string, unknown>;
  return value.role === "controller" || (value.role === "client" && fingerprint(value.fingerprint));
};
const portNumber = (x: unknown) => integer(x) && x >= 1 && x <= 65535;
const socketAddr = (x: unknown, ipv6: boolean) => {
  if (typeof x !== "string") return false;
  const pattern = ipv6 ? /^(\[[0-9a-f:.]+\]):([0-9]{1,5})$/i : /^(\d{1,3}(?:\.\d{1,3}){3}):([0-9]{1,5})$/;
  const match = pattern.exec(x);
  if (!match || match[0] !== x || !portNumber(Number(match[2]))) return false;
  if (!ipv6) return match[1].split(".").every(octet => String(Number(octet)) === octet && Number(octet) < 256);
  try { return !!new URL(`http://${match[1]}`).hostname; } catch { return false; }
};
const openvpnListenerPorts = (x: unknown) => {
  if (x === undefined) return true;
  if (!x || typeof x !== "object" || Array.isArray(x)) return false;
  const { ipv4, ipv6, unavailable, tcp_ipv4, tcp_ipv6 } = x as Record<string, unknown>;
  const ports = (value: unknown, limit: number) => value === undefined ||
    (Array.isArray(value) && value.length <= limit && value.every(portNumber));
  const candidates = (value: unknown, isIpv6: boolean) => value === undefined ||
    (Array.isArray(value) && value.length <= 4 && rows(value, r => portNumber(r.local_port) && socketAddr(r.endpoint, isIpv6)));
  return ports(ipv4, 32) && ports(ipv6, 32) && ports(unavailable, 65535) &&
    candidates(tcp_ipv4, false) && candidates(tcp_ipv6, true);
};
const openvpnReachability = (x: unknown) => {
  if (x == null) return true;
  if (typeof x !== "object" || Array.isArray(x)) return false;
  const { ipv4, ipv6 } = x as Record<string, unknown>;
  return [ipv4, ipv6].every(address => {
    if (address == null) return true;
    if (typeof address !== "object" || Array.isArray(address)) return false;
    const { ip, configured } = address as Record<string, unknown>;
    return text(ip) && !!ip && typeof configured === "boolean";
  });
};
const features = (x: unknown): x is Features => !!x && typeof x === "object" &&
  ["wireguard", "l2tp_v2", "l2tp_v3", "faketcp", "fec"].every((k) => typeof (x as Record<string, unknown>)[k] === "boolean") &&
  openvpnSupport((x as Features).openvpn) &&
  openvpnReachability((x as Features).openvpn_reachability) &&
  ((x as Features).openvpn_dns === undefined || typeof (x as Features).openvpn_dns === "boolean");
const rows = (
  value: unknown,
  check: (row: Record<string, unknown>) => boolean,
) =>
  Array.isArray(value) &&
  value.every(
    (row) =>
      row && typeof row === "object" && !Array.isArray(row) && check(row),
  );

const liveReport = (value: unknown) => {
  if (value === undefined) return true;
  if (!value || typeof value !== "object") return false;
  const r = value as Record<string, unknown>;
  const counter = (v: unknown) => typeof v === "string" && /^\d{1,20}$/.test(v);
  return nullableText(r.peer_endpoint) && typeof r.local_bridge === "boolean" &&
    nullableInteger(r.last_handshake_ms) && integer(r.reported_at_ms) && counter(r.rx_bytes) && counter(r.tx_bytes);
};

export function inventoryFrom(value: unknown): Inventory {
  if (!value || typeof value !== "object")
    throw new Error("Invalid inventory response.");
  const data = value as Record<string, unknown>;
  if (data.server_features !== undefined && !features(data.server_features)) throw new Error("Invalid server feature flags.");
  const endpoints = data.enrollment_endpoints;
  if (endpoints !== undefined && (!Array.isArray(endpoints) || endpoints.length > 16 || !endpoints.every(text))) {
    throw new Error("Invalid enrollment endpoint suggestions.");
  }
  if (
    !rows(
      data.nodes,
      (r) =>
        integer(r.id) &&
        text(r.name) &&
        text(r.created_at) &&
        nullableText(r.last_seen) &&
        (r.client_version === undefined || text(r.client_version)) &&
        openvpnListenerPorts(r.openvpn_listener_ports) &&
        (r.features === undefined || r.features === null || features(r.features)),
    ) ||
    !rows(
      data.meshes,
      (r) =>
        integer(r.id) &&
        text(r.name) &&
        typeof r.auto_wireguard === "boolean" &&
        (r.auto_openvpn === undefined || typeof r.auto_openvpn === "boolean") &&
        (r.openvpn_family === undefined || r.openvpn_family === "ipv4" || r.openvpn_family === "ipv6" || r.openvpn_family === "both") &&
        (r.openvpn_mtu === undefined || validOpenvpnMtu(r.openvpn_mtu)) &&
        typeof r.fec === "boolean" &&
        (r.faketcp === undefined || typeof r.faketcp === "boolean") &&
        (r.auto_l2tp_v2 === undefined || typeof r.auto_l2tp_v2 === "boolean") &&
        (r.auto_l2tp_v3 === undefined || typeof r.auto_l2tp_v3 === "boolean") &&
        (r.dedicated_wireguard === undefined || typeof r.dedicated_wireguard === "boolean") &&
        (r.auto_l2tp_v2_mtu === undefined || integer(r.auto_l2tp_v2_mtu)) &&
        (r.auto_l2tp_v3_mtu === undefined || integer(r.auto_l2tp_v3_mtu)) &&
        (r.wireguard_family === undefined || r.wireguard_family === "ipv4" || r.wireguard_family === "ipv6" || r.wireguard_family === "both") &&
        (r.topology === undefined || r.topology === "full" || r.topology === "bipartite") &&
        integer(r.mtu),
    ) ||
    !rows(data.memberships, (r) => integer(r.mesh_id) && integer(r.node_id) && groupValues.includes(r.group)) ||
    !rows(
      data.invites,
      (r) =>
        integer(r.id) &&
        text(r.created_at) &&
        nullableText(r.expires_at) &&
        integer(r.used_count) &&
        nullableInteger(r.max_uses) &&
        nullableInteger(r.mesh_id) &&
        groupValues.includes(r.group) &&
        (r.group == null || r.mesh_id !== null),
    ) ||
    !rows(
      data.tunnels,
      (r) =>
        integer(r.id) &&
        integer(r.node_id_peer1) &&
        integer(r.node_id_peer2) &&
        (r.endpoint_peer1 === undefined || nullableText(r.endpoint_peer1)) &&
        (r.endpoint_peer2 === undefined || nullableText(r.endpoint_peer2)) &&
        (r.peer1_answered === undefined || isWireguardAnswer(r.peer1_answered)) &&
        (r.peer2_answered === undefined || isWireguardAnswer(r.peer2_answered)) &&
        liveReport(r.live_peer1) && liveReport(r.live_peer2) &&
        (r.address_peer1 === undefined || nullableText(r.address_peer1)) &&
        (r.address_peer2 === undefined || nullableText(r.address_peer2)) &&
        typeof r.ipv6 === "boolean" &&
        integer(r.mtu) &&
        (r.refresh_mode === undefined || r.refresh_mode === "current" || r.refresh_mode === "proxy" || r.refresh_mode === "dual_link") &&
        rows(r.intents, (i) =>
          i.kind === "mesh"
            ? integer(i.mesh_id)
            : (i.kind === "legacy" || i.kind === "manual") &&
              i.mesh_id === null,
        ),
    ) ||
    !rows(data.l2tp_tunnels, (r) =>
      integer(r.id) && r.construction === "static" &&
      integer(r.node_id_peer1) && integer(r.node_id_peer2) &&
      text(r.endpoint_peer1) && text(r.endpoint_peer2) &&
      integer(r.udp_port_peer1) && integer(r.udp_port_peer2) &&
      integer(r.session_id_peer1) && integer(r.session_id_peer2) &&
      text(r.cookie_peer1) && text(r.cookie_peer2) &&
      (r.security_mode === "pure" || r.security_mode === "wireguard") &&
      nullableInteger(r.wireguard_tunnel_id) && integer(r.mtu),
    ) ||
    !rows(data.l2tp_v2_tunnels, (r) =>
      integer(r.id) && integer(r.node_id_peer1) && integer(r.node_id_peer2) &&
      text(r.endpoint_peer1) && text(r.endpoint_peer2) &&
      integer(r.udp_port_peer1) && integer(r.udp_port_peer2) &&
      text(r.address_peer1) && text(r.address_peer2) && integer(r.mtu) &&
      (r.wireguard_tunnel_id === undefined || nullableInteger(r.wireguard_tunnel_id)),
    )
    || (data.openvpn_tunnels !== undefined && !rows(data.openvpn_tunnels, r =>
      integer(r.id) && integer(r.listener_node_id) && integer(r.dialer_node_id) &&
      (r.device === "tun" || r.device === "tap") &&
      text(r.listener_address) && text(r.dialer_address) && integer(r.mtu) &&
      (r.mesh_managed === undefined || typeof r.mesh_managed === "boolean") &&
      (r.manual_auto === undefined || typeof r.manual_auto === "boolean") &&
      (r.endpoint_ipv6 === undefined || typeof r.endpoint_ipv6 === "boolean") &&
      (r.pending_endpoint === undefined || typeof r.pending_endpoint === "boolean") &&
      (r.listener_bind === null
        ? r.pending_endpoint === true && typeof r.endpoint_ipv6 === "boolean" && r.endpoint === null &&
          r.listener_fingerprint === null && r.dialer_fingerprint === null
        : text(r.listener_bind) && text(r.endpoint) && fingerprint(r.listener_fingerprint) && fingerprint(r.dialer_fingerprint))))
  )
    throw new Error("Invalid inventory response.");
  // A group-scoped reference is required exactly for A/B meshes; a mismatch
  // would display or submit the wrong side, so reject the snapshot.
  const inventory = value as Inventory;
  const bipartite = new Map(inventory.meshes.map((m) => [m.id, m.topology === "bipartite"]));
  const scoped = (id: number | null, group?: MeshGroup | null) =>
    id === null || !bipartite.has(id) || bipartite.get(id) === (group != null);
  if (!inventory.memberships.every((m) => scoped(m.mesh_id, m.group)) ||
    !inventory.invites.every((i) => scoped(i.mesh_id, i.group)))
    throw new Error("Invalid inventory response: mesh group does not match mesh type.");
  return inventory;
}
