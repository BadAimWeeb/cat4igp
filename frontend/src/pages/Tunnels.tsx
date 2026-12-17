import { useEffect, useId, useMemo, useState, type FormEvent, type ReactNode } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  FormControlLabel,
  Checkbox,
  MenuItem,
  TextField,
  Chip,
  Table,
  TableContainer,
  TableHead,
  TableBody,
  TableRow,
  TableCell,
  TablePagination,
  TableSortLabel,
} from "@mui/material";
import type { Inventory } from "../api/inventory";
import { openvpnAddressPair, openvpnMtu, openvpnMtuError, validOpenvpnMtu } from "../api/openvpn";

const tunnelPageSizes = [25, 50, 100];

type TunnelPeers = { node_id_peer1: number; node_id_peer2: number } | { listener_node_id: number; dialer_node_id: number };

type TunnelFilters = { nodeFilter?: number; meshFilter?: number; meshNodes?: ReadonlySet<number> };
type TunnelSort = "id" | "mtu" | "peer1" | "peer2";
const peerNames = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const firstPeer = (t: TunnelPeers) => "node_id_peer1" in t ? t.node_id_peer1 : t.listener_node_id;
const secondPeer = (t: TunnelPeers) => "node_id_peer2" in t ? t.node_id_peer2 : t.dialer_node_id;

function useTunnelPage<T extends TunnelPeers & { id: number; mtu: number }>(tunnels: readonly T[],
  { nodeFilter, meshFilter, meshNodes }: TunnelFilters, nodeName: (id: number) => string) {
  const [{ key, direction }, setSort] = useState<{ key: TunnelSort; direction: "asc" | "desc" }>({ key: "id", direction: "asc" });
  const nameForSort = key === "peer1" || key === "peer2" ? nodeName : undefined;
  const ordered = useMemo(() => {
    const matching = nodeFilter === undefined && !meshNodes ? tunnels : tunnels.filter(t => {
      const a = firstPeer(t), b = secondPeer(t);
      return (nodeFilter === undefined || a === nodeFilter || b === nodeFilter) &&
        (!meshNodes || (meshNodes.has(a) && meshNodes.has(b)));
    });
    const sign = direction === "asc" ? 1 : -1;
    const names = new Map<number, string>();
    const name = (id: number) => {
      let value = names.get(id);
      if (value === undefined) { value = nameForSort!(id); names.set(id, value); }
      return value;
    };
    const compare = (a: T, b: T) => {
      const order = key === "id" || key === "mtu" ? a[key] - b[key]
        : key === "peer2" ? peerNames.compare(name(secondPeer(a)), name(secondPeer(b)))
          : peerNames.compare(name(firstPeer(a)), name(firstPeer(b))) || peerNames.compare(name(secondPeer(a)), name(secondPeer(b)));
      return sign * order || a.id - b.id;
    };
    return matching.every((t, i) => i === 0 || compare(matching[i - 1], t) <= 0) ? matching : matching.slice().sort(compare);
  }, [tunnels, key, direction, nodeFilter, meshNodes, nameForSort]);
  const [size, setSize] = useState(tunnelPageSizes[0]);
  const [state, setPageState] = useState({ page: 0, nodeFilter, meshFilter });
  const changedFilter = state.nodeFilter !== nodeFilter || state.meshFilter !== meshFilter;
  const page = changedFilter ? 0 : Math.min(state.page, Math.max(0, Math.ceil(ordered.length / size) - 1));
  const setPage = (page: number) => setPageState({ page, nodeFilter, meshFilter });
  if (changedFilter || page !== state.page) setPage(page);
  const start = page * size;
  const rows = ordered.length > size ? ordered.slice(start, start + size) : ordered;
  const pagination = ordered.length > tunnelPageSizes[0] && (
    <TablePagination component="div" count={ordered.length} page={page} rowsPerPage={size}
      rowsPerPageOptions={tunnelPageSizes} showFirstButton showLastButton
      onPageChange={(_, next) => setPage(next)}
      onRowsPerPageChange={event => { setSize(Number(event.target.value)); setPage(0); }} />
  );
  const sortHeader = (column: TunnelSort, label: string) => (
    <TableCell scope="col" sortDirection={key === column ? direction : false}>
      <TableSortLabel active={key === column} direction={key === column ? direction : "asc"} onClick={() => {
        setSort({ key: column, direction: key === column && direction === "asc" ? "desc" : "asc" });
        setPage(0);
      }}>{label}</TableSortLabel>
    </TableCell>
  );
  return { rows, pagination, sortHeader };
}

function TunnelDialog({ open, title, disabled, close, create, children }: {
  open: boolean;
  title: string;
  disabled: boolean;
  close: () => void;
  create: (event: FormEvent<HTMLFormElement>) => void;
  children: ReactNode;
}) {
  const titleId = useId();
  if (!open) return null;
  return (
    <Dialog open onClose={close} aria-labelledby={titleId} fullWidth maxWidth="sm">
      <form onSubmit={create} style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
        <DialogTitle id={titleId}>{title}</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ pt: 1 }}>{children}</Stack>
        </DialogContent>
        <DialogActions>
          <Button type="button" onClick={close}>Cancel</Button>
          <Button type="submit" variant="contained" disabled={disabled}>{title}…</Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}

function GeneratedTunnelSettings({ children }: { children: ReactNode }) {
  return <details onInvalidCapture={event => { event.currentTarget.open = true; }}>
    <summary>Generated settings</summary>
    <Stack spacing={2} sx={{ pt: 2 }}>{children}</Stack>
  </details>;
}

const peerIndices = [0, 1] as const;

function randomUint32() {
  return crypto.getRandomValues(new Uint32Array(1))[0];
}

function randomHex(bytes: number) {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), b => b.toString(16).padStart(2, "0")).join("");
}

function randomPorts(data: Inventory) {
  const used = new Set<number>();
  for (const tunnels of [data.l2tp_tunnels, data.l2tp_v2_tunnels]) {
    for (const tunnel of tunnels) {
      used.add(tunnel.udp_port_peer1);
      used.add(tunnel.udp_port_peer2);
    }
  }
  // Start at a random dynamic/private port, then skip ports known to be in use.
  return peerIndices.map(() => {
    const start = 49152 + (randomUint32() & 0x3fff);
    let port = start;
    while (used.has(port)) {
      port = port === 65535 ? 1024 : port + 1;
      if (port === start) break; // Exhausted inventory; the server checks each selected node.
    }
    used.add(port);
    return port;
  });
}

function randomSessionIds() {
  let first: number, second: number;
  do { first = randomUint32(); } while (!first);
  do { second = randomUint32(); } while (!second || second === first);
  return [first, second];
}

function useL2tpUnderlay(data: Inventory) {
  const [mode, setMode] = useState<"pure" | "wireguard">("pure");
  const [underlayId, setUnderlayId] = useState("");
  const [peers, setPeers] = useState(["", ""]);
  const [endpoints, setEndpoints] = useState(["", ""]);

  function selectUnderlay(id: string) {
    const tunnel = data.tunnels.find(t => String(t.id) === id);
    setUnderlayId(tunnel ? id : "");
    setPeers(tunnel ? [String(tunnel.node_id_peer1), String(tunnel.node_id_peer2)] : ["", ""]);
    setEndpoints(["", ""]);
  }

  function changeMode(value: string) {
    setMode(value === "wireguard" ? "wireguard" : "pure");
    selectUnderlay("");
  }

  function updatePeer(i: number, value: string) {
    setPeers(previous => previous.map((peer, index) => index === i ? value : peer));
  }

  function updateEndpoint(i: number, value: string) {
    setEndpoints(previous => previous.map((endpoint, index) => index === i ? value : endpoint));
  }

  return { mode, changeMode, underlayId, selectUnderlay, peers, updatePeer, endpoints, updateEndpoint };
}

function TunnelPeerField({ nodes, nodeName, index, disabled, value, onChange }: {
  nodes: Inventory["nodes"];
  nodeName: (id: number) => string;
  index: number;
  disabled: boolean;
  value?: string;
  onChange?: (value: string) => void;
}) {
  return <TextField select required name={`node_id_peer${index}`} label={`Peer ${index}`} value={value}
    defaultValue={value === undefined ? "" : undefined} disabled={disabled}
    onChange={onChange ? e => onChange(e.target.value) : undefined}>
    {nodes.map(n => <MenuItem key={n.id} value={String(n.id)}>{nodeName(n.id)}</MenuItem>)}
  </TextField>;
}

function WireGuardUnderlayField({ data, nodeName, disabled, value, onChange }: {
  data: Inventory; nodeName: (id: number) => string; disabled: boolean; value: string; onChange: (value: string) => void;
}) {
  return <TextField select required name="wireguard_tunnel_id" label="Underlying WireGuard tunnel" value={value}
    disabled={disabled} onChange={e => onChange(e.target.value)}>
    {data.tunnels.map(t => <MenuItem key={t.id} value={String(t.id)}>#{t.id}: {nodeName(t.node_id_peer1)} / {nodeName(t.node_id_peer2)}</MenuItem>)}
  </TextField>;
}

const wireguardAnswerLabels = {
  Answered: "Answered",
  Unanswered: "Awaiting answer",
  RejectedGeneric: "Rejected",
  RejectedNoIpStack: "Rejected: required IP stack unavailable",
  RejectedFakeTCPNotSupported: "Rejected: FakeTCP unsupported",
  RejectedPortExhausted: "Rejected: configured UDP ports exhausted",
  Unknown: "Answer unknown",
};

function WireguardAnswer({ answer = "Unknown" }: { answer?: Inventory["tunnels"][number]["peer1_answered"] }) {
  const label = answer.startsWith("UnknownCode") ? answer : wireguardAnswerLabels[answer as keyof typeof wireguardAnswerLabels];
  return <Chip size="small" variant="outlined" label={label}
    color={answer.startsWith("Rejected") ? "error" : "default"} />;
}

function LiveWireguardPeer({ name, report, now }: {
  name: string;
  report: Inventory["tunnels"][number]["live_peer1"];
  now: number;
}) {
  const recent = 180_000;
  const age = report?.last_handshake_ms == null ? null : now - report.last_handshake_ms;
  const status = !report ? "No report" : now - report.reported_at_ms > recent ? "Report stale"
    : age === null ? "No handshake" : age < -10_000 ? "Clock mismatch" : age <= recent ? "Running" : "Handshake stale";
  const time = (ms: number) => new Date(ms).toLocaleString();
  return <div>
    <strong>{name}</strong> <Chip size="small" label={status} color={status === "Running" ? "success" : "default"} />
    {report && <>
      <div>Peer endpoint: {report.peer_endpoint ?? "Not available"}{report.local_bridge ? " (local transport bridge)" : ""}</div>
      <div>Last handshake: {report.last_handshake_ms === null ? "Never" : time(report.last_handshake_ms)}</div>
      <div>TX {BigInt(report.tx_bytes).toLocaleString()} B · RX {BigInt(report.rx_bytes).toLocaleString()} B</div>
      <small>Reported {time(report.reported_at_ms)}</small>
    </>}
  </div>;
}

export function Tunnels({
  tunnels,
  nodes,
  nodeFilter, meshFilter, meshNodes,
  disabled,
  confirmed,
  meshName,
  nodeName,
}: {
  tunnels: Inventory["tunnels"];
  nodes: Inventory["nodes"];
  disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  meshName: (id: number | null) => string;
  nodeName: (id: number) => string;
} & TunnelFilters) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const [now, setNow] = useState(Date.now);
  const { rows, pagination, sortHeader } = useTunnelPage(tunnels, { nodeFilter, meshFilter, meshNodes }, nodeName);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 5_000);
    return () => window.clearInterval(timer);
  }, []);

  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const peer1 = Number(form.get("node_id_peer1")), peer2 = Number(form.get("node_id_peer2"));
    if (peer1 === peer2 || !nodes.some(n => n.id === peer1) || !nodes.some(n => n.id === peer2)) {
      setError("Select two different existing nodes.");
      return;
    }
    setOpen(false);
    confirmed({ action: "create_wireguard_tunnel", node_id_peer1: peer1, node_id_peer2: peer2,
      mtu: Number(form.get("mtu")), ipv6: form.get("ipv6") === "on",
      ...(form.get("force_duplicate") === "on" ? { force_duplicate: true } : {}) },
    "Create WireGuard tunnel", form.get("force_duplicate") === "on"
      ? "Create a separate link even if one already matches these peers, family, and MTU?"
      : "Reuse a matching shareable tunnel when available, or create a new link?");
  }
  return (
    <>
      <h3>WireGuard</h3>
      <div>
        <TableContainer>
          <Table>
            <caption className="sr-only">
              Tunnels and intent removal actions
            </caption>
            <TableHead>
              <TableRow>
                {sortHeader("id", "Tunnel")}
                {sortHeader("peer1", "Peers")}
                <TableCell scope="col">Advertised endpoints</TableCell>
                <TableCell scope="col">Live WireGuard (by reporting node)</TableCell>
                {sortHeader("mtu", "MTU")}
                <TableCell scope="col">Refresh mode</TableCell>
                <TableCell scope="col">Intents / actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map((t) => (
                <TableRow key={t.id}>
                  <TableCell component="th" scope="row">
                    #{t.id}
                  </TableCell>
                  <TableCell>
                    {nodeName(t.node_id_peer1)}
                    <br />
                    {nodeName(t.node_id_peer2)}
                  </TableCell>
                  <TableCell>
                    <div>{t.ipv6 ? "IPv6" : "IPv4"}</div>
                    <div>
                      {nodeName(t.node_id_peer1)}:{" "}
                      {t.endpoint_peer1 || "Not available"}
                      <div><WireguardAnswer answer={t.peer1_answered} /></div>
                    </div>
                    <div>
                      {nodeName(t.node_id_peer2)}:{" "}
                      {t.endpoint_peer2 || "Not available"}
                      <div><WireguardAnswer answer={t.peer2_answered} /></div>
                    </div>
                  </TableCell>
                  <TableCell>
                    <Stack spacing={1}>
                      <LiveWireguardPeer name={nodeName(t.node_id_peer1)} report={t.live_peer1} now={now} />
                      <LiveWireguardPeer name={nodeName(t.node_id_peer2)} report={t.live_peer2} now={now} />
                    </Stack>
                  </TableCell>
                  <TableCell>{t.mtu}</TableCell>
                  <TableCell>
                    <TextField select size="small" label={`Refresh mode for tunnel #${t.id}`} value={t.refresh_mode || "current"} disabled={disabled}
                      onChange={e => confirmed({ action: "set_tunnel_refresh_mode", tunnel_id: t.id, mode: e.target.value }, `Change refresh mode for tunnel #${t.id}`, "Both peers must support this mode. Mode cannot change during a dual-link transition. Switching between current and proxy rebinds the public UDP port and may briefly interrupt traffic. Proxy pins the peer IP and port and disables authenticated WireGuard endpoint roaming; it cannot be combined with FakeTCP. FEC uses its own socket.")}>
                      <MenuItem value="current">Current</MenuItem>
                      <MenuItem value="proxy">Userspace proxy</MenuItem>
                      <MenuItem value="dual_link">New tunnel link</MenuItem>
                    </TextField>
                  </TableCell>
                  <TableCell>
                    {t.intents.length
                      ? t.intents.map((intent, i) => (
                          <div
                            className="intent"
                            key={`${intent.kind}-${intent.mesh_id}-${i}`}
                          >
                            {intent.kind === "mesh" ? (
                              <Chip
                                label={`Mesh: ${meshName(intent.mesh_id)}`}
                                size="small"
                              />
                            ) : (
                              <Chip
                                label={intent.kind}
                                size="small"
                                aria-label={`Remove ${intent.kind} intent from tunnel #${t.id}`}
                                disabled={disabled}
                                onDelete={() =>
                                  confirmed(
                                    {
                                      action: "remove_tunnel_intent",
                                      tunnel_id: t.id,
                                      kind: intent.kind,
                                    },
                                    `Remove ${intent.kind} intent from tunnel #${t.id}`,
                                    "Removes the selected intent. If it is the last intent, deletes the tunnel.",
                                  )
                                }
                              />
                            )}
                          </div>
                        ))
                      : "No tracked intents (legacy ownership may be retained by the controller)"}
                    <Button color="error" size="small" aria-label={`Delete WireGuard tunnel #${t.id}`}
                      disabled={disabled || t.intents.some(intent => intent.kind === "mesh")}
                      onClick={() => confirmed({ action: "delete_wireguard_tunnel", tunnel_id: t.id },
                        `Delete WireGuard tunnel #${t.id}`, "Deletes this tunnel and any dependent L2TP tunnels. Mesh-owned tunnels must be removed through their mesh.")}>Delete</Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
        {!rows.length && <p className="empty">{meshFilter !== undefined ? "No WireGuard tunnels match the filters." : nodeFilter === undefined ? "No WireGuard tunnels recorded." : "No WireGuard tunnels for this node."}</p>}
        {pagination}
      </div>
      <Button variant="outlined" disabled={disabled || nodes.length < 2} onClick={() => { setError(""); setOpen(true); }}>Add WireGuard tunnel</Button>
      <TunnelDialog open={open} title="Create WireGuard tunnel" disabled={disabled || nodes.length < 2} close={() => setOpen(false)} create={create}>
        {error && <Alert severity="error">{error}</Alert>}
        {peerIndices.map(i => <TunnelPeerField key={i} nodes={nodes} nodeName={nodeName} index={i + 1} disabled={disabled} />)}
        <TextField required type="number" name="mtu" label="MTU" defaultValue={1420} slotProps={{ htmlInput: { min: 1280, max: 9000, step: 1 } }} disabled={disabled} />
        <FormControlLabel control={<Checkbox name="ipv6" disabled={disabled} />} label="Use IPv6 endpoints" />
        <FormControlLabel control={<Checkbox name="force_duplicate" disabled={disabled} />} label="Force a separate tunnel" />
      </TunnelDialog>
    </>
  );
}

export function L2tpTunnels({ data, disabled, confirmed, nodeName, ...filters }: {
  data: Inventory; disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  nodeName: (id: number) => string;
} & TunnelFilters) {
  const { rows, pagination, sortHeader } = useTunnelPage(data.l2tp_tunnels, filters, nodeName);
  const { mode, changeMode, underlayId, selectUnderlay, peers, updatePeer, endpoints, updateEndpoint } = useL2tpUnderlay(data);
  const [defaults, setDefaults] = useState<{ ports: number[]; sessions: number[]; cookies: string[] }>();
  const [open, setOpen] = useState(false);
  const cannotCreate = disabled || data.nodes.length < 2;
  const [error, setError] = useState("");

  function add() {
    changeMode("pure");
    setError("");
    setDefaults({ ports: randomPorts(data), sessions: randomSessionIds(), cookies: peerIndices.map(() => randomHex(8)) });
    setOpen(true);
  }
  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const number = (name: string, max: number, min = 1) => {
      const value = Number(form.get(name));
      if (!Number.isSafeInteger(value) || value < min || value > max) throw new Error(`Invalid ${name.replaceAll("_", " ")}.`);
      return value;
    };
    try {
      const peer1 = number("node_id_peer1", 2147483647), peer2 = number("node_id_peer2", 2147483647);
      if (peer1 === peer2 || !data.nodes.some(n => n.id === peer1) || !data.nodes.some(n => n.id === peer2)) throw new Error("Select two different existing nodes.");
      const endpoint1 = String(form.get("endpoint_peer1") || "").trim(), endpoint2 = String(form.get("endpoint_peer2") || "").trim();
      if (mode === "pure" && (!endpoint1 || !endpoint2 || endpoint1.length > 45 || endpoint2.length > 45)) throw new Error("Enter both IP endpoints (up to 45 characters).");
      const cookie1 = String(form.get("cookie_peer1") || ""), cookie2 = String(form.get("cookie_peer2") || "");
      if (!/^[0-9a-f]{16}$/.test(cookie1) || !/^[0-9a-f]{16}$/.test(cookie2)) throw new Error("Each cookie must contain exactly 16 lowercase hexadecimal characters.");
      const wireguard = mode === "wireguard" ? number("wireguard_tunnel_id", 2147483647) : null;
      if (wireguard !== null && !data.tunnels.some(t => t.id === wireguard && ((t.node_id_peer1 === peer1 && t.node_id_peer2 === peer2) || (t.node_id_peer1 === peer2 && t.node_id_peer2 === peer1)))) throw new Error("Select a WireGuard tunnel connecting the selected nodes.");
      if (mode === "pure" && form.get("accept_unencrypted") !== "on") throw new Error("Acknowledge the risks of direct L2TP.");
      const payload = { action: "create_l2tp_tunnel", node_id_peer1: peer1, node_id_peer2: peer2, endpoint_peer1: endpoint1, endpoint_peer2: endpoint2, udp_port_peer1: number("udp_port_peer1", 65535), udp_port_peer2: number("udp_port_peer2", 65535), session_id_peer1: number("session_id_peer1", 4294967295), session_id_peer2: number("session_id_peer2", 4294967295), cookie_peer1: cookie1, cookie_peer2: cookie2, security_mode: mode, wireguard_tunnel_id: wireguard, mtu: number("mtu", 65477, 576) };
      setOpen(false);
      confirmed(payload, "Create L2TP tunnel", mode === "pure" ? "Direct L2TP has no encryption or cryptographic authentication. Create this tunnel?" : "Create L2TP over the selected WireGuard tunnel?");
    } catch (e) { setError(e instanceof Error ? e.message : "Invalid tunnel settings."); }
  }
  return <section aria-labelledby="l2tp-title">
    <h3 id="l2tp-title">L2TPv3 Ethernet</h3>
    <Alert severity="warning">Direct L2TP is not encrypted or cryptographically authenticated. Use WireGuard for confidential or untrusted networks.</Alert>
    <TableContainer><Table><TableHead><TableRow>{sortHeader("id", "ID")}{sortHeader("peer1", "Peers and endpoints")}<TableCell>Security</TableCell>{sortHeader("mtu", "MTU")}<TableCell>Actions</TableCell></TableRow></TableHead><TableBody>
      {rows.map(t => <TableRow key={t.id}><TableCell>#{t.id}</TableCell><TableCell>{nodeName(t.node_id_peer1)}: {t.endpoint_peer1}:{t.udp_port_peer1}<br />{nodeName(t.node_id_peer2)}: {t.endpoint_peer2}:{t.udp_port_peer2}</TableCell><TableCell>{t.security_mode === "pure" ? "Direct (unencrypted)" : `WireGuard #${t.wireguard_tunnel_id}`}</TableCell><TableCell>{t.mtu}</TableCell><TableCell><Button disabled={disabled} onClick={() => confirmed({ action: "delete_l2tp_tunnel", id: t.id }, `Delete L2TP tunnel #${t.id}`, "This removes the L2TP tunnel from both peers.")}>Delete…</Button></TableCell></TableRow>)}
    </TableBody></Table></TableContainer>
    {!rows.length && <p className="empty">{filters.meshFilter !== undefined ? "No L2TPv3 tunnels match the filters." : filters.nodeFilter === undefined ? "No L2TPv3 tunnels recorded." : "No L2TPv3 tunnels for this node."}</p>}
    {pagination}
    <Button variant="outlined" disabled={cannotCreate} onClick={add}>Add L2TPv3 tunnel</Button>
    {defaults && <TunnelDialog open={open} title="Create L2TPv3 tunnel" disabled={cannotCreate} close={() => setOpen(false)} create={create}>
      {error && <Alert severity="error">{error}</Alert>}
      <TextField select label="Security mode" value={mode} onChange={e => changeMode(e.target.value)} disabled={disabled}>
        <MenuItem value="pure">Direct L2TP (unencrypted)</MenuItem><MenuItem value="wireguard">L2TP over WireGuard</MenuItem>
      </TextField>
      {mode === "wireguard" ? <>
        <WireGuardUnderlayField data={data} nodeName={nodeName} disabled={disabled} value={underlayId} onChange={selectUnderlay} />
        <p className="muted">Outer IP addresses are assigned automatically on the selected WireGuard tunnel.</p>
        {peerIndices.map(i => <input key={i} type="hidden" name={`node_id_peer${i + 1}`} value={peers[i]} />)}
      </> : peerIndices.map(i => <Stack key={i} spacing={2}>
        <TunnelPeerField nodes={data.nodes} nodeName={nodeName} index={i + 1} disabled={disabled} value={peers[i]} onChange={value => updatePeer(i, value)} />
        <TextField required name={`endpoint_peer${i + 1}`} label={`Peer ${i + 1} IP address`} disabled={disabled} value={endpoints[i]} onChange={e => updateEndpoint(i, e.target.value)} />
      </Stack>)}
      <TextField required type="number" name="mtu" label="MTU" defaultValue={1500} slotProps={{ htmlInput: { min: 576, max: 65477, step: 1 } }} disabled={disabled} />
      {mode === "pure" && <FormControlLabel control={<Checkbox required name="accept_unencrypted" disabled={disabled} />} label="I understand direct L2TP is unencrypted and unauthenticated" />}
      <GeneratedTunnelSettings>
        {peerIndices.map(i => <Stack key={i} spacing={2}>
          <TextField required type="number" name={`udp_port_peer${i + 1}`} label={`Peer ${i + 1} UDP port`} defaultValue={defaults.ports[i]} slotProps={{ htmlInput: { min: 1, max: 65535, step: 1 } }} disabled={disabled} />
          <TextField required type="number" name={`session_id_peer${i + 1}`} label={`Peer ${i + 1} session ID`} defaultValue={defaults.sessions[i]} slotProps={{ htmlInput: { min: 1, max: 4294967295, step: 1 } }} disabled={disabled} />
          <TextField required name={`cookie_peer${i + 1}`} label={`Peer ${i + 1} cookie (16 lowercase hex digits)`} defaultValue={defaults.cookies[i]} slotProps={{ htmlInput: { pattern: "[0-9a-f]{16}", maxLength: 16 } }} disabled={disabled} />
        </Stack>)}
      </GeneratedTunnelSettings>
    </TunnelDialog>}
  </section>;
}

export function L2tpV2Tunnels({ data, disabled, confirmed, nodeName, ...filters }: {
  data: Inventory; disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  nodeName: (id: number) => string;
} & TunnelFilters) {
  const { rows, pagination, sortHeader } = useTunnelPage(data.l2tp_v2_tunnels, filters, nodeName);
  const { mode, changeMode, underlayId, selectUnderlay, peers, updatePeer, endpoints, updateEndpoint } = useL2tpUnderlay(data);
  const [defaults, setDefaults] = useState<{ ports: number[]; secret: string }>();
  const [open, setOpen] = useState(false);
  const cannotCreate = disabled || data.nodes.length < 2;
  const [error, setError] = useState("");

  function add() {
    changeMode("pure");
    setError("");
    setDefaults({ ports: randomPorts(data), secret: randomHex(32) });
    setOpen(true);
  }
  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    const number = (name: string) => Number(f.get(name));
    try {
      const peer1 = number("node_id_peer1"), peer2 = number("node_id_peer2");
      if (peer1 === peer2 || !data.nodes.some(n => n.id === peer1) || !data.nodes.some(n => n.id === peer2)) throw new Error("Select two different existing nodes.");
      const secret = String(f.get("secret") || "");
      if (!/^[a-f0-9]{32,128}$/.test(secret)) throw new Error("CHAP secret must contain 32–128 lowercase hexadecimal characters.");
      const wireguard = mode === "wireguard" ? number("wireguard_tunnel_id") : null;
      if (wireguard !== null && !data.tunnels.some(t => t.id === wireguard && ((t.node_id_peer1 === peer1 && t.node_id_peer2 === peer2) || (t.node_id_peer1 === peer2 && t.node_id_peer2 === peer1)))) throw new Error("Select a WireGuard tunnel connecting the selected nodes.");
      const mtu = number("mtu");
      if (!Number.isSafeInteger(mtu) || mtu < 1280 || mtu > (wireguard === null ? 1500 : 65000)) throw new Error("Invalid PPP MTU for the selected underlay.");
      if (wireguard === null && f.get("accept_unencrypted") !== "on") throw new Error("Acknowledge the risks of direct L2TPv2.");
      const payload = { action: "create_l2tp_v2_tunnel", node_id_peer1: peer1, node_id_peer2: peer2,
        endpoint_peer1: String(f.get("endpoint_peer1") || "").trim(), endpoint_peer2: String(f.get("endpoint_peer2") || "").trim(),
        udp_port_peer1: number("udp_port_peer1"), udp_port_peer2: number("udp_port_peer2"),
        address_peer1: String(f.get("address_peer1") || "").trim(), address_peer2: String(f.get("address_peer2") || "").trim(), secret, mtu, wireguard_tunnel_id: wireguard };
      setOpen(false);
      confirmed(payload, "Create L2TPv2/PPP tunnel", wireguard === null ? "L2TPv2 and PPP CHAP do not encrypt traffic. Create this tunnel?" : "Create L2TPv2/PPP over the selected WireGuard tunnel?");
    } catch (e) { setError(e instanceof Error ? e.message : "Invalid tunnel settings."); }
  }
  return <section aria-labelledby="l2tp-v2-title">
    <h3 id="l2tp-v2-title">L2TPv2 / PPP</h3>
    <Alert severity="warning">Direct L2TPv2 is unencrypted. CHAP authenticates peers but does not protect traffic. Use only on trusted networks.</Alert>
    <TableContainer><Table><TableHead><TableRow>{sortHeader("id", "ID")}{sortHeader("peer1", "Peers and endpoints")}<TableCell>PPP addresses</TableCell><TableCell>Security</TableCell>{sortHeader("mtu", "MTU")}<TableCell>Actions</TableCell></TableRow></TableHead><TableBody>
      {rows.map(t => <TableRow key={t.id}><TableCell>#{t.id}</TableCell><TableCell>{nodeName(t.node_id_peer1)}: {t.endpoint_peer1}:{t.udp_port_peer1}<br />{nodeName(t.node_id_peer2)}: {t.endpoint_peer2}:{t.udp_port_peer2}</TableCell><TableCell>{t.address_peer1} / {t.address_peer2}</TableCell><TableCell>{t.wireguard_tunnel_id == null ? "Direct (unencrypted)" : `WireGuard #${t.wireguard_tunnel_id}`}</TableCell><TableCell>{t.mtu}</TableCell><TableCell><Button disabled={disabled} onClick={() => confirmed({ action: "delete_l2tp_v2_tunnel", id: t.id }, `Delete L2TPv2 tunnel #${t.id}`, "This removes the PPP tunnel from both peers.")}>Delete…</Button></TableCell></TableRow>)}
    </TableBody></Table></TableContainer>
    {!rows.length && <p className="empty">{filters.meshFilter !== undefined ? "No L2TPv2 tunnels match the filters." : filters.nodeFilter === undefined ? "No L2TPv2 tunnels recorded." : "No L2TPv2 tunnels for this node."}</p>}
    {pagination}
    <Button variant="outlined" disabled={cannotCreate} onClick={add}>Add L2TPv2 tunnel</Button>
    {defaults && <TunnelDialog open={open} title="Create L2TPv2 tunnel" disabled={cannotCreate} close={() => setOpen(false)} create={create}>
      {error && <Alert severity="error">{error}</Alert>}
      <TextField select label="L2TPv2 security mode" value={mode} onChange={e => changeMode(e.target.value)} disabled={disabled}>
        <MenuItem value="pure">Direct L2TPv2 (unencrypted)</MenuItem><MenuItem value="wireguard">L2TPv2 over WireGuard</MenuItem>
      </TextField>
      {mode === "wireguard" && <>
        <WireGuardUnderlayField data={data} nodeName={nodeName} disabled={disabled} value={underlayId} onChange={selectUnderlay} />
        <p className="muted">Outer IPv4 addresses are assigned automatically on the selected WireGuard tunnel. Large PPP MTUs require fragmentation over WireGuard.</p>
        {peerIndices.map(i => <input key={i} type="hidden" name={`node_id_peer${i + 1}`} value={peers[i]} />)}
      </>}
      {mode === "pure" && peerIndices.map(i => <Stack key={i} spacing={2}>
        <TunnelPeerField nodes={data.nodes} nodeName={nodeName} index={i + 1} disabled={disabled} value={peers[i]} onChange={value => updatePeer(i, value)} />
        <TextField required name={`endpoint_peer${i + 1}`} label={`Peer ${i + 1} outer IPv4 address`} disabled={disabled} value={endpoints[i]} onChange={e => updateEndpoint(i, e.target.value)} />
      </Stack>)}
      <TextField required type="number" name="mtu" label="PPP MTU" defaultValue={1400} slotProps={{ htmlInput: { min: 1280, max: mode === "wireguard" ? 65000 : 1500, step: 1 } }} disabled={disabled} />
      {mode === "pure" && <FormControlLabel control={<Checkbox required name="accept_unencrypted" disabled={disabled} />} label="I understand this tunnel is unencrypted" />}
      <GeneratedTunnelSettings>
        {peerIndices.map(i => <Stack key={i} spacing={2}>
          <TextField required type="number" name={`udp_port_peer${i + 1}`} label={`Peer ${i + 1} UDP port`} defaultValue={defaults.ports[i]} slotProps={{ htmlInput: { min: 1, max: 65535, step: 1 } }} disabled={disabled} />
          <TextField name={`address_peer${i + 1}`} label={`Peer ${i + 1} PPP IPv4 address`} helperText="Leave both blank to assign automatically from 169.254.0.0/16." disabled={disabled} />
        </Stack>)}
        <TextField required type="password" name="secret" label="CHAP secret (32–128 lowercase hex digits)" defaultValue={defaults.secret} slotProps={{ htmlInput: { pattern: "[0-9a-f]{32,128}", minLength: 32, maxLength: 128, autoComplete: "new-password" } }} disabled={disabled} />
      </GeneratedTunnelSettings>
    </TunnelDialog>}
  </section>;
}

function openvpnTcpAddress(address: string, allowHostname: boolean) {
  const ipv6 = address.startsWith("[") && address.endsWith("]") ? address.slice(1, -1) : address;
  if (ipv6.includes(":")) {
    if (!/^[0-9a-f:.]+$/i.test(ipv6)) return;
    try {
      return new URL(`http://[${ipv6}]/`).hostname;
    } catch {
      return;
    }
  }
  if (/^(?:[0-9]+\.){3}[0-9]+$/.test(address)) {
    if (address.split(".").every(octet => /^(?:0|[1-9][0-9]{0,2})$/.test(octet) && Number(octet) <= 255)) return address;
    return;
  }
  if (!allowHostname) return;
  const hostname = address.endsWith(".") ? address.slice(0, -1) : address;
  if (hostname.length <= 253 && /[a-z]/i.test(hostname) && hostname.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) return address;
}

const openvpnPortInput = { min: 1, max: 65535, step: 1 };

export function OpenvpnTunnels({ data, disabled, confirmed, nodeName, ...filters }: {
  data: Inventory; disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  nodeName: (id: number) => string;
} & TunnelFilters) {
  const [open, setOpen] = useState(false);
  const [automatic, setAutomatic] = useState(true);
  const [addresses, setAddresses] = useState<[string, string]>();
  const [error, setError] = useState("");
  const [listenerId, setListenerId] = useState("");
  const [bindAddress, setBindAddress] = useState("");
  const [bindPortOverride, setBindPortOverride] = useState<string>();
  const [remotePortOverride, setRemotePortOverride] = useState<string>();
  const reported = new Map(data.nodes.flatMap(node => {
    const capability = node.features?.openvpn;
    return capability?.role === "client" ? [[node.id, capability.fingerprint] as const] : [];
  }));
  const nodes = data.nodes.filter(node => reported.has(node.id));
  const tunnels = data.openvpn_tunnels ?? [];
  const { rows, pagination, sortHeader } = useTunnelPage(tunnels, filters, nodeName);
  const listenerPorts = nodes.find(node => String(node.id) === listenerId)?.openvpn_listener_ports;
  const bind = openvpnTcpAddress(bindAddress.trim() || "0.0.0.0", false);
  const offers = bind && listenerPorts?.[bind.startsWith("[") ? "ipv6" : "ipv4"];
  const suggestedPort = !automatic && offers ? offers.find(port => !listenerPorts?.unavailable?.includes(port) && !tunnels.some(tunnel => {
    const listenerBind = tunnel.listener_bind;
    return listenerBind !== null && String(tunnel.listener_node_id) === listenerId && Number(listenerBind.slice(listenerBind.lastIndexOf(":") + 1)) === port;
  })) : undefined;
  const bindPort = bindPortOverride ?? (suggestedPort === undefined ? "" : String(suggestedPort));
  function selectListener(id: string) {
    setListenerId(id);
    setBindPortOverride(undefined);
    setError("");
  }
  const linkAddressFields = [
    ["listener_address", "Listener link address (/31)", addresses?.[0]],
    ["dialer_address", "Dialer link address (/31)", addresses?.[1]],
  ] as const;
  function changeMode(automatic: boolean) {
    setAutomatic(automatic);
    setError("");
    if (!automatic) {
      setListenerId("");
      setBindAddress("");
      setBindPortOverride(undefined);
      setRemotePortOverride(undefined);
      setAddresses(openvpnAddressPair(data));
    }
  }
  function add() {
    changeMode(true);
    setOpen(true);
  }
  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const listener_node_id = Number(form.get(automatic ? "node_id_peer1" : "listener_node_id"));
    const dialer_node_id = Number(form.get(automatic ? "node_id_peer2" : "dialer_node_id"));
    const listener_fingerprint = reported.get(listener_node_id);
    const dialer_fingerprint = reported.get(dialer_node_id);
    if (!listener_fingerprint || !dialer_fingerprint || listener_node_id === dialer_node_id || listener_fingerprint === dialer_fingerprint) {
      setError("Choose two different nodes that reported distinct OpenVPN certificates.");
      return;
    }
    const mtu = Number(form.get("mtu"));
    if (!validOpenvpnMtu(mtu)) {
      setError(openvpnMtuError);
      return;
    }
    if (automatic) {
      const force_duplicate = form.get("force_duplicate") === "on";
      setOpen(false);
      confirmed({ action: "create_auto_openvpn_tunnel", node_id_peer1: listener_node_id, node_id_peer2: dialer_node_id,
        ipv6: form.get("endpoint_family") === "ipv6", mtu, force_duplicate },
      "Create automatic OpenVPN tunnel", force_duplicate
        ? "Create a separate link with automatic listener selection and failover?"
        : "Reuse a matching shareable link if available, or create one with automatic listener selection and failover?");
      return;
    }
    const bind = openvpnTcpAddress(String(form.get("bind_address") ?? "").trim(), false);
    const remote = openvpnTcpAddress(String(form.get("remote_host") ?? "").trim(), true);
    const listenerPort = Number(form.get("bind_port"));
    const remotePort = Number(form.get("remote_port"));
    if (!bind || !remote) {
      setError("Enter a literal IP for the listener and a hostname or IP for the remote.");
      return;
    }
    if (!openvpnTcpAddress(remote, false) && !(data.server_features?.openvpn_dns && nodes.find(n => n.id === dialer_node_id)?.features?.openvpn_dns)) {
      setError("The controller or dialer does not support DNS hostnames. Use an IP address or upgrade it.");
      return;
    }
    if (![listenerPort, remotePort].every(port => Number.isInteger(port) && port >= openvpnPortInput.min && port <= openvpnPortInput.max)) {
      setError("Enter listener and remote TCP ports from 1 to 65535.");
      return;
    }
    setOpen(false);
    confirmed({ action: "create_openvpn_tunnel", listener_node_id, dialer_node_id, link: {
      listener_bind: `${bind}:${listenerPort}`, endpoint: `${remote}:${remotePort}`,
      listener_address: String(form.get("listener_address")).trim(),
      dialer_address: String(form.get("dialer_address")).trim(),
      listener_fingerprint, dialer_fingerprint,
      device: form.get("device"), mtu,
    } }, "Create OpenVPN link", "The dialer connects directly to the listener over TCP. This link pins the fingerprints reported by the two enrolled clients.");
  }
  return <Stack spacing={2}>
    <div>
      <TableContainer><Table aria-label="OpenVPN tunnels"><TableHead><TableRow>
        {sortHeader("id", "Tunnel")}
        {sortHeader("peer1", "Listener")}{sortHeader("peer2", "Dialer")}
        <TableCell scope="col">TCP endpoint</TableCell><TableCell scope="col">Link addresses</TableCell>
        {sortHeader("mtu", "Device / MTU")}
        <TableCell scope="col">Actions</TableCell>
      </TableRow></TableHead><TableBody>
        {rows.map(t => {
          const currentListener = reported.get(t.listener_node_id);
          const currentDialer = reported.get(t.dialer_node_id);
          const changes = [
            [t.listener_node_id, t.listener_fingerprint, currentListener],
            [t.dialer_node_id, t.dialer_fingerprint, currentDialer],
          ] as const;
          const changed = changes.filter(([, pinned, current]) => pinned !== null && current !== undefined && current !== pinned);
          const family = t.endpoint_ipv6 === undefined ? "" : t.endpoint_ipv6 ? "IPv6 " : "IPv4 ";
          const removalWarning = t.mesh_managed ? "Remove the manual request for this link? The mesh will continue to manage it."
            : t.listener_bind === null ? "Cancel this request for an automatic OpenVPN tunnel?"
            : "Both clients will remove the link when they receive the updated topology.";
          return <TableRow key={t.id}>
            <TableCell component="th" scope="row">#{t.id}
              {t.mesh_managed && <><br /><Chip size="small" variant="outlined" label="Mesh-managed" /></>}
              {t.manual_auto && <><br /><Chip size="small" variant="outlined" label="Manual request" /></>}
            </TableCell>
            {t.listener_bind === null ? <TableCell colSpan={2}>
              {nodeName(t.listener_node_id)} ↔ {nodeName(t.dialer_node_id)}<br />Listener not assigned
            </TableCell> : <>
              <TableCell>{nodeName(t.listener_node_id)}<br />{t.listener_bind}</TableCell>
              <TableCell>{nodeName(t.dialer_node_id)}</TableCell>
            </>}
            <TableCell>{t.pending_endpoint ? `Waiting for a reachable ${family}endpoint` : t.endpoint}</TableCell>
            <TableCell>{t.listener_address} ↔ {t.dialer_address}</TableCell><TableCell>{t.device.toUpperCase()} / {t.mtu}</TableCell>
            <TableCell>
              {changed.length > 0 && <Alert severity="warning">
                OpenVPN certificate changed. The link still uses its saved pins.
                {changed.map(([id, pinned, current]) => <div key={id} style={{ overflowWrap: "anywhere" }}>
                  {nodeName(id)}: <code>{pinned}</code> → <code>{current}</code>
                </div>)}
              </Alert>}
              {changed.length > 0 && <Button disabled={disabled || !currentListener || !currentDialer || currentListener === currentDialer}
                onClick={() => confirmed({ action: "update_openvpn_pins", id: t.id, fingerprints: [currentListener, currentDialer] },
                  `Update OpenVPN certificate pins for tunnel #${t.id}`, "Verify the new fingerprints with the clients before trusting them. Applying the new pins may briefly interrupt traffic.")}>
                Update certificate pins…
              </Button>}
              {(!t.mesh_managed || t.manual_auto) && <Button disabled={disabled} color="error"
                aria-label={`Delete OpenVPN tunnel #${t.id}`} onClick={() => confirmed({ action: "delete_openvpn_tunnel", id: t.id },
                  `Delete OpenVPN tunnel #${t.id}`, removalWarning)}>Delete</Button>}
            </TableCell>
          </TableRow>;
        })}
      </TableBody></Table></TableContainer>
      {!rows.length && <p className="empty">{filters.meshFilter !== undefined ? "No OpenVPN tunnels match the filters." : filters.nodeFilter === undefined ? "No OpenVPN tunnels recorded." : "No OpenVPN tunnels for this node."}</p>}
      {pagination}
    </div>
    {nodes.length < 2 && <p className="muted">At least two enrolled nodes must report an OpenVPN certificate fingerprint.</p>}
    <div><Button variant="outlined" disabled={disabled || nodes.length < 2} onClick={add}>Add OpenVPN tunnel</Button></div>
    <TunnelDialog open={open} title="Create OpenVPN tunnel" disabled={disabled} close={() => setOpen(false)} create={create}>
      {error && <Alert severity="error">{error}</Alert>}
      <TextField select label="Connection mode" value={automatic ? "automatic" : "fixed"} disabled={disabled}
        onChange={e => changeMode(e.target.value === "automatic")}>
        <MenuItem value="automatic">Automatic (with failover)</MenuItem>
        <MenuItem value="fixed">Advanced: fixed listener and endpoint</MenuItem>
      </TextField>
      {automatic ? <>
        {peerIndices.map(i => <TunnelPeerField key={i} nodes={nodes} nodeName={nodeName} index={i + 1} disabled={disabled} />)}
        <TextField select name="endpoint_family" label="Endpoint IP family" defaultValue="ipv4" disabled={disabled}>
          <MenuItem value="ipv4">IPv4</MenuItem><MenuItem value="ipv6">IPv6</MenuItem>
        </TextField>
        <FormControlLabel control={<Checkbox name="force_duplicate" disabled={disabled} />}
          label="Force a separate tunnel" />
        <p className="muted">Matching shareable links are reused by default. The controller selects the listener and updates the link as reachability changes.</p>
      </> : <>
        {!addresses && <Alert severity="warning">No unused default /31 is available. Enter link addresses manually.</Alert>}
        <p className="muted">Certificate fingerprints come from the enrolled clients. No manual entry is needed.</p>
        <TextField select required name="listener_node_id" label="Listener" value={listenerId} onChange={e => selectListener(e.target.value)} disabled={disabled}>
          {nodes.map(node => <MenuItem key={node.id} value={String(node.id)}>{nodeName(node.id)}</MenuItem>)}
        </TextField>
        <TextField select required name="dialer_node_id" label="Dialer" defaultValue="" disabled={disabled}>
          {nodes.map(node => <MenuItem key={node.id} value={node.id}>{nodeName(node.id)}</MenuItem>)}
        </TextField>
        <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
          <TextField fullWidth required name="bind_address" label="Listener bind IP address" placeholder="0.0.0.0"
            value={bindAddress} onChange={e => setBindAddress(e.target.value)} disabled={disabled} />
          <TextField required type="number" name="bind_port" label="Listener TCP port" value={bindPort}
            onChange={e => setBindPortOverride(e.target.value)} slotProps={{ htmlInput: openvpnPortInput }} disabled={disabled} />
        </Stack>
        <p className="muted">{suggestedPort === undefined && listenerId ? "No unused TCP port was reported for this address family. Enter one manually. " : ""}The listener enforces its configured port range locally.</p>
        <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
          <TextField fullWidth required name="remote_host" label="Remote hostname or IP" placeholder="vpn.example.com" disabled={disabled} />
          <TextField required type="number" name="remote_port" label="Remote TCP port" value={remotePortOverride ?? bindPort}
            onChange={e => setRemotePortOverride(e.target.value)} slotProps={{ htmlInput: openvpnPortInput }} disabled={disabled} />
        </Stack>
        {linkAddressFields.map(([name, label, defaultValue]) => <TextField key={name} required name={name} label={label} defaultValue={defaultValue} disabled={disabled} />)}
        <TextField select name="device" label="Device type" defaultValue="tun" disabled={disabled}>
          <MenuItem value="tun">TUN (routed IP)</MenuItem><MenuItem value="tap">TAP (Ethernet)</MenuItem>
        </TextField>
      </>}
      <TextField required type="number" name="mtu" label="MTU" defaultValue={openvpnMtu.initial} disabled={disabled}
        slotProps={{ htmlInput: { min: openvpnMtu.min, max: openvpnMtu.max, step: 1 } }} />
    </TunnelDialog>
  </Stack>;
}
