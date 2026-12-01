import { useEffect, useId, useState, type FormEvent, type ReactNode } from "react";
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
} from "@mui/material";
import type { Inventory } from "../api/inventory";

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

function randomPppPair() {
  const [subnet, block, host] = crypto.getRandomValues(new Uint8Array(3));
  const base = host & 0xfc;
  return [`10.${subnet}.${block}.${base + 1}`, `10.${subnet}.${block}.${base + 2}`];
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
    setEndpoints(tunnel ? [tunnel.address_peer1 ?? "", tunnel.address_peer2 ?? ""] : ["", ""]);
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
}) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const [now, setNow] = useState(Date.now);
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
                <TableCell scope="col">Tunnel</TableCell>
                <TableCell scope="col">Peers</TableCell>
                <TableCell scope="col">Advertised endpoints</TableCell>
                <TableCell scope="col">Live WireGuard (by reporting node)</TableCell>
                <TableCell scope="col">MTU</TableCell>
                <TableCell scope="col">Refresh mode</TableCell>
                <TableCell scope="col">Intents / actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {tunnels.map((t) => (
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
                    </div>
                    <div>
                      {nodeName(t.node_id_peer2)}:{" "}
                      {t.endpoint_peer2 || "Not available"}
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
        {!tunnels.length && <p className="empty">No tunnels recorded.</p>}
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

export function L2tpTunnels({ data, disabled, confirmed, nodeName }: {
  data: Inventory; disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  nodeName: (id: number) => string;
}) {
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
      if (!endpoint1 || !endpoint2 || endpoint1.length > 45 || endpoint2.length > 45) throw new Error("Enter both IP endpoints (up to 45 characters). ");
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
    <TableContainer><Table><TableHead><TableRow><TableCell>ID</TableCell><TableCell>Peers and endpoints</TableCell><TableCell>Security</TableCell><TableCell>MTU</TableCell><TableCell>Actions</TableCell></TableRow></TableHead><TableBody>
      {data.l2tp_tunnels.map(t => <TableRow key={t.id}><TableCell>#{t.id}</TableCell><TableCell>{nodeName(t.node_id_peer1)}: {t.endpoint_peer1}:{t.udp_port_peer1}<br />{nodeName(t.node_id_peer2)}: {t.endpoint_peer2}:{t.udp_port_peer2}</TableCell><TableCell>{t.security_mode === "pure" ? "Direct (unencrypted)" : `WireGuard #${t.wireguard_tunnel_id}`}</TableCell><TableCell>{t.mtu}</TableCell><TableCell><Button disabled={disabled} onClick={() => confirmed({ action: "delete_l2tp_tunnel", id: t.id }, `Delete L2TP tunnel #${t.id}`, "This removes the L2TP tunnel from both peers.")}>Delete…</Button></TableCell></TableRow>)}
    </TableBody></Table></TableContainer>
    {!data.l2tp_tunnels.length && <p className="empty">No L2TP tunnels recorded.</p>}
    <Button variant="outlined" disabled={cannotCreate} onClick={add}>Add L2TPv3 tunnel</Button>
    {defaults && <TunnelDialog open={open} title="Create L2TPv3 tunnel" disabled={cannotCreate} close={() => setOpen(false)} create={create}>
      {error && <Alert severity="error">{error}</Alert>}
      <TextField select label="Security mode" value={mode} onChange={e => changeMode(e.target.value)} disabled={disabled}>
        <MenuItem value="pure">Direct L2TP (unencrypted)</MenuItem><MenuItem value="wireguard">L2TP over WireGuard</MenuItem>
      </TextField>
      {mode === "wireguard" && <WireGuardUnderlayField data={data} nodeName={nodeName} disabled={disabled} value={underlayId} onChange={selectUnderlay} />}
      {peerIndices.map(i => <Stack key={i} spacing={2}>
        <TunnelPeerField nodes={data.nodes} nodeName={nodeName} index={i + 1} disabled={disabled} value={peers[i]} onChange={value => updatePeer(i, value)} />
        <TextField required name={`endpoint_peer${i + 1}`} label={`Peer ${i + 1} IP address`} disabled={disabled} value={endpoints[i]} onChange={e => updateEndpoint(i, e.target.value)} />
        <TextField required type="number" name={`udp_port_peer${i + 1}`} label={`Peer ${i + 1} UDP port`} defaultValue={defaults.ports[i]} slotProps={{ htmlInput: { min: 1, max: 65535, step: 1 } }} disabled={disabled} />
        <TextField required type="number" name={`session_id_peer${i + 1}`} label={`Peer ${i + 1} session ID`} defaultValue={defaults.sessions[i]} slotProps={{ htmlInput: { min: 1, max: 4294967295, step: 1 } }} disabled={disabled} />
        <TextField required name={`cookie_peer${i + 1}`} label={`Peer ${i + 1} cookie (16 lowercase hex digits)`} defaultValue={defaults.cookies[i]} slotProps={{ htmlInput: { pattern: "[0-9a-f]{16}", maxLength: 16 } }} disabled={disabled} />
      </Stack>)}
      <TextField required type="number" name="mtu" label="MTU" defaultValue={1500} slotProps={{ htmlInput: { min: 576, max: 65477, step: 1 } }} disabled={disabled} />
      {mode === "pure" && <FormControlLabel control={<Checkbox required name="accept_unencrypted" disabled={disabled} />} label="I understand direct L2TP is unencrypted and unauthenticated" />}
    </TunnelDialog>}
  </section>;
}

export function L2tpV2Tunnels({ data, disabled, confirmed, nodeName }: {
  data: Inventory; disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  nodeName: (id: number) => string;
}) {
  const { mode, changeMode, underlayId, selectUnderlay, peers, updatePeer, endpoints, updateEndpoint } = useL2tpUnderlay(data);
  const [defaults, setDefaults] = useState<{ ports: number[]; addresses: string[]; secret: string }>();
  const [open, setOpen] = useState(false);
  const cannotCreate = disabled || data.nodes.length < 2;
  const [error, setError] = useState("");

  function add() {
    changeMode("pure");
    setError("");
    setDefaults({ ports: randomPorts(data), addresses: randomPppPair(), secret: randomHex(32) });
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
    <TableContainer><Table><TableHead><TableRow><TableCell>ID</TableCell><TableCell>Peers and endpoints</TableCell><TableCell>PPP addresses</TableCell><TableCell>Security</TableCell><TableCell>MTU</TableCell><TableCell>Actions</TableCell></TableRow></TableHead><TableBody>
      {data.l2tp_v2_tunnels.map(t => <TableRow key={t.id}><TableCell>#{t.id}</TableCell><TableCell>{nodeName(t.node_id_peer1)}: {t.endpoint_peer1}:{t.udp_port_peer1}<br />{nodeName(t.node_id_peer2)}: {t.endpoint_peer2}:{t.udp_port_peer2}</TableCell><TableCell>{t.address_peer1} / {t.address_peer2}</TableCell><TableCell>{t.wireguard_tunnel_id == null ? "Direct (unencrypted)" : `WireGuard #${t.wireguard_tunnel_id}`}</TableCell><TableCell>{t.mtu}</TableCell><TableCell><Button disabled={disabled} onClick={() => confirmed({ action: "delete_l2tp_v2_tunnel", id: t.id }, `Delete L2TPv2 tunnel #${t.id}`, "This removes the PPP tunnel from both peers.")}>Delete…</Button></TableCell></TableRow>)}
    </TableBody></Table></TableContainer>
    {!data.l2tp_v2_tunnels.length && <p className="empty">No L2TPv2 tunnels recorded.</p>}
    <Button variant="outlined" disabled={cannotCreate} onClick={add}>Add L2TPv2 tunnel</Button>
    {defaults && <TunnelDialog open={open} title="Create L2TPv2 tunnel" disabled={cannotCreate} close={() => setOpen(false)} create={create}>
      {error && <Alert severity="error">{error}</Alert>}
      <TextField select label="L2TPv2 security mode" value={mode} onChange={e => changeMode(e.target.value)} disabled={disabled}>
        <MenuItem value="pure">Direct L2TPv2 (unencrypted)</MenuItem><MenuItem value="wireguard">L2TPv2 over WireGuard</MenuItem>
      </TextField>
      {mode === "wireguard" && <>
        <WireGuardUnderlayField data={data} nodeName={nodeName} disabled={disabled} value={underlayId} onChange={selectUnderlay} />
        <Alert severity="info">Use dedicated IPv4 host addresses on the selected WireGuard tunnel as the outer endpoints. Large PPP MTUs require fragmentation over WireGuard.</Alert>
      </>}
      {peerIndices.map(i => <Stack key={i} spacing={2}>
        <TunnelPeerField nodes={data.nodes} nodeName={nodeName} index={i + 1} disabled={disabled} value={peers[i]} onChange={value => updatePeer(i, value)} />
        <TextField required name={`endpoint_peer${i + 1}`} label={`Peer ${i + 1} outer IPv4 address`} disabled={disabled} value={endpoints[i]} onChange={e => updateEndpoint(i, e.target.value)} />
        <TextField required type="number" name={`udp_port_peer${i + 1}`} label={`Peer ${i + 1} UDP port`} defaultValue={defaults.ports[i]} slotProps={{ htmlInput: { min: 1, max: 65535, step: 1 } }} disabled={disabled} />
        <TextField required name={`address_peer${i + 1}`} label={`Peer ${i + 1} PPP IPv4 address`} defaultValue={defaults.addresses[i]} disabled={disabled} />
      </Stack>)}
      <TextField required type="password" name="secret" label="CHAP secret (32–128 lowercase hex digits)" defaultValue={defaults.secret} slotProps={{ htmlInput: { pattern: "[0-9a-f]{32,128}", minLength: 32, maxLength: 128, autoComplete: "new-password" } }} disabled={disabled} />
      <TextField required type="number" name="mtu" label="PPP MTU" defaultValue={1400} slotProps={{ htmlInput: { min: 1280, max: mode === "wireguard" ? 65000 : 1500, step: 1 } }} disabled={disabled} />
      {mode === "pure" && <FormControlLabel control={<Checkbox required name="accept_unencrypted" disabled={disabled} />} label="I understand this tunnel is unencrypted" />}
    </TunnelDialog>}
  </section>;
}
