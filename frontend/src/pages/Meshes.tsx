import { useState, type FormEvent, type ReactNode } from "react";
import {
  Button,
  Switch,
  FormControlLabel,
  Paper,
  Table,
  TableContainer,
  TableHead,
  TableBody,
  TableRow,
  TableCell,
  TextField,
  Box,
  Alert,
  Chip,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Tab,
  Tabs,
} from "@mui/material";
import { ActionMenu } from "../components/Controls";
import { NumberField } from "../components/NumberField";
import { integer, meshTypeLabel, type Inventory, type MeshTopology } from "../api/inventory";
import { openvpnMtu, openvpnMtuError, validOpenvpnMtu } from "../api/openvpn";

type Mesh = Inventory["meshes"][number];
type MeshChanges = Partial<Pick<Mesh, "name" | "auto_wireguard" | "wireguard_family" | "mtu" | "dedicated_wireguard" |
  "fec" | "faketcp" | "auto_l2tp_v2" | "auto_l2tp_v3" | "auto_l2tp_v2_mtu" | "auto_l2tp_v3_mtu" |
  "auto_openvpn" | "openvpn_family" | "openvpn_mtu">>;

const meshProtocols = { wireguard: "WireGuard", l2tp: "L2TP", openvpn: "OpenVPN" };
type MeshProtocol = keyof typeof meshProtocols;

const wireguardMtu = { min: 1280, max: 9000, initial: 1420 };
const l2tpSettings = [
  { version: 2, flag: "auto_l2tp_v2", mtu: "auto_l2tp_v2_mtu", min: 1280, max: 65000 },
  { version: 3, flag: "auto_l2tp_v3", mtu: "auto_l2tp_v3_mtu", min: 576, max: 65477 },
] as const;

const openvpnFamilyLabels = { ipv4: "IPv4 only", ipv6: "IPv6 only", both: "IPv4 + IPv6" };

function AutoWireguard({ disabled, auto, setAuto, mesh, children }: {
  disabled: boolean; auto: boolean; setAuto: (auto: boolean) => void; mesh?: Mesh; children?: ReactNode;
}) {
  const settingsDisabled = disabled || !auto;
  return <>
    <FormControlLabel control={<Switch name="auto" checked={auto} onChange={e => setAuto(e.target.checked)} disabled={disabled} />}
      label="Auto WireGuard" />
    <Box sx={{ ml: 3, mt: 1, display: "flex", alignItems: "flex-start", flexDirection: "column", gap: 1 }}>
      <TextField select label="Endpoint family" name="wireguard_family" size="small"
        defaultValue={mesh?.wireguard_family ?? "both"} disabled={settingsDisabled}
        slotProps={{ select: { native: true }, inputLabel: { shrink: true } }}>
        <option value="ipv4">IPv4 only</option>
        <option value="ipv6">IPv6 only</option>
        <option value="both">IPv4 + IPv6</option>
      </TextField>
      <FormControlLabel control={<Switch name="dedicated_wireguard" defaultChecked={mesh?.dedicated_wireguard} disabled={settingsDisabled} />}
        label="Use dedicated WireGuard tunnels (do not share)" />
      <FormControlLabel control={<Switch name="fec" defaultChecked={mesh?.fec} disabled={settingsDisabled} />}
        label="Enable FEC for WireGuard only" />
      <small className="muted">Other protocols use their own FEC settings.</small>
      <FormControlLabel control={<Switch name="faketcp" defaultChecked={mesh?.faketcp} disabled={settingsDisabled} />}
        label="Enable FakeTCP for WireGuard only" />
      <small className="muted">Linux clients require raw socket privileges and nftables.</small>
      <NumberField size="small" label={mesh ? "WireGuard MTU" : "MTU"} name="mtu"
        min={wireguardMtu.min} max={wireguardMtu.max} defaultValue={mesh?.auto_wireguard ? mesh.mtu : wireguardMtu.initial}
        disabled={settingsDisabled} required={auto} />
      {children}
    </Box>
  </>;
}

function AutoL2tp({ settings, disabled, auto, mesh }: {
  settings: typeof l2tpSettings[number]; disabled: boolean; auto: boolean; mesh?: Mesh;
}) {
  const { flag, mtu, version, min, max } = settings;
  const [enabled, setEnabled] = useState(!!mesh?.[flag]);
  return <>
    <FormControlLabel control={<Switch name={flag} checked={auto && enabled} onChange={e => setEnabled(e.target.checked)} disabled={disabled || !auto} />}
      label={`Auto L2TPv${version} via WireGuard`} />
    {enabled && (auto || mesh) && <div hidden={!auto}>
      <NumberField size="small" name={mtu} label={`L2TPv${version} MTU (optional)`}
        min={min} max={max} defaultValue={mesh?.[mtu]} disabled={disabled || !auto} />
    </div>}
  </>;
}

function AutoL2tpSettings({ disabled, auto, mesh }: { disabled: boolean; auto: boolean; mesh?: Mesh }) {
  return <>
    {mesh && (!auto ? <small className="muted">Enable Auto WireGuard to configure automatic L2TP tunnels.</small>
      : <small className="muted">Leave an MTU blank to calculate it automatically.</small>)}
    {l2tpSettings.map(settings => <AutoL2tp key={settings.flag} settings={settings} disabled={disabled} auto={auto} mesh={mesh} />)}
  </>;
}

function MeshProtocolPanel({ protocol, current, children }: {
  protocol: MeshProtocol; current: MeshProtocol; children: ReactNode;
}) {
  return <div role="tabpanel" id={`mesh-panel-${protocol}`} aria-labelledby={`mesh-tab-${protocol}`} hidden={current !== protocol}>
    {children}
  </div>;
}

function AutoOpenvpn({ disabled, enabled = false, family = "both", mtu = openvpnMtu.initial }: {
  disabled: boolean; enabled?: boolean; family?: Mesh["openvpn_family"]; mtu?: number;
}) {
  const [auto, setAuto] = useState(enabled);
  return (
    <Box sx={{ display: "grid", justifyItems: "start", gap: 1 }}>
      <FormControlLabel control={<Switch name="auto_openvpn" checked={auto} onChange={e => setAuto(e.target.checked)} disabled={disabled} />}
        label="Auto OpenVPN" />
      <TextField select label="OpenVPN endpoint family" name="openvpn_family" size="small"
        sx={{ ml: 3 }} defaultValue={family} disabled={disabled || !auto}
        slotProps={{ select: { native: true }, inputLabel: { shrink: true } }}>
        <option value="ipv4">{openvpnFamilyLabels.ipv4}</option>
        <option value="ipv6">{openvpnFamilyLabels.ipv6}</option>
        <option value="both">{openvpnFamilyLabels.both}</option>
      </TextField>
      <TextField required type="number" name="openvpn_mtu" label="MTU" size="small"
        sx={{ ml: 3 }} defaultValue={mtu} disabled={disabled || !auto}
        slotProps={{ htmlInput: { min: openvpnMtu.min, max: openvpnMtu.max, step: 1 } }} />
    </Box>
  );
}

export function Meshes({
  meshes,
  disabled,
  confirmed,
  meshName,
  manage,
  save,
}: {
  meshes: Inventory["meshes"];
  disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  meshName: (id: number | null) => string;
  manage: (id: number) => void;
  save: (id: number, changes: MeshChanges) => void;
}) {
  const [editing, setEditing] = useState<Mesh>();
  const [error, setError] = useState("");
  const [protocol, setProtocol] = useState<MeshProtocol>("wireguard");
  const [auto, setAuto] = useState(false);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editing || disabled) return;
    const fields = new FormData(event.currentTarget);
    const changes: MeshChanges = {};
    const name = String(fields.get("name"));
    if (name !== editing.name) changes.name = name;
    const autoOpenvpn = fields.has("auto_openvpn");
    if (autoOpenvpn !== !!editing.auto_openvpn) changes.auto_openvpn = autoOpenvpn;
    const family = fields.get("openvpn_family");
    if (autoOpenvpn && (family === "ipv4" || family === "ipv6" || family === "both") &&
        family !== (editing.openvpn_family ?? "both")) changes.openvpn_family = family;
    if (autoOpenvpn) {
      const mtu = Number(fields.get("openvpn_mtu"));
      if (!validOpenvpnMtu(mtu)) {
        setProtocol("openvpn");
        setError(openvpnMtuError);
        return;
      }
      if (mtu !== (editing.openvpn_mtu ?? openvpnMtu.initial)) changes.openvpn_mtu = mtu;
    }
    const autoWireguard = fields.has("auto");
    if (autoWireguard !== editing.auto_wireguard) changes.auto_wireguard = autoWireguard;
    if (autoWireguard) {
      const wireguardFamily = fields.get("wireguard_family");
      if ((wireguardFamily === "ipv4" || wireguardFamily === "ipv6" || wireguardFamily === "both") &&
          wireguardFamily !== (editing.wireguard_family ?? "both")) changes.wireguard_family = wireguardFamily;
      const mtu = Number(fields.get("mtu"));
      if (!integer(mtu) || mtu < wireguardMtu.min || mtu > wireguardMtu.max) {
        setProtocol("wireguard");
        setError(`WireGuard MTU must be an integer between ${wireguardMtu.min} and ${wireguardMtu.max}.`);
        return;
      }
      if (mtu !== (editing.auto_wireguard ? editing.mtu : wireguardMtu.initial)) changes.mtu = mtu;
      for (const key of ["dedicated_wireguard", "fec", "faketcp"] as const) {
        const checked = fields.has(key);
        if (checked !== !!editing[key]) changes[key] = checked;
      }
      for (const settings of l2tpSettings) {
        const enabled = fields.has(settings.flag);
        const rawMtu = enabled ? fields.get(settings.mtu) : null;
        const l2tpMtu = rawMtu ? Number(rawMtu) : undefined;
        if (l2tpMtu !== undefined && (!integer(l2tpMtu) || l2tpMtu < settings.min || l2tpMtu > settings.max)) {
          setProtocol("l2tp");
          setError(`L2TPv${settings.version} MTU must be an integer between ${settings.min} and ${settings.max}.`);
          return;
        }
        if (enabled !== !!editing[settings.flag] || (enabled && l2tpMtu !== editing[settings.mtu])) {
          // An enabled flag without an MTU clears the override and restores automatic MTU.
          changes[settings.flag] = enabled;
          if (l2tpMtu !== undefined) changes[settings.mtu] = l2tpMtu;
        }
      }
    }
    try {
      if (Object.keys(changes).length) save(editing.id, changes);
      setEditing(undefined);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }
  return (
    <>
      <TableContainer>
        <Table>
          <caption className="sr-only">Meshes</caption>
          <TableHead>
            <TableRow>
              <TableCell scope="col">Mesh</TableCell>
              <TableCell scope="col">Auto WireGuard</TableCell>
              <TableCell scope="col">Auto OpenVPN</TableCell>
              <TableCell scope="col">OpenVPN endpoint family</TableCell>
              <TableCell scope="col">Auto L2TP</TableCell>
              <TableCell scope="col">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {meshes.map((m) => (
              <TableRow key={m.id}>
                <TableCell component="th" scope="row">
                  {m.name}
                  <Box sx={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 1, mt: 0.5 }}>
                    <small>#{m.id}</small>
                    <Chip size="small" variant="outlined" label={meshTypeLabel(m.topology)} />
                  </Box>
                </TableCell>
                <TableCell>
                  {m.auto_wireguard
                    ? `MTU ${m.mtu}${m.fec ? " · FEC enabled" : ""}${m.faketcp ? " · FakeTCP enabled" : ""}`
                        + (m.dedicated_wireguard ? " · Dedicated" : "")
                        + ` · ${m.wireguard_family === "ipv4" ? "IPv4" : m.wireguard_family === "ipv6" ? "IPv6" : "IPv4 + IPv6"}`
                    : "Disabled"}
                </TableCell>
                <TableCell>{m.auto_openvpn
                  ? m.openvpn_mtu !== undefined && m.openvpn_mtu !== openvpnMtu.initial ? `Enabled · MTU ${m.openvpn_mtu}` : "Enabled"
                  : "Disabled"}</TableCell>
                <TableCell>{m.auto_openvpn ? openvpnFamilyLabels[m.openvpn_family ?? "both"] : "—"}</TableCell>
                <TableCell>
                  {[
                    ...(m.auto_l2tp_v2 ? [`L2TPv2${m.auto_l2tp_v2_mtu ? ` (MTU ${m.auto_l2tp_v2_mtu})` : ""}`] : []),
                    ...(m.auto_l2tp_v3 ? [`L2TPv3${m.auto_l2tp_v3_mtu ? ` (MTU ${m.auto_l2tp_v3_mtu})` : ""}`] : []),
                  ].join(" · ") || "Disabled"}
                </TableCell>
                <TableCell>
                  <ActionMenu
                    label={`Actions for mesh #${m.id}`}
                    disabled={disabled}
                    items={[
                      {
                        label: "Manage members",
                        onClick: () => manage(m.id),
                      },
                      {
                        label: "Edit mesh…",
                        icon: "edit",
                        onClick: () => {
                          setError("");
                          setProtocol("wireguard");
                          setAuto(m.auto_wireguard);
                          setEditing(m);
                        },
                      },
                      {
                        label: `Delete ${meshName(m.id)}…`,
                        icon: "delete",
                        onClick: () =>
                          confirmed(
                            { action: "delete_mesh", id: m.id },
                            `Permanently delete ${meshName(m.id)}`,
                            "Deletes the mesh, memberships and mesh-owned intents; invalidates mesh-scoped invites. This cannot be undone.",
                          ),
                      },
                    ]}
                  />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
      {!meshes.length && <p className="empty">No meshes created yet.</p>}
      <Dialog open={!!editing} onClose={() => setEditing(undefined)} aria-labelledby="edit-mesh-title" fullWidth maxWidth="sm">
        <DialogTitle id="edit-mesh-title">Edit mesh #{editing?.id}</DialogTitle>
        <DialogContent>
          {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
          {/* Validate MTUs on submit so we can reveal the tab containing an invalid field. */}
          {editing && (
            <Box component="form" id="edit-mesh-form" onSubmit={submit} noValidate sx={{ pt: 1, display: "grid", gap: 2 }}>
              <TextField autoFocus fullWidth size="small" label="Mesh name" name="name" defaultValue={editing.name}
                required disabled={disabled} slotProps={{ htmlInput: { maxLength: 256 } }} />
              <TextField fullWidth size="small" label="Mesh type" value={meshTypeLabel(editing.topology)}
                helperText="The mesh type cannot be changed after creation." slotProps={{ htmlInput: { readOnly: true } }} />
              <Tabs value={protocol} onChange={(_, value: MeshProtocol) => setProtocol(value)}
                aria-label="Mesh protocols" selectionFollowsFocus>
                {Object.entries(meshProtocols).map(([id, label]) =>
                  <Tab key={id} value={id} label={label} id={`mesh-tab-${id}`} aria-controls={`mesh-panel-${id}`} />)}
              </Tabs>
              <MeshProtocolPanel protocol="wireguard" current={protocol}>
                <AutoWireguard disabled={disabled} auto={auto} setAuto={setAuto} mesh={editing} />
              </MeshProtocolPanel>
              <MeshProtocolPanel protocol="l2tp" current={protocol}>
                <Box sx={{ display: "grid", justifyItems: "start", gap: 1 }}>
                  <AutoL2tpSettings disabled={disabled} auto={auto} mesh={editing} />
                </Box>
              </MeshProtocolPanel>
              <MeshProtocolPanel protocol="openvpn" current={protocol}>
                <AutoOpenvpn disabled={disabled} enabled={editing.auto_openvpn} family={editing.openvpn_family} mtu={editing.openvpn_mtu} />
              </MeshProtocolPanel>
              <Alert severity="warning">
                Changing tunnel settings can recreate links. Disabling Auto WireGuard detaches this mesh from its automatic WireGuard and L2TP links;
                links with other owners are retained. Traffic may be interrupted while clients reconnect.
              </Alert>
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setEditing(undefined)}>Cancel</Button>
          <Button variant="contained" type="submit" form="edit-mesh-form" disabled={disabled}>Save</Button>
        </DialogActions>
      </Dialog>
    </>
  );
}

export function CreateMesh({
  disabled,
  createMesh,
}: {
  disabled: boolean;
  createMesh: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const [auto, setAuto] = useState(true);
  const [topology, setTopology] = useState<MeshTopology>("full");
  return (
    <Paper component="section" className="panel">
      <h2>Create mesh</h2>
      <form className="form-grid" onSubmit={createMesh} style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <TextField
          label="Mesh name"
          disabled={disabled}
          name="name"
          required
          slotProps={{ htmlInput: { maxLength: 256 } }}
          placeholder="e.g. Production"
        />
        <TextField
          select
          label="Mesh type"
          name="topology"
          value={topology}
          onChange={(event) => setTopology(event.target.value as MeshTopology)}
          disabled={disabled}
          helperText={topology === "bipartite"
            ? "Members join group A or B. Automatic tunnels link every A node with every B node, never two nodes in the same group."
            : "Automatic tunnels link every pair of member nodes."}
          slotProps={{ select: { native: true }, inputLabel: { shrink: true } }}
        >
          <option value="full">{meshTypeLabel("full")}</option>
          <option value="bipartite">{meshTypeLabel("bipartite")}</option>
        </TextField>
        <fieldset disabled={disabled} style={{ display: "flex", flexDirection: "column", gap: "0.5rem", alignItems: "flex-start", border: "none", padding: 0, margin: 0 }}>
          <AutoWireguard disabled={disabled} auto={auto} setAuto={setAuto}>
            <AutoL2tpSettings disabled={disabled} auto={auto} />
          </AutoWireguard>
        </fieldset>
        <AutoOpenvpn disabled={disabled} />
        <div style={{ display: "flex", justifyContent: "flex-end" }}>
          <Button variant="contained" type="submit" disabled={disabled}>
            {topology === "bipartite" ? "Create A/B mesh group" : "Create mesh"}
          </Button>
        </div>
      </form>
    </Paper>
  );
}
