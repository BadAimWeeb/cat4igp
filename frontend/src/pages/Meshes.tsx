import { useState, type FormEvent } from "react";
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
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
} from "@mui/material";
import { ActionMenu } from "../components/Controls";
import { NumberField } from "../components/NumberField";
import { integer, type Inventory } from "../api/inventory";

type Mesh = Inventory["meshes"][number];
type MeshChanges = Partial<Pick<Mesh, "name" | "mtu" | "dedicated_wireguard" | "fec" | "faketcp">>;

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

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editing || disabled) return;
    const fields = new FormData(event.currentTarget);
    const changes: MeshChanges = {};
    const name = String(fields.get("name"));
    if (name !== editing.name) changes.name = name;
    if (editing.auto_wireguard) {
      const mtu = Number(fields.get("mtu"));
      if (!integer(mtu) || mtu < 1280 || mtu > 9000) {
        setError("MTU must be an integer between 1280 and 9000.");
        return;
      }
      if (mtu !== editing.mtu) changes.mtu = mtu;
      for (const key of ["dedicated_wireguard", "fec", "faketcp"] as const) {
        const checked = fields.has(key);
        if (checked !== !!editing[key]) changes[key] = checked;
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
              <TableCell scope="col">Auto L2TP</TableCell>
              <TableCell scope="col">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {meshes.map((m) => (
              <TableRow key={m.id}>
                <TableCell component="th" scope="row">
                  {m.name}
                  <small>#{m.id}</small>
                </TableCell>
                <TableCell>
                  {m.auto_wireguard
                    ? `MTU ${m.mtu}${m.fec ? " · FEC enabled" : ""}${m.faketcp ? " · FakeTCP enabled" : ""}`
                        + (m.dedicated_wireguard ? " · Dedicated" : "")
                        + ` · ${m.wireguard_family === "ipv4" ? "IPv4" : m.wireguard_family === "ipv6" ? "IPv6" : "IPv4 + IPv6"}`
                    : "Disabled"}
                </TableCell>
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
                        onClick: () => { setError(""); setEditing(m); },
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
          {editing && (
            <Box component="form" id="edit-mesh-form" onSubmit={submit} sx={{ pt: 1, display: "grid", gap: 2 }}>
              <TextField autoFocus fullWidth size="small" label="Mesh name" name="name" defaultValue={editing.name}
                required disabled={disabled} slotProps={{ htmlInput: { maxLength: 256 } }} />
              {editing.auto_wireguard && (
                <Box component="fieldset" disabled={disabled} sx={{ m: 0, p: 0, border: 0, display: "grid", gap: 1 }}>
                  <Box component="legend" sx={{ mb: 1, fontWeight: 500 }}>Auto WireGuard</Box>
                  <Box sx={{ justifySelf: "start" }}>
                    <NumberField size="small" label="WireGuard MTU" name="mtu" min={1280} max={9000}
                      defaultValue={editing.mtu} disabled={disabled} required />
                  </Box>
                  <Box>
                    <FormControlLabel control={<Switch name="dedicated_wireguard" defaultChecked={editing.dedicated_wireguard} disabled={disabled} />}
                      label="Use dedicated WireGuard tunnels (do not share)" />
                  </Box>
                  <Box>
                    <FormControlLabel control={<Switch name="fec" defaultChecked={editing.fec} disabled={disabled} />}
                      label="Enable FEC for WireGuard only" />
                  </Box>
                  <Box>
                    <FormControlLabel control={<Switch name="faketcp" defaultChecked={editing.faketcp} disabled={disabled} />}
                      label="Enable FakeTCP for WireGuard only" />
                    <Box component="small" className="muted" sx={{ display: "block" }}>Linux clients need raw socket privileges and nftables.</Box>
                  </Box>
                  <Alert severity="warning">
                    Changing MTU or sharing can move this mesh and its Auto L2TP tunnels to different links. Other owners keep their links.
                    Shared links keep FEC or FakeTCP if another owner requires it. Traffic may be interrupted while clients reconnect.
                  </Alert>
                </Box>
              )}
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
  const [v2, setV2] = useState(false);
  const [v3, setV3] = useState(false);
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
        <fieldset disabled={disabled} style={{ display: "flex", flexDirection: "column", gap: "0.5rem", alignItems: "flex-start", border: "none", padding: 0, margin: 0 }}>
          <FormControlLabel
            control={
              <Switch
                name="auto"
                checked={auto}
                onChange={(event) => setAuto(event.target.checked)}
                disabled={disabled}
              />
            }
            label="Auto WireGuard"
          />
          <Box sx={{ marginLeft: 3, marginTop: 1, display: "flex", alignItems: "flex-start", flexDirection: "column", gap: 1 }}>
            <TextField
              select
              label="Endpoint family"
              name="wireguard_family"
              size="small"
              defaultValue="both"
              disabled={disabled || !auto}
              slotProps={{ select: { native: true }, inputLabel: { shrink: true } }}
            >
              <option value="ipv4">IPv4 only</option>
              <option value="ipv6">IPv6 only</option>
              <option value="both">IPv4 + IPv6</option>
            </TextField>
            <FormControlLabel
              control={<Switch name="dedicated_wireguard" disabled={disabled || !auto} />}
              label="Use dedicated WireGuard tunnels (do not share)"
            />
            <FormControlLabel
              control={<Switch name="fec" disabled={disabled || !auto} />}
              label="Enable FEC for WireGuard only"
            />
            <small className="muted">Other protocols use their own FEC settings.</small>
            <FormControlLabel
              control={<Switch name="faketcp" disabled={disabled || !auto} />}
              label="Enable FakeTCP for WireGuard only"
            />
            <small className="muted">Linux clients require raw socket privileges and nftables.</small>
            <NumberField
              size="small"
              label="MTU"
              disabled={disabled || !auto}
              name="mtu"
              min={1280}
              max={9000}
              defaultValue={1420}
              required={auto}
            />
            <FormControlLabel
              control={<Switch name="auto_l2tp_v2" checked={v2} onChange={e => setV2(e.target.checked)} disabled={disabled || !auto} />}
              label="Auto L2TPv2 via WireGuard"
            />
            {auto && v2 && <NumberField size="small" name="auto_l2tp_v2_mtu" label="L2TPv2 MTU (optional)" min={1280} max={65000} disabled={disabled} />}
            <FormControlLabel
              control={<Switch name="auto_l2tp_v3" checked={v3} onChange={e => setV3(e.target.checked)} disabled={disabled || !auto} />}
              label="Auto L2TPv3 via WireGuard"
            />
            {auto && v3 && <NumberField size="small" name="auto_l2tp_v3_mtu" label="L2TPv3 MTU (optional)" min={576} max={65477} disabled={disabled} />}
          </Box>
        </fieldset>
        <div style={{ display: "flex", justifyContent: "flex-end" }}>
          <Button variant="contained" type="submit" disabled={disabled}>
            Create mesh
          </Button>
        </div>
      </form>
    </Paper>
  );
}
