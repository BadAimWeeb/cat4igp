import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Button,
  Chip,
  Stack,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Table,
  TableContainer,
  TableHead,
  TableBody,
  TableRow,
  TableCell,
  TableSortLabel,
  TextField,
} from "@mui/material";
import { ActionMenu } from "../components/Controls";
import type { Inventory } from "../api/inventory";

const reportedFeatures = [
  ["wireguard", "WireGuard"], ["l2tp_v2", "L2TPv2"], ["l2tp_v3", "L2TPv3"],
  ["faketcp", "FakeTCP"], ["fec", "FEC"], ["openvpn", "OpenVPN"],
] as const;

function ReportedFeatures({ features }: { features: Inventory["nodes"][number]["features"] }) {
  if (features == null) return "Unknown";
  const active = reportedFeatures.filter(([key]) => features[key]);
  return active.length ? (
    <Stack direction="row" useFlexGap sx={{ gap: 0.5, flexWrap: "wrap", minWidth: "12rem" }}>
      {active.map(([key, label]) => <Chip key={key} label={label} size="small" variant="outlined" />)}
    </Stack>
  ) : "None";
}

const sqliteTimestamp = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?$/;
const relativeTime = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
const ageUnits = [[86400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]] as const;
const nodeCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
type NodeSort = "name" | "client_version" | "created_at" | "last_seen";

function parseTimestamp(value: string) {
  return Date.parse(sqliteTimestamp.test(value) ? `${value.replace(" ", "T")}Z` : value);
}

function lastSeen(value: string | null, now: number) {
  if (!value) return "Not observed";
  const timestamp = parseTimestamp(value);
  if (!Number.isFinite(timestamp)) return value;
  const seconds = Math.min(0, (timestamp - now) / 1000);
  const [scale, unit] = ageUnits.find(([scale]) => Math.abs(seconds) >= scale) ?? ageUnits[3];
  const absolute = new Date(timestamp).toISOString();
  return <time dateTime={absolute} title={absolute}>{relativeTime.format(Math.trunc(seconds / scale), unit)}</time>;
}

export function Nodes({
  nodes,
  disabled,
  edit,
  manage,
  confirmed,
  nodeName,
}: {
  nodes: Inventory["nodes"];
  disabled: boolean;
  edit: (node: Inventory["nodes"][number]) => void;
  manage: (id: number) => void;
  confirmed: (payload: object, label: string, warning: string) => void;
  nodeName: (id: number) => string;
}) {
  const [now, setNow] = useState(Date.now);
  const [{ key, direction }, setSort] = useState<{ key: NodeSort; direction: "asc" | "desc" }>({ key: "name", direction: "asc" });
  const ordered = useMemo(() => {
    const chronological = key === "created_at" || key === "last_seen";
    const value = (node: Inventory["nodes"][number]) => {
      const text = node[key];
      if (!text) return null;
      if (!chronological) return text;
      const time = parseTimestamp(text);
      return Number.isFinite(time) ? time : null;
    };
    return nodes.map(node => ({ node, value: value(node) })).sort((a, b) => {
      if (a.value == null || b.value == null) return Number(a.value == null) - Number(b.value == null) || a.node.id - b.node.id;
      const order = typeof a.value === "number" && typeof b.value === "number"
        ? a.value - b.value : nodeCollator.compare(String(a.value), String(b.value));
      return (direction === "asc" ? order : -order) || a.node.id - b.node.id;
    });
  }, [nodes, key, direction]);
  const sortHeader = (column: NodeSort, label: string) => (
    <TableCell scope="col" sortDirection={key === column ? direction : false}>
      <TableSortLabel active={key === column} direction={key === column ? direction : "asc"}
        onClick={() => setSort({ key: column, direction: key === column && direction === "asc" ? "desc" : "asc" })}>
        {label}
      </TableSortLabel>
    </TableCell>
  );
  const hasLastSeen = nodes.some(n => n.last_seen != null);
  useEffect(() => {
    if (!hasLastSeen) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(timer);
  }, [hasLastSeen]);
  return (
    <>
      <p className="muted">Last seen ≠ online.</p>
      <TableContainer>
        <Table>
          <caption className="sr-only">Nodes and rename actions</caption>
          <TableHead>
            <TableRow>
              {sortHeader("name", "Node")}
              {sortHeader("client_version", "Client version")}
              {sortHeader("created_at", "Created")}
              {sortHeader("last_seen", "Last seen")}
              <TableCell scope="col">Reported features</TableCell>
              <TableCell scope="col">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {ordered.map(({ node: n }) => (
              <TableRow key={n.id}>
                <TableCell component="th" scope="row">
                  {n.name}
                  <small>#{n.id}</small>
                </TableCell>
                <TableCell>{n.client_version ?? "Not reported"}</TableCell>
                <TableCell>{n.created_at}</TableCell>
                <TableCell>{lastSeen(n.last_seen, now)}</TableCell>
                <TableCell><ReportedFeatures features={n.features} /></TableCell>
                <TableCell>
                  <ActionMenu
                    label={`Actions for node #${n.id}`}
                    disabled={disabled}
                    items={[
                      {
                        label: "Manage memberships",
                        onClick: () => manage(n.id),
                      },
                      {
                        label: `Rename node #${n.id}`,
                        icon: "edit",
                        onClick: () => edit(n),
                      },
                      {
                        label: `Delete / revoke node #${n.id}…`,
                        icon: "delete",
                        onClick: () =>
                          confirmed(
                            { action: "delete_node", id: n.id },
                            `Permanently delete and revoke ${nodeName(n.id)}`,
                            "The enrolled identity cannot re-enroll. Its memberships, keys and tunnels are deleted. This cannot be undone.",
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
      {!nodes.length && <p className="empty">No nodes enrolled yet.</p>}
    </>
  );
}

export function RenameNode({
  editing,
  signedIn,
  disabled,
  close,
  rename,
}: {
  editing?: { id: number; name: string };
  signedIn: boolean;
  disabled: boolean;
  close: () => void;
  rename: (event: FormEvent<HTMLFormElement>, id: number) => void;
}) {
  return (
    <Dialog
      open={!!editing && signedIn}
      onClose={close}
      aria-labelledby="rename-title"
    >
      <DialogTitle id="rename-title">
        Rename node #{editing?.id}
      </DialogTitle>
      <DialogContent>
        {editing && (
          <form id="rename-form" onSubmit={(e) => rename(e, editing.id)}>
            <TextField
              fullWidth
              margin="dense"
              autoFocus
              label={`New name for node #${editing.id}`}
              name="name"
              defaultValue={editing.name}
              required
              disabled={disabled}
              slotProps={{ htmlInput: { maxLength: 256 } }}
            />
          </form>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={close}>Cancel</Button>
        <Button
          variant="contained"
          type="submit"
          form="rename-form"
          disabled={disabled}
        >
          Save
        </Button>
      </DialogActions>
    </Dialog>
  );
}
