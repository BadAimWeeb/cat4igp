import type { FormEvent } from "react";
import {
  Button,
  Table,
  TableContainer,
  TableHead,
  TableBody,
  TableRow,
  TableCell,
  TextField,
} from "@mui/material";
import { ActionMenu } from "../components/Controls";
import { meshGroups, meshRef, type Inventory, type MeshGroup } from "../api/inventory";

export type MembershipScope = { kind: "node" | "mesh"; id: number };

export function Memberships({
  scope,
  data,
  disabled,
  confirmed,
  addMembership,
  meshName,
  nodeName,
  back,
}: {
  scope: MembershipScope;
  data: Inventory;
  disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  addMembership: (event: FormEvent<HTMLFormElement>) => void;
  meshName: (id: number | null, group?: MeshGroup | null) => string;
  nodeName: (id: number) => string;
  back: () => void;
}) {
  const node = scope.kind === "node";
  const exists = (node ? data.nodes : data.meshes).some(
    (item) => item.id === scope.id,
  );
  // Only an A/B mesh scope shows and requires a group; node scope encodes the
  // group in each mesh option instead ("3:a" → #3A).
  const bipartite = !node && data.meshes.some((m) => m.id === scope.id && m.topology === "bipartite");
  const memberships = data.memberships
    .filter((m) => (node ? m.node_id : m.mesh_id) === scope.id)
    .sort((x, y) => bipartite ? (x.group ?? "").localeCompare(y.group ?? "") : 0);
  // A node belongs to at most one group of a mesh, so any membership excludes it.
  const remaining = (node ? data.meshes : data.nodes).filter(
    (item) =>
      !memberships.some((m) => (node ? m.mesh_id : m.node_id) === item.id),
  );
  const groupCounts = meshGroups.map((g) => [g, memberships.filter((m) => m.group === g).length] as const);
  return (
    <>
      <Button variant="text" onClick={back}>
        Back to {node ? "Nodes" : "Meshes"}
      </Button>
      {!exists ? (
        <p role="status">This {scope.kind} is no longer available.</p>
      ) : (
        <>
          {bipartite && (
            <p className="muted" role="note">
              {groupCounts.map(([g, n]) => `${meshRef(scope.id, g)}: ${n} node${n === 1 ? "" : "s"}`).join(" · ")}.
              {" "}Automatic tunnels link group A with group B only
              {groupCounts.some(([, n]) => !n) ? "; none are created until both groups have members." : "."}
            </p>
          )}
          <TableContainer>
            <Table>
              <caption className="sr-only">
                {node ? "Joined meshes" : "Mesh members"}
              </caption>
              <TableHead>
                <TableRow>
                  <TableCell scope="col">{node ? "Mesh" : "Node"}</TableCell>
                  {bipartite && <TableCell scope="col">Group</TableCell>}
                  <TableCell scope="col">Actions</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {memberships.map((m) => {
                  const ref = meshRef(m.mesh_id, m.group);
                  return (
                    <TableRow key={`${m.mesh_id}-${m.node_id}`}>
                      <TableCell component="th" scope="row">
                        {node ? meshName(m.mesh_id, m.group) : nodeName(m.node_id)}
                      </TableCell>
                      {bipartite && <TableCell>{ref}</TableCell>}
                      <TableCell>
                        <ActionMenu
                          label={`Actions for node #${m.node_id} in mesh ${ref}`}
                          disabled={disabled}
                          items={[
                            {
                              label: `Remove node #${m.node_id} from mesh ${ref}`,
                              icon: "delete",
                              onClick: () =>
                                confirmed(
                                  {
                                    action: "remove_membership",
                                    mesh_id: m.mesh_id,
                                    node_id: m.node_id,
                                  },
                                  `Remove node #${m.node_id} from mesh ${ref}`,
                                  "Removes this membership and its mesh-owned intents.",
                                ),
                            },
                          ]}
                        />
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableContainer>
          {!memberships.length && (
            <p className="empty">No memberships recorded.</p>
          )}
          <h2>Add membership</h2>
          <form className="form-grid" onSubmit={addMembership}>
            <fieldset disabled={disabled || !remaining.length}>
              <input
                type="hidden"
                name={node ? "node" : "mesh"}
                value={scope.id}
              />
              <TextField
                label={node ? "Mesh" : "Node"}
                name={node ? "mesh" : "node"}
                select
                required
                defaultValue=""
                disabled={disabled || !remaining.length}
                slotProps={{
                  select: { native: true },
                  inputLabel: { shrink: true },
                }}
              >
                <option value="" disabled>
                  Select {node ? "mesh" : "node"}
                </option>
                {node
                  ? data.meshes
                      .filter((m) => remaining.includes(m))
                      .flatMap((m) =>
                        m.topology === "bipartite"
                          ? meshGroups.map((g) => (
                              <option key={`${m.id}:${g}`} value={`${m.id}:${g}`}>
                                {meshName(m.id, g)}
                              </option>
                            ))
                          : [<option key={m.id} value={m.id}>{meshName(m.id)}</option>],
                      )
                  : remaining.map((item) => (
                      <option key={item.id} value={item.id}>
                        {nodeName(item.id)}
                      </option>
                    ))}
              </TextField>
              {bipartite && (
                <TextField
                  label="Group"
                  name="group"
                  select
                  required
                  defaultValue=""
                  disabled={disabled || !remaining.length}
                  slotProps={{
                    select: { native: true },
                    inputLabel: { shrink: true },
                  }}
                >
                  <option value="" disabled>
                    Select group
                  </option>
                  {meshGroups.map((g) => (
                    <option key={g} value={g}>
                      Group {g.toUpperCase()} · {meshRef(scope.id, g)}
                    </option>
                  ))}
                </TextField>
              )}
              <Button
                variant="contained"
                type="submit"
                disabled={disabled || !remaining.length}
              >
                Add membership
              </Button>
            </fieldset>
          </form>
          {!remaining.length && (
            <p className="muted">
              No more {node ? "meshes" : "nodes"} available.
            </p>
          )}
        </>
      )}
    </>
  );
}
