import { useMemo, useEffect, useRef, useState, type FormEvent } from "react";
import {
  prepare,
  request,
  send,
  RequestError,
  type Pending,
} from "./api/request";
import { inventoryFrom, integer, meshRef, type Inventory, type MeshGroup } from "./api/inventory";
import { openvpnMtuError, validOpenvpnMtu } from "./api/openvpn";
import { IconAction } from "./components/Controls";
import { Login } from "./pages/Login";
import { Nodes, RenameNode } from "./pages/Nodes";
import { Meshes, CreateMesh } from "./pages/Meshes";
import { Memberships, type MembershipScope } from "./pages/Memberships";
import { Tunnels, L2tpTunnels, L2tpV2Tunnels, OpenvpnTunnels } from "./pages/Tunnels";
import { Invites, CreateInvite, InviteCode } from "./pages/Invites";
import { preferredMode, themeKey, type Mode } from "./theme";
import {
  Alert,
  Button,
  CssBaseline,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  List,
  ListItem,
  ListItemButton,
  ListItemText,
  Paper,
  Tab,
  Tabs,
  TextField,
  ThemeProvider,
  createTheme,
} from "@mui/material";

function TunnelTabs({ data, disabled, confirmed, meshName, nodeName }: {
  data: Inventory;
  disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
  meshName: (id: number | null) => string;
  nodeName: (id: number) => string;
}) {
  const [protocol, setProtocol] = useState("wireguard");
  const [selectedNode, setSelectedNode] = useState<number>();
  const [selectedMesh, setSelectedMesh] = useState<number>();
  const meshFilter = data.meshes.some(mesh => mesh.id === selectedMesh) ? selectedMesh : undefined;
  if (selectedMesh !== meshFilter) setSelectedMesh(meshFilter);
  const meshNodes = useMemo(() => meshFilter === undefined ? undefined : new Set(
    data.memberships.filter(member => member.mesh_id === meshFilter).map(member => member.node_id),
  ), [data.memberships, meshFilter]);
  const nodeOptions = useMemo(() => data.nodes.slice().sort((a, b) =>
    a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" }) || a.id - b.id), [data.nodes]);
  const nodeFilter = data.nodes.some(node => node.id === selectedNode) ? selectedNode : undefined;
  if (selectedNode !== nodeFilter) setSelectedNode(nodeFilter);
  return <>
    <Tabs value={protocol} onChange={(_, value: string) => setProtocol(value)} aria-label="Tunnel protocols" selectionFollowsFocus>
      {[["wireguard", "WireGuard"], ["l2tpv2", "L2TPv2"], ["l2tpv3", "L2TPv3"],
        ...(data.server_features?.openvpn?.role === "controller" ? [["openvpn", "OpenVPN"]] : [])].map(([id, label]) =>
        <Tab key={id} value={id} label={label} id={`tunnel-tab-${id}`} aria-controls={`tunnel-panel-${id}`} />)}
    </Tabs>
    <TextField select size="small" label="Filter by node" name="tunnel_node_filter"
      value={nodeFilter ?? ""} onChange={event => setSelectedNode(event.target.value === "" ? undefined : Number(event.target.value))}
      slotProps={{ select: { native: true }, inputLabel: { shrink: true } }} sx={{ my: 2 }}>
      <option value="">All nodes</option>
      {nodeOptions.map(node => <option key={node.id} value={node.id}>{nodeName(node.id)}</option>)}
    </TextField>
    <TextField select size="small" label="Filter by mesh" name="tunnel_mesh_filter"
      value={meshFilter ?? ""} onChange={event => setSelectedMesh(event.target.value === "" ? undefined : Number(event.target.value))}
      slotProps={{ select: { native: true }, inputLabel: { shrink: true } }} sx={{ my: 2, ml: 1 }}>
      <option value="">All meshes</option>
      {data.meshes.map(mesh => <option key={mesh.id} value={mesh.id}>{meshName(mesh.id)}</option>)}
    </TextField>
    <div role="tabpanel" id={`tunnel-panel-${protocol}`} aria-labelledby={`tunnel-tab-${protocol}`}>
      {protocol === "wireguard" ? <Tunnels tunnels={data.tunnels} nodes={data.nodes} nodeFilter={nodeFilter} meshFilter={meshFilter} meshNodes={meshNodes} disabled={disabled} confirmed={confirmed} meshName={meshName} nodeName={nodeName} />
        : protocol === "l2tpv2" ? <L2tpV2Tunnels data={data} nodeFilter={nodeFilter} meshFilter={meshFilter} meshNodes={meshNodes} disabled={disabled} confirmed={confirmed} nodeName={nodeName} />
        : protocol === "openvpn" && data.server_features?.openvpn?.role === "controller" ? <OpenvpnTunnels data={data} nodeFilter={nodeFilter} meshFilter={meshFilter} meshNodes={meshNodes} disabled={disabled} confirmed={confirmed} nodeName={nodeName} />
        : <L2tpTunnels data={data} nodeFilter={nodeFilter} meshFilter={meshFilter} meshNodes={meshNodes} disabled={disabled} confirmed={confirmed} nodeName={nodeName} />}
    </div>
  </>;
}

// ponytail: MD2 visual tokens with maintained MUI; adopt MD3 tokens only when requested.
const makeTheme = (mode: Mode) =>
  createTheme({
    palette: {
      mode,
      primary: { main: mode === "dark" ? "#a5b4fc" : "#3f51b5" },
      secondary: { main: "#f50057" },
      background: { default: mode === "dark" ? "#121212" : "#fafafa" },
    },
    shape: { borderRadius: 4 },
    typography: {
      fontFamily: 'Roboto, "Helvetica Neue", Arial, system-ui, sans-serif',
      h1: { fontSize: "2.125rem", fontWeight: 400, letterSpacing: "0.00735em" },
      h2: { fontSize: "1.25rem", fontWeight: 500, letterSpacing: "0.0075em" },
    },
    components: {
      MuiButton: { defaultProps: { type: "button" } },
      MuiTextField: { defaultProps: { variant: "outlined", size: "small" } },
      MuiPaper: {
        defaultProps: { elevation: 2 },
        styleOverrides: {
          root: ({ theme }) => ({
            "&.panel": {
              padding: theme.spacing(3),
              marginBottom: theme.spacing(3),
              [theme.breakpoints.down(720)]: { padding: theme.spacing(2) },
            },
            "&.login": { padding: theme.spacing(4) },
          }),
        },
      },
      MuiCssBaseline: {
        styleOverrides: {
          ":root": {
            colorScheme: mode,
            "--surface": mode === "dark" ? "#121212" : "#fff",
            "--muted": mode === "dark" ? "#bbb" : "#616161",
            "--divider": mode === "dark" ? "#ffffff1f" : "#0000001f",
            "--accent": mode === "dark" ? "#a5b4fc" : "#3f51b5",
          },
          h1: { fontSize: "2.125rem", fontWeight: 400 },
          h2: { fontSize: "1.25rem", fontWeight: 500 },
        },
      },
    },
  });

const inventoryTabs = ["Nodes", "Meshes", "Invites", "Tunnels"] as const;
const tabs = inventoryTabs;
type Tab = (typeof tabs)[number];

function checkedName(name: string) {
  if (
    !name.trim() ||
    /[\p{Cc}]/u.test(name) ||
    new TextEncoder().encode(name).length > 256
  )
    throw new Error(
      "Name must be nonblank, without control characters, and at most 256 UTF-8 bytes.",
    );
  return name;
}
const fields = (event: FormEvent<HTMLFormElement>) => {
  event.preventDefault();
  return new FormData(event.currentTarget);
};
const message = (error: unknown) =>
  error instanceof Error ? error.message : "Request failed.";

export function App() {
  const [editing, setEditing] = useState<{
    id: number;
    name: string;
  }>();
  const [session, setSession] = useState<"checking" | "out" | "in">("checking");
  const [tab, setTab] = useState<Tab>("Nodes");
  const [scope, setScope] = useState<MembershipScope>();
  const [data, setData] = useState<Inventory>();
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [confirmation, setConfirmation] = useState<{
    label: string;
    warning: string;
    proceed: () => void;
  }>();
  // ponytail: one memory-only pending action; add secure durable recovery if reload survival is required.
  const [pending, setPending] = useState<Pending>();
  const [code, setCode] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  const lock = useRef(false);
  const inventoryGeneration = useRef(0);
  const foregroundRefresh = useRef(false);
  const sessionGeneration = useRef(0);
  const [mode, setMode] = useState<Mode>(() => {
    const dark = matchMedia("(prefers-color-scheme: dark)").matches;
    try {
      return preferredMode(localStorage, dark);
    } catch {
      return dark ? "dark" : "light";
    }
  });
  useEffect(() => {
    const media = matchMedia("(prefers-color-scheme: dark)");
    const change = () => {
      try {
        setMode(preferredMode(localStorage, media.matches));
      } catch {
        setMode(media.matches ? "dark" : "light");
      }
    };
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, []);
  const theme = useMemo(() => makeTheme(mode), [mode]);
  function toggleTheme() {
    const next = mode === "dark" ? "light" : "dark";
    try {
      localStorage.setItem(themeKey, next);
    } catch {
      /* Preference is optional. */
    }
    setMode(next);
  }

  function failed(e: unknown) {
    setError(message(e));
    if (e instanceof RequestError && e.status === 401) {
      sessionGeneration.current++;
      inventoryGeneration.current++;
      foregroundRefresh.current = false;
      setLoading(false);
      setSession("out");
      setData(undefined);
      setCode("");
    }
  }
  async function refresh(background = false) {
    const generation = ++inventoryGeneration.current;
    if (!background) {
      foregroundRefresh.current = true;
      setLoading(true);
    }
    try {
      const inventory = inventoryFrom(await request("/admin/inventory"));
      if (generation === inventoryGeneration.current) setData(inventory);
    } catch (e) {
      if (generation === inventoryGeneration.current) {
        if (!background) setData(undefined);
        if (!background || (e instanceof RequestError && e.status === 401)) failed(e);
      }
    } finally {
      if (!background && generation === inventoryGeneration.current) {
        foregroundRefresh.current = false;
        setLoading(false);
      }
    }
  }
  async function resume() {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setError("");
    try {
      const me = (await request("/admin/me")) as { subject?: unknown } | null;
      // ponytail: one fixed administrator; add account-scoped state only with a multi-account backend.
      if (me?.subject !== "administrator:1")
        throw new Error("Unsupported administrator identity.");
      setSession("in");
    } catch (e) {
      setSession("out");
      if (!(e instanceof RequestError && e.status === 401)) failed(e);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  useEffect(() => {
    void resume();
    return () => {
      inventoryGeneration.current++;
    };
  }, []);
  useEffect(() => {
    if (session !== "in") return;
    void refresh();

    let disposed = false;
    const sessionId = sessionGeneration.current;
    let queued = false;
    let reading = false;
    let timer: number | undefined;
    const schedule = () => {
      if (disposed || timer !== undefined || reading) return;
      timer = window.setTimeout(async () => {
        timer = undefined;
        if (disposed || !queued || sessionGeneration.current !== sessionId) return;
        if (lock.current || foregroundRefresh.current) {
          schedule();
          return;
        }
        queued = false;
        reading = true;
        try { await refresh(true); } finally {
          reading = false;
          if (queued) schedule();
        }
      }, 250);
    };
    const invalidate = () => {
      queued = true;
      schedule();
    };
    const stream = typeof EventSource === "undefined" ? undefined : new EventSource("/admin/inventory/events");
    stream?.addEventListener("open", invalidate);
    stream?.addEventListener("inventory", invalidate);
    stream?.addEventListener("error", invalidate);
    stream?.addEventListener("session-expired", () => {
      if (!disposed && sessionGeneration.current === sessionId) failed(new RequestError("Sign in again to continue.", 401, "auth"));
    });
    // Also catch updates if an older controller or a buffering proxy cannot stream.
    const poll = window.setInterval(invalidate, 30_000);
    return () => {
      disposed = true;
      stream?.close();
      window.clearInterval(poll);
      window.clearTimeout(timer);
    };
  }, [session]);
  useEffect(() => {
    heading.current?.focus();
  }, [session, tab, scope]);
  useEffect(() => {
    if (!pending) return;
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [pending]);

  async function login(event: FormEvent<HTMLFormElement>) {
    const form = event.currentTarget;
    const values = fields(event);
    if (lock.current) return;
    const username = String(values.get("username"));
    const password = String(values.get("password"));
    const bytes = new TextEncoder();
    if (
      !username.trim() ||
      /[\p{Cc}]/u.test(username) ||
      bytes.encode(username).length > 256 ||
      bytes.encode(password).length < 12 ||
      bytes.encode(password).length > 1024
    ) {
      setError(
        "Use a valid username (up to 256 bytes) and password (12–1024 UTF-8 bytes).",
      );
      return;
    }
    lock.current = true;
    setBusy(true);
    setError("");
    try {
      const result = (await request(
        "/admin/login",
        JSON.stringify({ username, password }),
      )) as { success?: unknown; subject?: unknown } | null;
      if (result?.success !== true || result.subject !== "administrator:1")
        throw new Error("Unrecognized login response.");
      inventoryGeneration.current++;
      setSession("in");
      setNotice(
        pending
          ? "Signed in. Retry the retained action to confirm its outcome."
          : "Signed in securely.",
      );
    } catch (e) {
      failed(e);
    } finally {
      form.reset();
      lock.current = false;
      setBusy(false);
    }
  }
  async function logout() {
    if (lock.current) return;
    inventoryGeneration.current++;
    foregroundRefresh.current = false;
    setLoading(false);
    lock.current = true;
    setBusy(true);
    setError("");
    setCode("");
    setTab("Nodes");
    setScope(undefined);
    try {
      await request("/admin/logout", "{}");
      setSession("out");
      setData(undefined);
      setNotice(
        "Signed out. Any unresolved action is retained in this tab for the same administrator.",
      );
    } catch (e) {
      failed(e);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  async function attempt(action: Pending) {
    if (lock.current) return;
    const generation = sessionGeneration.current;
    lock.current = true;
    setBusy(true);
    setError("");
    setNotice("");
    setCode("");
    try {
      const result = await send(action);
      if (generation !== sessionGeneration.current) return;
      setPending(undefined);
      if (action.endpoint === "/admin/invites")
        setCode(result.invite_code as string);
      setNotice(`${action.label} committed.`);
      await refresh();
    } catch (e) {
      if (generation !== sessionGeneration.current) return;
      if (e instanceof RequestError && e.outcome === "rejected")
        setPending(undefined);
      failed(e);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  function start(
    endpoint: "/admin/actions" | "/admin/invites",
    payload: object,
    label: string,
  ) {
    if (pending || lock.current) return;
    try {
      const action = prepare(endpoint, payload, label);
      setPending(action);
      void attempt(action);
    } catch (e) {
      failed(e);
    }
  }
  function cancel() {
    if (busy) return;
    ask(
      "Forget this retry",
      "This does NOT undo a committed action. A new submission uses a new UUID/key and could duplicate creation or issue a new serving lease. Refresh inventory first.",
      () => {
        if (lock.current) return;
        setPending(undefined);
        setNotice(
          "Retry forgotten, not rolled back. Inspect inventory before submitting a new action.",
        );
        setError("");
      },
    );
  }
  function rename(event: FormEvent<HTMLFormElement>, id: number) {
    const values = fields(event);
    if (pending || lock.current || loading) return;
    try {
      const name = checkedName(String(values.get("name")));
      start(
        "/admin/actions",
        {
          action: "rename_node",
          id,
          name,
        },
        `Rename node #${id}`,
      );
      setEditing(undefined);
    } catch (e) {
      failed(e);
    }
  }
  function createMesh(event: FormEvent<HTMLFormElement>) {
    const values = fields(event);
    try {
      const auto = values.get("auto") === "on";
      const topology = String(values.get("topology") ?? "full");
      if (topology !== "full" && topology !== "bipartite")
        throw new Error("Select a mesh type.");
      const mtu = auto ? Number(values.get("mtu")) : 0;
      if (!integer(mtu) || (auto && (mtu < 1280 || mtu > 9000)))
        throw new Error("MTU must be an integer between 1280 and 9000.");
      const autoOpenvpn = values.has("auto_openvpn");
      const openvpnMtu = Number(values.get("openvpn_mtu"));
      if (autoOpenvpn && !validOpenvpnMtu(openvpnMtu)) throw new Error(openvpnMtuError);
      start(
        "/admin/actions",
        {
          action: "create_mesh",
          name: checkedName(String(values.get("name"))),
          // Full meshes keep the legacy body; the server defaults to "full".
          ...(topology === "bipartite" ? { topology } : {}),
          auto_wireguard: auto,
          ...(autoOpenvpn ? { auto_openvpn: true, openvpn_family: values.get("openvpn_family"), openvpn_mtu: openvpnMtu } : {}),
          ...(auto && values.get("dedicated_wireguard") === "on" ? { dedicated_wireguard: true } : {}),
          auto_l2tp_v2: auto && values.get("auto_l2tp_v2") === "on",
          auto_l2tp_v3: auto && values.get("auto_l2tp_v3") === "on",
          ...(auto && values.get("auto_l2tp_v2_mtu") ? { auto_l2tp_v2_mtu: Number(values.get("auto_l2tp_v2_mtu")) } : {}),
          ...(auto && values.get("auto_l2tp_v3_mtu") ? { auto_l2tp_v3_mtu: Number(values.get("auto_l2tp_v3_mtu")) } : {}),
          ...(auto ? { wireguard_family: values.get("wireguard_family") } : {}),
          fec: auto && values.get("fec") === "on",
          faketcp: auto && values.get("faketcp") === "on",
          mtu,
        },
        topology === "bipartite" ? "Create A/B mesh group" : "Create mesh",
      );
    } catch (e) {
      failed(e);
    }
  }
  function createInvite(event: FormEvent<HTMLFormElement>) {
    const values = fields(event);
    try {
      const max = String(values.get("max"));
      const mesh = String(values.get("mesh"));
      const expiry = String(values.get("expiry"));
      const max_uses = !max || Number(max) === 0 ? null : Number(max);
      const target = mesh ? meshTarget(mesh) : null;
      const expires_at = expiry ? new Date(expiry).getTime() : null;
      if (
        max_uses !== null &&
        (!integer(max_uses) || max_uses < 1 || max_uses > 2147483647)
      )
        throw new Error(
          "Maximum uses must be 0 (unlimited), blank, or an integer from 1 to 2147483647.",
        );
      if (
        expires_at !== null &&
        (!integer(expires_at) || expires_at <= Date.now())
      )
        throw new Error("Expiry must be in the future (your local time).");
      start(
        "/admin/invites",
        {
          expires_at,
          max_uses,
          join_mesh: target?.mesh_id ?? null,
          ...(target?.group ? { group: target.group } : {}),
        },
        "Create invite",
      );
    } catch (e) {
      failed(e);
    }
  }
  // Resolves a mesh selection ("3", or "3:a" for group A of an A/B mesh, or a
  // separate group field) against the current inventory. A/B meshes require a
  // group; full meshes reject one so a stale form cannot target the wrong side.
  function meshTarget(value: string, groupField?: FormDataEntryValue | null) {
    const [id, scoped] = value.split(":");
    const mesh_id = Number(id);
    const group = scoped ?? (groupField ? String(groupField) : undefined);
    const mesh = /^\d+$/.test(id) ? data?.meshes.find((m) => m.id === mesh_id) : undefined;
    if (!mesh) throw new Error("Select an existing mesh.");
    if (mesh.topology === "bipartite") {
      if (group !== "a" && group !== "b")
        throw new Error(`Select group A or B of ${meshName(mesh_id)}.`);
      return { mesh_id, group: group as MeshGroup };
    }
    if (group !== undefined)
      throw new Error(`${meshName(mesh_id)} is a full-mesh group without A/B groups.`);
    return { mesh_id };
  }
  function addMembership(event: FormEvent<HTMLFormElement>) {
    const values = fields(event);
    try {
      const target = meshTarget(String(values.get("mesh") ?? ""), values.get("group"));
      const node_id = Number(values.get("node"));
      if (!integer(node_id) || !data?.nodes.some((n) => n.id === node_id))
        throw new Error("Select an existing mesh and node.");
      start(
        "/admin/actions",
        { action: "add_membership", ...target, node_id },
        `Add node #${node_id} to mesh ${meshRef(target.mesh_id, target.group)}`,
      );
    } catch (e) {
      failed(e);
    }
  }
  function confirmed(payload: object, label: string, warning: string) {
    if (pending || lock.current || loading) return;
    ask(label, warning, () => start("/admin/actions", payload, label));
  }
  function ask(label: string, warning: string, proceed: () => void) {
    setConfirmation({ label, warning, proceed });
  }
  const disabled = busy || !!pending || loading;
  const meshName = (id: number | null, group?: MeshGroup | null) =>
    id === null
      ? "Any mesh"
      : `${data?.meshes.find((m) => m.id === id)?.name ?? "Mesh"} · ${meshRef(id, group)}`;
  const nodeName = (id: number) =>
    `${data?.nodes.find((n) => n.id === id)?.name ?? "Node"} · #${id}`;

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <a className="skip" href="#main">
        Skip to content
      </a>
      <aside className="sidebar">
        <a className="brand" href="#main">
          <span className="logo" aria-hidden="true">
            c4
          </span>
          cat4igp<span className="edition">CONTROL ROOM</span>
        </a>
        <p className="eyebrow">Administration</p>
        <nav aria-label="Inventory views">
          <List disablePadding className="view-list">
            {tabs.map((t) => (
              <ListItem key={t} disablePadding>
                <ListItemButton
                  component="button"
                  type="button"
                  selected={tab === t}
                  aria-label={t}
                  aria-current={tab === t ? "page" : undefined}
                  onClick={() => {
                    setCode("");
                    setError("");
                    setTab(t);
                    setScope(undefined);
                  }}
                >
                  <ListItemText primary={t} />
                  <span className="view-count" aria-label={`${t} count`}>
                    {data?.[t.toLowerCase() as "nodes" | "meshes" | "invites" | "tunnels"].length ?? "—"}
                  </span>
                </ListItemButton>
              </ListItem>
            ))}
          </List>
        </nav>
      </aside>
      <div className="workspace">
        <header>
          <span>
            Network workspace <span className="separator">/</span> Administrator
          </span>
          <div className="actions">
            <IconAction
              label={`Switch to ${mode === "dark" ? "light" : "dark"} mode`}
              icon={mode === "dark" ? "light" : "dark"}
              onClick={toggleTheme}
            />
            {session === "in" ? (
              <IconAction
                label="Sign out"
                icon="logout"
                disabled={busy}
                onClick={() => void logout()}
              />
            ) : (
              <span className="tag">Secure cookie session</span>
            )}
          </div>
        </header>
        <main
          id="main"
          tabIndex={-1}
          aria-busy={session === "checking" || busy || loading}
        >
          <div className="page-heading">
            <div>
              <p className="eyebrow">cat4igp / management</p>
              <h1 ref={heading} tabIndex={-1}>
                {session === "in"
                  ? scope
                    ? `${scope.kind === "node" ? "Memberships" : "Members"} · ${scope.kind === "node" ? nodeName(scope.id) : meshName(scope.id)}`
                    : tab
                  : session === "checking"
                    ? "Restoring session"
                    : "Welcome back"}
              </h1>
              <p>
                {session === "in"
                  ? "Management inventory"
                  : "Sign in to your controller. Credentials stay out of browser storage."}
              </p>
            </div>
            {session === "in" && (
              <IconAction
                label="Refresh"
                icon="refresh"
                disabled={busy || loading}
                onClick={() => {
                  setError("");
                  void refresh();
                }}
              />
            )}
          </div>
          {error && (
            <Alert severity="error" className="banner" role="alert">
              {error}
            </Alert>
          )}
          {notice && (
            <Alert severity="success" className="banner" role="status">
              {notice}
            </Alert>
          )}
          {pending && (
            <Paper
              component="section"
              className="panel pending"
              aria-labelledby="pending-title"
            >
              <h2 id="pending-title">
                {busy ? "Awaiting confirmation" : "Unresolved action"} ·{" "}
                {pending.label}
              </h2>
              <p>
                The outcome may be unknown. Retry sends the identical body and
                idempotency key; it will not intentionally create a second
                operation. Identity: administrator:1.{" "}
                {session !== "in" && "Sign in as the same administrator first."}
              </p>
              <p>
                Cancel only forgets the retry, not the server operation.
                Switching views and signing out retain it; reloading or closing
                this tab loses it. Refresh inventory before starting again.
              </p>
              <div className="actions">
                <Button
                  variant="contained"
                  disabled={busy || session !== "in"}
                  onClick={() => void attempt(pending)}
                >
                  Retry same action
                </Button>
                <Button variant="outlined" disabled={busy} onClick={cancel}>
                  Cancel retry…
                </Button>
              </div>
            </Paper>
          )}
          {session === "checking" ? (
            <p role="status">Checking your session…</p>
          ) : session === "out" ? (
            <Login busy={busy} login={login} />
          ) : (
            <>
              <div className="metrics">
                {inventoryTabs.map((t) => (
                  <Paper className="metric" key={t}>
                    <span>{t}</span>
                    <strong>
                      {data ? (t === "Tunnels" ? data.tunnels.length + data.l2tp_tunnels.length + data.l2tp_v2_tunnels.length : data[t.toLowerCase() as "nodes" | "meshes" | "invites"].length) : "—"}
                    </strong>
                  </Paper>
                ))}
              </div>
              {loading && <p role="status">Loading server inventory…</p>}
              {!loading && !data && (
                <Paper component="section" className="panel">
                  <h2>Inventory unavailable</h2>
                  <p>
                    No cached inventory is shown. Retry using Refresh inventory.
                  </p>
                </Paper>
              )}
              {data && (
                <>
                  <Paper
                    component="section"
                    className="panel inventory"
                    aria-label={`${tab} inventory`}
                    aria-busy={loading}
                  >
                    <div className="section-heading">
                      <h2>{tab}</h2>
                    </div>
                    {scope ? (
                      <Memberships
                        key={`${scope.kind}-${scope.id}`}
                        scope={scope}
                        data={data}
                        disabled={disabled}
                        confirmed={confirmed}
                        addMembership={addMembership}
                        meshName={meshName}
                        nodeName={nodeName}
                        back={() => setScope(undefined)}
                      />
                    ) : tab === "Nodes" ? (
                      <Nodes
                        nodes={data.nodes}
                        disabled={disabled}
                        edit={setEditing}
                        manage={(id) => setScope({ kind: "node", id })}
                        confirmed={confirmed}
                        nodeName={nodeName}
                      />
                    ) : tab === "Meshes" ? (
                      <Meshes
                        meshes={data.meshes}
                        disabled={disabled}
                        confirmed={confirmed}
                        meshName={meshName}
                        manage={(id) => setScope({ kind: "mesh", id })}
                        save={(id, changes) => {
                          if (changes.name !== undefined) checkedName(changes.name);
                          start("/admin/actions", { action: "update_mesh", id, ...changes }, `Update ${meshName(id)}`);
                        }}
                      />
                    ) : tab === "Tunnels" ? (
                      <TunnelTabs data={data} disabled={disabled} confirmed={confirmed} meshName={meshName} nodeName={nodeName} />
                    ) : tab === "Invites" ? (
                      <Invites
                        invites={data.invites}
                        meshName={meshName}
                        disabled={disabled}
                        confirmed={confirmed}
                      />
                    ) : null}
                  </Paper>
                  {!scope && tab === "Meshes" && (
                    <CreateMesh disabled={disabled} createMesh={createMesh} />
                  )}
                  {tab === "Invites" && (
                    <CreateInvite
                      meshes={data.meshes}
                      meshName={meshName}
                      disabled={disabled}
                      createInvite={createInvite}
                    />
                  )}
                </>
              )}
              {code && (
                <InviteCode
                  code={code}
                  endpoints={data?.enrollment_endpoints}
                  failed={failed}
                  dismiss={() => setCode("")}
                />
              )}
              <section className="upcoming">
                <span className="tag">NOT AVAILABLE</span>
                <p>
                  Distributed server administration, transport rotation, observed
                    health, and password management are not available in standalone mode.
                </p>
              </section>
            </>
          )}
        </main>
        <footer>cat4igp control room</footer>
      </div>
      <RenameNode
        editing={editing}
        signedIn={session === "in"}
        disabled={disabled}
        close={() => setEditing(undefined)}
        rename={rename}
      />
      <Dialog
        open={!!confirmation}
        onClose={() => setConfirmation(undefined)}
        aria-labelledby="confirmation-title"
        aria-describedby="confirmation-warning"
        fullWidth
        maxWidth="sm"
      >
        <DialogTitle id="confirmation-title">
          {confirmation?.label}?
        </DialogTitle>
        <DialogContent>
          <DialogContentText
            id="confirmation-warning"
            sx={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
          >
            {confirmation?.warning}
          </DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button autoFocus onClick={() => setConfirmation(undefined)}>
            Cancel
          </Button>
          <Button
            variant="contained"
            disabled={busy || loading}
            onClick={() => {
              const proceed = confirmation?.proceed;
              setConfirmation(undefined);
              proceed?.();
            }}
          >
            Confirm
          </Button>
        </DialogActions>
      </Dialog>
    </ThemeProvider>
  );
}
