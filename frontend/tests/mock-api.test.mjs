import assert from "node:assert/strict";
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { createMockApi } from "../dev/mock-api.ts";
import { inventoryFrom } from "../src/api/inventory.ts";

const api = createMockApi();
const server = createServer(api.handle);
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}`;
let cookie = "";
async function call(path, body, key, expected = 200, session = cookie) {
  const response = await fetch(base + path, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      ...(session ? { Cookie: session } : {}),
      ...(body === undefined
        ? {}
        : { "Content-Type": "application/json", Origin: base }),
      ...(key ? { "Idempotency-Key": key } : {}),
    },
    body:
      body === undefined
        ? undefined
        : typeof body === "string"
          ? body
          : JSON.stringify(body),
  });
  assert.equal(response.status, expected, path);
  return { response, data: await response.json() };
}
const action = (body, key = randomUUID(), expected = 200) =>
  call("/admin/actions", body, key, expected);
const eventsPath = "/admin/inventory/events";
async function readEvents(session, signal) {
  const response = await fetch(base + eventsPath, {
    headers: { Cookie: session, Origin: base },
    signal,
  });
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /^text\/event-stream\b/);
  assert.equal(response.headers.get("access-control-allow-origin"), null);
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let pending = "";
  return async () => {
    while (!pending.includes("\n\n")) {
      const { value, done } = await reader.read();
      if (done) {
        assert.equal(pending, "", "event stream ended mid-event");
        return null;
      }
      pending += value;
    }
    const end = pending.indexOf("\n\n");
    const event = pending.slice(0, end);
    pending = pending.slice(end + 2);
    return event;
  };
}
try {
  await call("/admin/me", undefined, undefined, 401);
  await call(eventsPath, undefined, undefined, 401);
  await call(
    "/admin/login",
    { username: "administrator", password: "wrong" },
    undefined,
    401,
  );
  const login = await call("/admin/login", {
    username: "administrator",
    password: "demo-password",
  });
  assert.equal(login.data.subject, "administrator:1");
  const header = login.response.headers.get("set-cookie");
  assert.match(header, /HttpOnly/);
  assert.match(header, /SameSite=Strict/);
  assert.match(header, /Max-Age=900/);
  assert.doesNotMatch(header, /Secure|Domain=/);
  cookie = header.split(";")[0];
  await call("/admin/me");
  await call("/admin/me", undefined, undefined, 401, "");
  const inventory = inventoryFrom((await call("/admin/inventory")).data);
  assert.equal(inventory.nodes.length, 3);
  assert.doesNotMatch(JSON.stringify(inventory), /invite_code|demo-password/);
  assert.equal(inventory.tunnels[0].refresh_mode, "current");
  assert.equal(inventory.tunnels[0].peer1_answered, "Answered");
  assert.equal(inventory.tunnels[0].peer2_answered, "RejectedNoIpStack");
  const refresh = { action: "set_tunnel_refresh_mode", tunnel_id: 1, mode: "proxy" };
  const refreshKey = randomUUID();
  const refreshResult = (await action(refresh, refreshKey)).data;
  assert.deepEqual(refreshResult.affected_nodes, [1, 2]);
  assert.deepEqual((await action(refresh, refreshKey)).data, refreshResult);
  assert.equal(inventoryFrom((await call("/admin/inventory")).data).tunnels[0].refresh_mode, "proxy");
  assert.deepEqual((await action(refresh)).data.affected_nodes, []);
  await action({ ...refresh, mode: "dual_link" }, refreshKey, 409);
  await action({ ...refresh, mode: "invalid" }, randomUUID(), 400);
  await action({ ...refresh, mode: null }, randomUUID(), 400);
  await action({ ...refresh, tunnel_id: 999 }, randomUUID(), 404);
  await action({ ...refresh, extra: true }, randomUUID(), 400);
  await action({ action: "set_mesh_faketcp", id: 1, faketcp: true }, randomUUID(), 409);
  await action({ ...refresh, mode: "dual_link" });
  assert.equal(inventoryFrom((await call("/admin/inventory")).data).tunnels[0].refresh_mode, "dual_link");
  await action({ ...refresh, mode: "current" });
  assert.equal(inventoryFrom((await call("/admin/inventory")).data).tunnels[0].refresh_mode, "current");
  const l2tp = { action: "create_l2tp_tunnel", node_id_peer1: 1, node_id_peer2: 2, endpoint_peer1: "192.0.2.1", endpoint_peer2: "192.0.2.2", udp_port_peer1: 1701, udp_port_peer2: 1701, session_id_peer1: 1, session_id_peer2: 2, cookie_peer1: "0123456789abcdef", cookie_peer2: "fedcba9876543210", security_mode: "pure", wireguard_tunnel_id: null, mtu: 1500 };
  await action(l2tp);
  await action({ ...l2tp, security_mode: "wireguard", wireguard_tunnel_id: 1 });
  let l2tpRows = inventoryFrom((await call("/admin/inventory")).data).l2tp_tunnels;
  assert.deepEqual(l2tpRows.map(t => t.security_mode), ["pure", "wireguard"]);
  await action({ action: "delete_l2tp_tunnel", id: l2tpRows[0].id });
  l2tpRows = inventoryFrom((await call("/admin/inventory")).data).l2tp_tunnels;
  assert.equal(l2tpRows.length, 1);
  await action({ ...l2tp, cookie_peer1: "invalid" }, randomUUID(), 409);
  await action({ ...l2tp, mtu: 65478 }, randomUUID(), 409);
  const v2 = { action: "create_l2tp_v2_tunnel", node_id_peer1: 1, node_id_peer2: 2, endpoint_peer1: "192.0.2.1", endpoint_peer2: "192.0.2.2", udp_port_peer1: 1701, udp_port_peer2: 1702, address_peer1: "10.0.0.1", address_peer2: "10.0.0.2", secret: "a".repeat(32), mtu: 1500 };
  await action(v2);
  await action({ ...v2, mtu: 1501 }, randomUUID(), 409);
  await action({ ...v2, wireguard_tunnel_id: 1, mtu: 65000 });
  await action({ ...v2, wireguard_tunnel_id: 1, mtu: 65001 }, randomUUID(), 409);
  await action({ ...v2, wireguard_tunnel_id: 999 }, randomUUID(), 409);
  await action({ ...v2, node_id_peer2: 3, wireguard_tunnel_id: 1 }, randomUUID(), 409);
  const v2Rows = inventoryFrom((await call("/admin/inventory")).data).l2tp_v2_tunnels;
  assert.deepEqual(v2Rows.map(t => t.wireguard_tunnel_id), [null, 1]);
  assert.deepEqual([inventory.tunnels[0].id, ...l2tpRows.map(t => t.id), ...v2Rows.map(t => t.id)], [1, 3, 4, 5]);
  assert.equal(v2Rows[1].mtu, 65000);
  assert.ok(v2Rows.every(t => !("secret" in t)));
  await action({ action: "delete_l2tp_v2_tunnel", id: v2Rows[0].id });
  await action({ action: "delete_l2tp_v2_tunnel", id: v2Rows[1].id });
  await call("/admin/replicas", undefined, undefined, 404);
  await call("/admin/no-such-route", undefined, undefined, 404);
  await call("/admin/actions", "{", randomUUID(), 400);
  await call("/admin/actions", " ".repeat(4097), randomUUID(), 413);
  await action(
    { action: "rename_node", id: 999, name: "missing" },
    randomUUID(),
    404,
  );
  await action({ action: "rename_node", id: 1, name: "\n" }, randomUUID(), 409);
  await action(
    { action: "rename_node", id: 1, name: "x", extra: true },
    randomUUID(),
    400,
  );
  const key = randomUUID(),
    create = {
      action: "create_mesh",
      name: "Test",
      auto_wireguard: false,
      mtu: 0,
    };
  const first = (await action(create, key)).data;
  assert.deepEqual((await action(create, key)).data, first);
  await action({ ...create, name: "changed" }, key, 409);
  assert.equal(api.state.inventory.meshes.length, 2);
  assert.equal(api.state.inventory.meshes.at(-1).fec, false);
  assert.equal(api.state.inventory.meshes.at(-1).auto_openvpn, false);
  assert.equal(api.state.inventory.meshes.at(-1).faketcp, false);
  const mtuKey = randomUUID();
  const mtuAction = { action: "set_mesh_mtu", id: 1, mtu: 1380 };
  const mtuResult = (await action(mtuAction, mtuKey)).data;
  assert.deepEqual(mtuResult.affected_nodes, [1, 2]);
  assert.deepEqual((await action(mtuAction, mtuKey)).data, mtuResult);
  const mtuInventory = inventoryFrom((await call("/admin/inventory")).data);
  assert.equal(mtuInventory.meshes[0].mtu, 1380);
  assert.equal(mtuInventory.tunnels.find(t => t.id === 1).mtu, 1420);
  assert.equal(mtuInventory.tunnels.find(t => t.intents.some(i => i.mesh_id === 1)).mtu, 1380);
  assert.deepEqual((await action(mtuAction)).data.affected_nodes, []);
  await action({ ...mtuAction, mtu: 1400 }, mtuKey, 409);
  for (const mtu of [1279, 9001, 1380.5, "1380", null])
    await action({ ...mtuAction, mtu }, randomUUID(), 409);
  await action({ ...mtuAction, id: first.mesh_id }, randomUUID(), 409);
  await action({ ...mtuAction, id: 999 }, randomUUID(), 404);
  await action({ ...mtuAction, extra: true }, randomUUID(), 400);
  const sharing = { action: "set_mesh_wireguard_sharing", id: 1, dedicated_wireguard: true };
  const meshLink = () => api.state.inventory.tunnels.find(t => t.intents.some(i => i.mesh_id === 1));
  const manual = { action: "create_wireguard_tunnel", node_id_peer1: 2, node_id_peer2: 1, ipv6: false, mtu: 1380 };
  const original = meshLink().id;
  await action(manual);
  await action(sharing);
  assert.equal(inventoryFrom((await call("/admin/inventory")).data).meshes[0].dedicated_wireguard, true);
  const dedicated = meshLink().id;
  assert.notEqual(dedicated, original);
  assert.deepEqual(meshLink().intents, [{ kind: "mesh", mesh_id: 1 }]);
  assert.deepEqual((await action(sharing)).data.affected_nodes, []);
  await action({ ...sharing, dedicated_wireguard: false });
  assert.equal(meshLink().id, original);
  assert.ok(!api.state.inventory.tunnels.some(t => t.id === dedicated));
  await action({ action: "remove_tunnel_intent", tunnel_id: original, kind: "manual" });
  await action({ ...sharing, id: first.mesh_id }, randomUUID(), 409);
  const beforeEdit = structuredClone(api.state.inventory);
  const editMesh = { action: "update_mesh", id: 1, name: "Edited", mtu: 1390, dedicated_wireguard: true, fec: true, faketcp: true };
  await action({ ...editMesh, mtu: 1279 }, randomUUID(), 409);
  assert.deepEqual(api.state.inventory, beforeEdit);
  await action(editMesh);
  const edited = inventoryFrom((await call("/admin/inventory")).data).meshes[0];
  assert.deepEqual([edited.name, edited.mtu, edited.dedicated_wireguard, edited.fec, edited.faketcp], ["Edited", 1390, true, true, true]);
  assert.equal(meshLink().mtu, 1390);
  await action({ ...editMesh, name: beforeEdit.meshes[0].name, mtu: 1380, dedicated_wireguard: false, fec: false, faketcp: false });
  const fecKey = randomUUID();
  const fecAction = { action: "set_mesh_fec", id: 1, fec: true };
  const fecResult = (await action(fecAction, fecKey)).data;
  assert.deepEqual((await action(fecAction, fecKey)).data, fecResult);
  assert.equal(
    inventoryFrom((await call("/admin/inventory")).data).meshes[0].fec,
    true,
  );
  await action({ ...fecAction, fec: false }, fecKey, 409);
  await action({ ...fecAction, fec: "true" }, randomUUID(), 409);
  await action({ ...fecAction, id: first.mesh_id }, randomUUID(), 409);
  await action({ ...fecAction, extra: true }, randomUUID(), 400);
  const fecMesh = (
    await action({
      ...create,
      name: "FEC",
      auto_wireguard: true,
      mtu: 1420,
      fec: true,
    })
  ).data;
  assert.equal(
    api.state.inventory.meshes.find((m) => m.id === fecMesh.mesh_id).fec,
    true,
  );
  await action({ ...create, fec: true }, randomUUID(), 409);
  const fakeAction = { action: "set_mesh_faketcp", id: 1, faketcp: true };
  const fakeKey = randomUUID();
  const fakeResult = (await action(fakeAction, fakeKey)).data;
  assert.deepEqual((await action(fakeAction, fakeKey)).data, fakeResult);
  assert.equal(inventoryFrom((await call("/admin/inventory")).data).meshes[0].faketcp, true);
  const meshRefresh = { ...refresh, tunnel_id: meshLink().id };
  await action({ ...meshRefresh, mode: "proxy" }, randomUUID(), 409);
  assert.equal(inventoryFrom((await call("/admin/inventory")).data).tunnels.find(t => t.id === meshRefresh.tunnel_id).refresh_mode ?? "current", "current");
  await action({ ...meshRefresh, mode: "dual_link" });
  await action({ ...meshRefresh, mode: "current" });
  await action({ ...fakeAction, faketcp: false }, fakeKey, 409);
  await action({ ...fakeAction, faketcp: "true" }, randomUUID(), 409);
  await action({ ...fakeAction, id: first.mesh_id }, randomUUID(), 409);
  await action({ ...create, faketcp: true }, randomUUID(), 409);
  await action({ ...fakeAction, faketcp: false });
  await action({ action: "delete_mesh", id: fecMesh.mesh_id });
  await action({ action: "rename_node", id: 1, name: "renamed" });
  assert.equal(api.state.inventory.nodes[0].name, "renamed");
  const renameMesh = {
    action: "rename_mesh",
    id: first.mesh_id,
    name: "after",
  };
  const renameKey = randomUUID();
  const beforeRename = structuredClone(api.state.inventory);
  await action(renameMesh, renameKey);
  await action(renameMesh, renameKey);
  beforeRename.meshes.find((m) => m.id === first.mesh_id).name = "after";
  assert.deepEqual(api.state.inventory, beforeRename);
  await action({ ...renameMesh, name: "conflict" }, renameKey, 409);
  for (const name of [" ", "\n", "é".repeat(129)])
    await action({ ...renameMesh, name }, randomUUID(), 409);
  await action({ ...renameMesh, id: 999 }, randomUUID(), 404);
  await action({ ...renameMesh, extra: true }, randomUUID(), 400);
  await action({
    action: "add_membership",
    mesh_id: first.mesh_id,
    node_id: 3,
  });
  await action({
    action: "remove_membership",
    mesh_id: first.mesh_id,
    node_id: 3,
  });
  assert.ok(
    !api.state.inventory.memberships.some((m) => m.mesh_id === first.mesh_id),
  );
  const inviteKey = randomUUID(),
    invite = { expires_at: null, max_uses: 2, join_mesh: first.mesh_id };
  const issued = (await call("/admin/invites", invite, inviteKey)).data;
  assert.match(issued.invite_code, /^demo-invite-/);
  assert.deepEqual(
    (await call("/admin/invites", invite, inviteKey)).data,
    issued,
  );
  const standaloneKey = randomUUID();
  const standalone = { ...invite, join_mesh: null };
  await call("/admin/invites", standalone, standaloneKey);
  const invalidatedId = api.state.inventory.invites.at(-1).id;
  const beforeInvalidate = structuredClone(api.state.inventory);
  const invalidate = { action: "invalidate_invite", id: invalidatedId };
  const invalidateKey = randomUUID();
  const invalidation = (await action(invalidate, invalidateKey)).data;
  assert.deepEqual(
    (await action(invalidate, invalidateKey)).data,
    invalidation,
  );
  beforeInvalidate.invites = beforeInvalidate.invites.filter(
    (i) => i.id !== invalidatedId,
  );
  assert.deepEqual(api.state.inventory, beforeInvalidate);
  const invalidated = await call(
    "/admin/invites",
    standalone,
    standaloneKey,
    409,
  );
  assert.equal(invalidated.data.message, "invite invalidated by administrator");
  assert.ok(!Object.hasOwn(invalidated.data, "invite_code"));
  await action(invalidate, randomUUID(), 404);
  await action({ ...invalidate, id: 0 }, randomUUID(), 409);
  await action({ ...invalidate, extra: true }, randomUUID(), 400);
  await action({ ...invalidate, id: 1 }, invalidateKey, 409);
  assert.deepEqual(
    (await call("/admin/invites", invite, inviteKey)).data,
    issued,
  );
  await action({ action: "delete_mesh", id: first.mesh_id });
  await call("/admin/invites", invite, inviteKey, 409);
  await action({
    action: "remove_tunnel_intent",
    tunnel_id: 1,
    kind: "manual",
  });
  await action({
    action: "remove_tunnel_intent",
    tunnel_id: 1,
    kind: "legacy",
  });
  assert.equal(api.state.inventory.tunnels.length, 1);
  assert.deepEqual(api.state.inventory.tunnels[0].intents, [{kind: "mesh", mesh_id: 1}]);
  await action({ action: "remove_membership", mesh_id: 1, node_id: 2 });
  assert.equal(api.state.inventory.tunnels.length, 0);
  inventoryFrom((await call("/admin/inventory")).data);
  const abCreate = { action: "create_mesh", name: "A/B", topology: "bipartite", auto_wireguard: false, mtu: 0 };
  await action({ ...abCreate, topology: "star" }, randomUUID(), 400);
  const ab = (await action(abCreate)).data.mesh_id;
  assert.equal(inventoryFrom((await call("/admin/inventory")).data).meshes.find(m => m.id === ab).topology, "bipartite");
  await action({ action: "update_mesh", id: ab, topology: "full" }, randomUUID(), 400);
  const join = { action: "add_membership", mesh_id: ab, node_id: 1 };
  await action(join, randomUUID(), 400);
  await action({ ...join, group: "c" }, randomUUID(), 400);
  await action({ ...join, group: "a" });
  await action({ ...join, group: "a" });
  await action({ ...join, group: "b" }, randomUUID(), 409);
  await action({ ...join, node_id: 2, group: "b" });
  await action({ action: "add_membership", mesh_id: 1, node_id: 1, group: "a" }, randomUUID(), 400);
  await action({ action: "remove_membership", mesh_id: ab, node_id: 2, group: "b" }, randomUUID(), 400);
  await call("/admin/invites", { expires_at: null, max_uses: null, join_mesh: ab }, randomUUID(), 400);
  await call("/admin/invites", { expires_at: null, max_uses: null, join_mesh: null, group: "a" }, randomUUID(), 400);
  await call("/admin/invites", { expires_at: null, max_uses: null, join_mesh: ab, group: "b" }, randomUUID());
  const abInventory = inventoryFrom((await call("/admin/inventory")).data);
  assert.deepEqual(abInventory.memberships.filter(m => m.mesh_id === ab).map(m => [m.node_id, m.group]), [[1, "a"], [2, "b"]]);
  assert.equal(abInventory.invites.at(-1).group, "b");
  const broken = (edit) => { const copy = structuredClone(abInventory); edit(copy); return () => inventoryFrom(copy); };
  assert.throws(broken(i => { i.memberships.find(m => m.mesh_id === ab).group = null; }), /mesh group/);
  assert.throws(broken(i => { i.memberships.find(m => m.mesh_id === 1).group = "a"; }), /mesh group/);
  assert.throws(broken(i => { delete i.invites.at(-1).group; }), /mesh group/);
  assert.throws(broken(i => { i.meshes[0].topology = "star"; }), /Invalid inventory/);
  assert.throws(broken(i => { i.invites.at(-1).mesh_id = null; }), /Invalid inventory/);
  inventoryFrom({ ...abInventory, meshes: abInventory.meshes.filter(m => m.id !== ab).map(({ topology: _, ...m }) => m),
    memberships: abInventory.memberships.filter(m => m.mesh_id !== ab).map(({ group: _, ...m }) => m), invites: [] });
  const updateAb = (changes, expected = 200) => action({ action: "update_mesh", id: ab, ...changes }, randomUUID(), expected);
  const abState = async () => inventoryFrom((await call("/admin/inventory")).data);
  const abLinks = state => state.tunnels.filter(t => t.intents.some(i => i.kind === "mesh" && i.mesh_id === ab));
  await action({ ...join, node_id: 3, group: "a" });
  const disabled = await abState();
  await updateAb({ auto_wireguard: "true" }, 400);
  await updateAb({ wireguard_family: "ipv4" }, 409);
  await updateAb({ auto_l2tp_v2: true }, 409);
  await updateAb({ auto_wireguard: true, auto_l2tp_v3: true, auto_l2tp_v3_mtu: 65478 }, 409);
  assert.deepEqual(await abState(), disabled);

  await action({ ...manual, mtu: 1420, ipv6: true });
  const manualV6 = (await abState()).tunnels.find(t => t.ipv6);
  const another = (await action({ ...abCreate, name: "Another owner", topology: "full", auto_wireguard: true, mtu: 1420, wireguard_family: "ipv6" })).data.mesh_id;
  for (const node_id of [1, 2]) await action({ action: "add_membership", mesh_id: another, node_id });
  await updateAb({ auto_wireguard: true, wireguard_family: "ipv4", auto_l2tp_v2: true, auto_l2tp_v2_mtu: 2000, auto_l2tp_v3: true, auto_l2tp_v3_mtu: 3000 });
  const enabled = await abState();
  const v4 = abLinks(enabled);
  assert.deepEqual(v4.map(t => [t.node_id_peer1, t.node_id_peer2, t.ipv6, t.mtu]), [[1, 2, false, 1420], [2, 3, false, 1420]]);
  const policy = state => state.meshes.find(m => m.id === ab);
  assert.deepEqual([policy(enabled).auto_l2tp_v2_mtu, policy(enabled).auto_l2tp_v3_mtu], [2000, 3000]);
  assert.deepEqual(enabled.l2tp_tunnels, []);
  assert.deepEqual(enabled.l2tp_v2_tunnels, []);

  await updateAb({ wireguard_family: "both", auto_l2tp_v2_mtu: 2100, auto_l2tp_v3: true });
  const expanded = await abState();
  assert.deepEqual(abLinks(expanded).filter(t => !t.ipv6), v4);
  const v6 = abLinks(expanded).filter(t => t.ipv6);
  assert.equal(v6.length, 2);
  assert.deepEqual(v6.find(t => t.id === manualV6.id).intents, [
    { kind: "manual", mesh_id: null }, { kind: "mesh", mesh_id: another }, { kind: "mesh", mesh_id: ab },
  ]);
  const privateV6 = v6.find(t => t.id !== manualV6.id);
  assert.deepEqual([privateV6.node_id_peer1, privateV6.node_id_peer2], [2, 3]);
  assert.deepEqual([policy(expanded).auto_l2tp_v2_mtu, policy(expanded).auto_l2tp_v3, policy(expanded).auto_l2tp_v3_mtu], [2100, true, undefined]);
  await action({ ...l2tp, node_id_peer1: 2, node_id_peer2: 3, security_mode: "wireguard", wireguard_tunnel_id: privateV6.id });

  await updateAb({ wireguard_family: "ipv4", auto_l2tp_v3: false });
  const reduced = await abState();
  assert.deepEqual(abLinks(reduced), v4);
  assert.equal(reduced.tunnels.some(t => t.id === privateV6.id), false);
  assert.deepEqual(reduced.tunnels.find(t => t.id === manualV6.id).intents, [{ kind: "manual", mesh_id: null }, { kind: "mesh", mesh_id: another }]);
  assert.deepEqual(reduced.l2tp_tunnels, []);
  assert.equal(policy(reduced).auto_l2tp_v3, false);
  await updateAb({ dedicated_wireguard: true, fec: true, faketcp: true });
  await updateAb({ auto_wireguard: false, mtu: 1420 }, 409);
  await updateAb({ auto_wireguard: false });
  const switchedOff = await abState();
  assert.deepEqual(abLinks(switchedOff), []);
  const off = policy(switchedOff);
  assert.deepEqual([off.auto_wireguard, off.mtu, off.wireguard_family, off.fec, off.faketcp, off.dedicated_wireguard, off.auto_l2tp_v2, off.auto_l2tp_v2_mtu], [false, 0, "both", false, false, false, false, undefined]);
  assert.deepEqual(switchedOff.memberships, enabled.memberships);
  await action({ action: "update_mesh", id: another, auto_wireguard: false });
  assert.deepEqual((await abState()).tunnels.find(t => t.id === manualV6.id).intents, [{ kind: "manual", mesh_id: null }]);
  await action({ action: "delete_mesh", id: another });
  await action({ action: "delete_wireguard_tunnel", tunnel_id: manualV6.id });
  await action({ action: "delete_mesh", id: ab });
  assert.ok(!api.state.inventory.memberships.some(m => m.mesh_id === ab) && !api.state.inventory.invites.some(i => i.mesh_id === ab));
  const pin = byte => Array(32).fill(byte).join(":");
  const openvpn = { action: "create_openvpn_tunnel", listener_node_id: 1, dialer_node_id: 2, link: {
    listener_bind: "0.0.0.0:51820", endpoint: "vpn.example.test:1194", device: "tap",
    listener_address: "169.254.1.0", dialer_address: "169.254.1.1", mtu: 9000,
  } };
  const firstNode = api.state.inventory.nodes.find(n => n.id === 1);
  const secondNode = api.state.inventory.nodes.find(n => n.id === 2);
  assert.throws(broken(i => { i.nodes[0].openvpn_listener_ports = { ipv4: [0] }; }), /Invalid inventory/);
  assert.throws(broken(i => { i.meshes[0].openvpn_family = "dual"; }), /Invalid inventory/);
  for (const offer of [
    { local_port: 0, endpoint: "203.0.113.5:4194" },
    { local_port: 51820, endpoint: "[2001:db8::5]:4194" },
    { local_port: 51820, endpoint: "203.0.113.5:65536" },
    { local_port: 51820, endpoint: "203.0.113.256:4194" },
  ]) {
    assert.throws(broken(i => { i.nodes[0].openvpn_listener_ports = { tcp_ipv4: [offer] }; }), /Invalid inventory/);
  }
  assert.throws(broken(i => { i.nodes[0].client_version = 123; }), /Invalid inventory/);
  await action({ ...openvpn, link: { ...openvpn.link, listener_bind: "0.0.0.0:65536" } }, randomUUID(), 400);
  delete firstNode.openvpn_listener_ports;
  for (const mtu of [1279, 9001, 1500.5]) {
    await action({ ...openvpn, link: { ...openvpn.link, mtu } }, randomUUID(), 409);
  }
  await action({ ...openvpn, link: { ...openvpn.link, mtu: 1280 } });
  const minimumManual = api.state.inventory.openvpn_tunnels.at(-1);
  assert.equal(minimumManual.mtu, 1280);
  await action({ action: "delete_openvpn_tunnel", id: minimumManual.id });
  await action(openvpn);
  await action({ ...openvpn, link: { ...openvpn.link, listener_address: "169.254.1.6", dialer_address: "169.254.1.7" } }, randomUUID(), 409);
  const saved = () => inventoryFrom(api.state.inventory).openvpn_tunnels[0];
  assert.equal(saved().mtu, 9000);
  assert.equal(saved().listener_fingerprint, pin("01"));
  assert.equal(saved().dialer_fingerprint, pin("02"));
  api.state.inventory.nodes.find(n => n.id === 1).features.openvpn.fingerprint = pin("03");
  assert.equal(saved().listener_fingerprint, pin("01"));
  await action({ action: "update_openvpn_pins", id: saved().id, fingerprints: [pin("01"), pin("02")] }, randomUUID(), 409);
  assert.equal(saved().listener_fingerprint, pin("01"));
  await action({ action: "update_openvpn_pins", id: saved().id, fingerprints: [pin("03"), pin("02")] });
  assert.equal(saved().listener_fingerprint, pin("03"));

  // Two equipped A-side nodes do not connect to each other; either can listen across A/B.
  const third = api.state.inventory.nodes.find(n => n.id === 3);
  third.features.openvpn = { role: "client", fingerprint: pin("04") };
  third.features.openvpn_reachability = { ipv4: { ip: "203.0.113.30", configured: false } };
  third.openvpn_listener_ports = { ipv4: [51820], tcp_ipv4: [{ local_port: 51820, endpoint: "203.0.113.33:4194" }] };
  secondNode.openvpn_listener_ports = {
    ipv4: [51820], ipv6: [51822, 51824, 51825],
    tcp_ipv6: [{ local_port: 51825, endpoint: "[2001:db8::25]:4195" }],
  };
  const manualOpenvpn = structuredClone(saved());
  await action({ ...abCreate, openvpn_family: "ipv6" }, randomUUID(), 400);
  await action({ ...abCreate, auto_openvpn: true, openvpn_family: "dual" }, randomUUID(), 400);
  await action({ ...abCreate, openvpn_mtu: 9000 }, randomUUID(), 400);
  for (const openvpn_mtu of [1279, 9001, 1500.5, null]) {
    await action({ ...abCreate, auto_openvpn: true, openvpn_mtu }, randomUUID(), 400);
  }
  const automaticMesh = (await action({ ...abCreate, name: "Automatic OpenVPN", auto_openvpn: true })).data.mesh_id;
  const automaticPolicy = api.state.inventory.meshes.find(m => m.id === automaticMesh);
  assert.equal(automaticPolicy.openvpn_family, "both");
  assert.equal(automaticPolicy.openvpn_mtu, 1500);
  delete automaticPolicy.openvpn_family; // Legacy enabled policy.
  delete automaticPolicy.openvpn_mtu;
  const autoJoin = (node_id, group) => action({ action: "add_membership", mesh_id: automaticMesh, node_id, group });
  const autoRemove = node_id => action({ action: "remove_membership", mesh_id: automaticMesh, node_id });
  const autoToggle = auto_openvpn => action({ action: "update_mesh", id: automaticMesh, auto_openvpn });
  const autoFamily = openvpn_family => action({ action: "update_mesh", id: automaticMesh, openvpn_family });
  const autoMtu = (openvpn_mtu, expected = 200) => action({ action: "update_mesh", id: automaticMesh, openvpn_mtu }, randomUUID(), expected);
  const openvpnRows = async () => inventoryFrom((await call("/admin/inventory")).data).openvpn_tunnels;
  const managedRows = async () => (await openvpnRows()).filter(t => t.mesh_managed);
  await autoJoin(1, "a");
  await autoJoin(3, "a");
  assert.deepEqual(await openvpnRows(), [manualOpenvpn]);
  await autoJoin(2, "b");
  const managed = await managedRows();
  assert.deepEqual(managed.map(t => [t.listener_node_id, t.dialer_node_id, t.listener_bind, t.endpoint, t.device, t.mtu]), [
    [2, 1, "0.0.0.0:51820", "198.51.100.20:51820", "tun", 1500],
    [2, 1, "[::]:51822", "[2001:db8::20]:51822", "tun", 1500],
    [3, 2, "0.0.0.0:51820", "203.0.113.33:4194", "tun", 1500],
    [2, 3, "[::]:51824", "[2001:db8::20]:51824", "tun", 1500],
  ]);
  assert.deepEqual(managed.map(t => [t.listener_address, t.dialer_address]), [
    ["169.254.1.2", "169.254.1.3"], ["169.254.1.4", "169.254.1.5"],
    ["169.254.1.6", "169.254.1.7"], ["169.254.1.8", "169.254.1.9"],
  ]);
  await action({ action: "delete_openvpn_tunnel", id: managed[0].id }, randomUUID(), 409);
  await action({ ...openvpn, link: { ...openvpn.link, listener_bind: "0.0.0.0:51821",
    listener_address: managed[0].listener_address, dialer_address: managed[0].dialer_address } }, randomUUID(), 409);
  const translated = managed[2];
  third.openvpn_listener_ports.tcp_ipv4[0].endpoint = "203.0.113.34:4196";
  await autoToggle(true);
  assert.deepEqual((await managedRows()).find(t => t.id === translated.id), translated);
  third.openvpn_listener_ports = { ipv4: [51821], unavailable: [51820] };
  await autoToggle(true);
  assert.equal((await managedRows()).find(t => t.id === translated.id).endpoint, "203.0.113.30:51821");
  await autoRemove(3);
  assert.deepEqual(await managedRows(), managed.slice(0, 2));
  await autoMtu(1279, 400);
  await autoMtu(9001, 400);
  const jumbo = await autoMtu(9000);
  assert.deepEqual(jumbo.data.affected_nodes.sort(), [1, 2]);
  assert.deepEqual(await managedRows(), managed.slice(0, 2).map(t => ({ ...t, mtu: 9000 })));
  const sharedMesh = (await action({ ...abCreate, name: "Shared OpenVPN owner", topology: "full", auto_openvpn: true, openvpn_family: "ipv6", openvpn_mtu: 1280 })).data.mesh_id;
  secondNode.openvpn_listener_ports.ipv6 = [51822];
  for (const node_id of [1, 2]) await action({ action: "add_membership", mesh_id: sharedMesh, node_id });
  const listener = api.state.inventory.nodes.find(n => n.id === 2);
  listener.features.openvpn.fingerprint = pin("05");
  const shared = { ...managed[1], mtu: 1280 };
  const jumboV4 = { ...managed[0], mtu: 9000 };
  assert.deepEqual(await managedRows(), [jumboV4, shared]);
  assert.deepEqual((await autoMtu(9000)).data.affected_nodes, []);
  await action({ action: "update_mesh", id: sharedMesh, auto_openvpn: false });
  assert.deepEqual(await managedRows(), [jumboV4, { ...shared, mtu: 9000 }]);
  await action({ action: "update_mesh", id: sharedMesh, auto_openvpn: true, openvpn_family: "ipv6", openvpn_mtu: 1280 });
  await autoFamily("ipv4");
  assert.equal(automaticPolicy.openvpn_mtu, 9000);
  assert.deepEqual(await managedRows(), [jumboV4, shared]);
  await autoFamily("ipv6");
  assert.deepEqual(await managedRows(), [shared]);
  await action({ action: "update_mesh", id: automaticMesh, auto_openvpn: false, openvpn_mtu: 1500 }, randomUUID(), 400);
  await autoToggle(false);
  assert.equal(Object.hasOwn(automaticPolicy, "openvpn_family"), false);
  assert.equal(Object.hasOwn(automaticPolicy, "openvpn_mtu"), false);
  await autoMtu(9000, 400);
  await action({ action: "update_mesh", id: automaticMesh, openvpn_family: "ipv4" }, randomUUID(), 400);
  assert.deepEqual(await managedRows(), [shared]);
  await action({ action: "update_openvpn_pins", id: shared.id, fingerprints: [pin("05"), pin("03")] });
  assert.deepEqual(await managedRows(), [{ ...shared, listener_fingerprint: pin("05") }]);
  await action({ action: "delete_mesh", id: sharedMesh });
  assert.deepEqual(await openvpnRows(), [manualOpenvpn]);
  secondNode.openvpn_listener_ports = { ipv4: [], ipv6: [] };
  await autoToggle(true);
  assert.equal(automaticPolicy.openvpn_family, "both");
  assert.equal(automaticPolicy.openvpn_mtu, 1500);
  assert.deepEqual(await managedRows(), []);
  secondNode.openvpn_listener_ports.ipv6 = [51822];
  await autoToggle(false);
  await autoToggle(true);
  assert.deepEqual((await managedRows()).map(t => [t.listener_node_id, t.dialer_node_id, t.mtu]), [[2, 1, 1500]]);
  secondNode.openvpn_listener_ports = { ipv6: [51822, 51824], unavailable: [51822] };
  await autoToggle(true);
  assert.deepEqual((await managedRows()).map(t => t.endpoint), ["[2001:db8::20]:51824"]);
  delete secondNode.features.openvpn_reachability;
  secondNode.openvpn_listener_ports = { ipv6: [51826], tcp_ipv6: [{ local_port: 51826, endpoint: "[2001:db8::26]:4196" }] };
  await autoToggle(true);
  assert.deepEqual((await managedRows()).map(t => [t.listener_bind, t.endpoint]), [["[::]:51826", "[2001:db8::26]:4196"]]);
  await action({ action: "delete_mesh", id: automaticMesh });
  await action({ action: "delete_node", id: 3 });
  assert.deepEqual(await openvpnRows(), [manualOpenvpn]);

  const other = await call(
    "/admin/login",
    { username: "administrator", password: "demo-password" },
    undefined,
    200,
    "",
  );
  const otherCookie = other.response.headers.get("set-cookie").split(";")[0];
  const streams = new AbortController();
  try {
    const signal = AbortSignal.any([streams.signal, AbortSignal.timeout(5000)]);
    const crossOrigin = await fetch(base + eventsPath, {
      headers: { Cookie: cookie, Origin: "https://example.invalid" },
      signal,
    });
    assert.equal(crossOrigin.status, 403);
    await crossOrigin.body.cancel();
    const next = await readEvents(cookie, signal);
    const nextOther = await readEvents(otherCookie, signal);

    const update = { action: "rename_node", id: 1, name: "Live mock node" };
    const updateKey = randomUUID();
    await call("/admin/actions", { ...update, id: 999 }, randomUUID(), 404, otherCookie);
    await call("/admin/actions", update, updateKey, 200, otherCookie);
    assert.equal(await next(), "event: inventory\ndata: {}");
    assert.equal(await nextOther(), "event: inventory\ndata: {}");
    const updated = (await call("/admin/inventory")).data;
    assert.equal(updated.nodes.find((node) => node.id === 1).name, update.name);
    await call("/admin/actions", update, updateKey, 200, otherCookie);
    const newInvite = { expires_at: null, max_uses: null, join_mesh: null };
    await call("/admin/invites", newInvite, randomUUID(), 200, otherCookie);
    assert.equal(await next(), "event: inventory\ndata: {}");
    assert.equal(await nextOther(), "event: inventory\ndata: {}");

    await call("/admin/logout", {});
    assert.equal(await next(), "event: session-expired\ndata: {}");
    assert.equal(await next(), null);
    await call("/admin/me", undefined, undefined, 401);
    await call("/admin/me", undefined, undefined, 200, otherCookie);
    const otherToken = otherCookie.split("=")[1];
    api.state.sessions.set(otherToken, Date.now() - 1);
    await call("/admin/me", undefined, undefined, 401, otherCookie);
    assert.equal(await nextOther(), "event: session-expired\ndata: {}");
    assert.equal(await nextOther(), null);
  } finally {
    streams.abort();
  }
  console.log("Mock API checks passed");
} finally {
  await new Promise((resolve, reject) =>
    server.close((e) => (e ? reject(e) : resolve())),
  );
}
