#!/usr/bin/env python3
"""Exercise MTU-only Admin writes against a fresh local controller under control/admin load.

Build the control-only peer: cargo build --locked -p cat4igp-server --example mesh_mtu_control
Run: python3 server/tests/mesh_mtu_workload.py --image ghcr.io/badaimweeb/cat4igp-server:v0.3.1
For a candidate, replace --image with --server /path/to/cat4igp-server (or another local image).
The fixture moves 1420→1280, reusing IPv4 links and creating IPv6 links. A read-only
SQLite receipt probe estimates the commit boundary; drain is client-observed
completion of requests that were in flight at that boundary, not queue depth.
Heartbeats are authenticated WireGuardStats writes to retained tunnel IDs; snapshots
are decrypted and authenticated by the control peers. HTTP uses localhost mode.
Docker mode requires a local Linux Docker engine with host networking. No external target is accepted.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import ipaddress
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from tempfile import TemporaryDirectory

from https_management import ROOT, port, secret_file, stop

TARGET_MTU = 1280
STAGES = ("[mesh-mutation]", "[baseline-mesh]", "[mesh-wireguard]", "[baseline-wireguard]")


def now_us():
    return time.time_ns() // 1000


def milliseconds(value):
    return round(value / 1000, 3)


class Admin:
    def __init__(self, port):
        self.port = port
        self.cookie = None

    def request(self, path, body=None, key=None):
        headers = {"Origin": f"http://localhost:{self.port}"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = key or secrets.token_hex(16)
        conn = http.client.HTTPConnection("localhost", self.port, timeout=20)
        try:
            conn.request("POST" if body is not None else "GET", path if path.startswith("/") else "/admin/" + path,
                         None if body is None else json.dumps(body), headers)
            response = conn.getresponse()
            return response.status, response.getheader("Set-Cookie"), response.read()
        finally:
            conn.close()

    def api(self, path, body=None, key=None):
        status, cookie, data = self.request(path, body, key)
        if status != 200:
            raise RuntimeError(f"Admin {path}: HTTP {status}: {data.decode(errors='replace')}")
        if path == "login":
            self.cookie = cookie.split(";", 1)[0]
        return json.loads(data)

    def action(self, action, **body):
        return self.api("actions", {"action": action, **body})


def wait_for(check, process, detail, timeout=30):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError(f"controller exited while waiting for {detail}")
        result = check()
        if result:
            return result
        time.sleep(0.01)
    raise TimeoutError(f"waiting for {detail}")


def setup_controller(args, directory, cleanup):
    admin_port = port()
    control_port = port()
    while control_port == admin_port:
        control_port = port()
    credentials = {"username": "administrator", "password": secrets.token_urlsafe(32)}
    psk = '/key/swarm/psk/1.0.0/\n/base16/\n' + secrets.token_hex(32)
    secret_file(directory / "bootstrap.json", credentials)
    secret_file(directory / "jwt.json", {"origin": f"http://localhost:{admin_port}",
                "issuer": "mesh-workload", "audience": "mesh-workload", "active": "local",
                "keys": {"local": secrets.token_hex(32)}})
    (directory / "psk").touch(mode=0o600)
    (directory / "psk").write_text(psk)
    mount = Path("/data") if args.image else directory
    env = {"DATABASE_URL": str(mount / "controller.db"), "BIND_HOST_PORT": f"127.0.0.1:{admin_port}",
           "CONTROL_BIND_MULTIADDR": f"/ip4/127.0.0.1/tcp/{control_port}",
           "ADMIN_JWT_CONFIG_FILE": str(mount / "jwt.json"),
           "ADMIN_BOOTSTRAP_FILE": str(mount / "bootstrap.json"), "NO_COLOR": "1",
           "RUST_LOG": os.environ.get("RUST_LOG", "info")}
    if args.image:
        # Override only the local fixture UID, so the private temporary directory remains host-readable.
        image = json.loads(subprocess.check_output(["docker", "image", "inspect", args.image]))[0]
        revision = (image["Config"].get("Labels") or {}).get("org.opencontainers.image.revision")
        source = {"image_id": image["Id"], "image_revision": revision, "image_digests": image["RepoDigests"]}
        name = f"cat4igp-mesh-workload-{secrets.token_hex(6)}"
        env["CONTROL_PRIVATE_NETWORK_KEY_FILE"] = str(mount / "psk")
        command = ["docker", "run", "--rm", "--pull=never", "--name", name, "--network", "host",
                   "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{directory}:/data"]
        for key, value in env.items():
            command += ["-e", f"{key}={value}"]
        command.append(image["Id"])
        cleanup.callback(subprocess.run, ["docker", "rm", "-f", name], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, check=False)
        process_env = None
    else:
        source = {"server": str(args.server.resolve())}
        command = [str(args.server.resolve())]
        env["CONTROL_PRIVATE_NETWORK_KEY"] = psk
        process_env = {**{k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}, **env}
    logfile = directory / "controller.log"
    log = cleanup.enter_context(logfile.open("wb"))
    controller = subprocess.Popen(command, env=process_env, cwd=directory, stdout=log, stderr=log)
    cleanup.callback(stop, controller)
    admin = Admin(admin_port)

    def ready():
        match = re.search(r"controller peer id: (\S+)", logfile.read_text())
        if not match:
            return None
        try:
            admin.api("login", credentials)
        except OSError:
            return None
        return match[1]

    peer = wait_for(ready, controller, "HTTP login and control identity")
    return controller, admin, psk, f"/ip4/127.0.0.1/tcp/{control_port}/p2p/{peer}", source, logfile


def send(peer, value):
    peer.stdin.write(json.dumps(value) + "\n")
    peer.stdin.flush()


def receive(peer):
    line = peer.stdout.readline()
    if not line:
        raise RuntimeError(f"control workload peer exited ({peer.wait()})")
    return json.loads(line)


def state(inventory, mesh):
    return {t["id"]: t for t in inventory["tunnels"]
            if any(i["kind"] == "mesh" and i["mesh_id"] == mesh for i in t["intents"])}


def revisions(database):
    return dict(database.execute("SELECT node_id, topology_revision FROM node_control_identities"))


def plans(inventory, revision, reuse):
    nodes = {node: {} for node in revision}
    heartbeats = {}
    for t in inventory["tunnels"]:
        for side in (1, 2):
            node = t[f"node_id_peer{side}"]
            nodes[node][t["id"]] = (t["mtu"], t[f"address_peer{side}"])
            if t["id"] in reuse:
                heartbeats[node] = min(heartbeats.get(node, t["id"]), t["id"])
    return [{"node": node, "revision": revision[node], "tunnels": nodes[node],
             "heartbeat_tunnel": heartbeats.get(node, 0)} for node in sorted(nodes)]


def summary(records):
    result = {}
    for kind in sorted({r[0] for r in records}):
        selected = [r for r in records if r[0] == kind]
        values = sorted(r[4] for r in selected if r[1] == "ok")
        row = {"outcomes": dict(collections.Counter(r[1] for r in selected))}
        if values:
            for name, percent in (("p50", 50), ("p95", 95), ("max", 100)):
                row[name + "_ms"] = milliseconds(values[(len(values) * percent - 1) // 100])
        result[kind] = row
    return result


def has_receipt(database, key):
    return database.execute("SELECT 1 FROM application_kv WHERE key = ?",
                            ("administrator_result/admin:1:" + key,)).fetchone() is not None


def load(args, directory, controller, admin, peer, database, target, before, revision, reuse):
    signal = directory / "stop-traffic"
    send(peer, {"period_ms": args.period_ms, "stop_file": str(signal),
                "peers": [p for p in plans(before, revision, reuse) if p["heartbeat_tunnel"]]})
    started = receive(peer)["traffic_started"]
    readers = []
    read_stop = threading.Event()

    def reader(path):
        records = []
        while not read_stop.is_set():
            start = now_us()
            timer = time.monotonic_ns()
            try:
                status, _, _ = admin.request(path)
                status = "ok" if status == 200 else f"http_{status}"
            except (OSError, http.client.HTTPException):
                status = "transport_error"
            records.append([path, status, start, now_us(), (time.monotonic_ns() - timer) // 1000, None])
            read_stop.wait(args.period_ms / 1000)
        return records

    def readiness():
        samples = []
        while not read_stop.is_set():
            start = now_us()
            try:
                status, _, body = admin.request("/readyz")
                if status == 404:
                    return {"supported": False, "samples": []}
                samples.append({"http_status": status, "started_us": start,
                                "finished_us": now_us(), "body": json.loads(body)})
            except (OSError, http.client.HTTPException, ValueError):
                samples.append({"http_status": None, "started_us": start, "finished_us": now_us()})
            read_stop.wait(args.period_ms / 1000)
        return {"samples": samples}

    key = "mesh-mtu-workload"
    action = {"action": "update_mesh", "id": target, "mtu": TARGET_MTU}

    def mutate():
        started = time.monotonic_ns()
        status, _, body = admin.request("actions", action, key)
        return status, milliseconds((time.monotonic_ns() - started) // 1000), body

    with concurrent.futures.ThreadPoolExecutor(max_workers=5 + args.readyz) as pool:
        mutation_started = now_us()
        mutation = pool.submit(mutate)
        for path in ("status", "inventory", "status", "inventory"):
            readers.append(pool.submit(reader, path))
        probe = pool.submit(readiness) if args.readyz else None

        def receipt():
            if has_receipt(database, key):
                return now_us()
            if mutation.done() and mutation.result()[0] not in (200, 503):
                status, _, body = mutation.result()
                raise RuntimeError(f"MTU mutation failed: HTTP {status}: {body!r}")
            return None

        try:
            commit = wait_for(receipt, controller, "durable MTU mutation receipt", timeout=120)
        finally:
            signal.touch()
            read_stop.set()
        status, http_ms, body = mutation.result()
        admin_records = [entry for reader in readers for entry in reader.result()]
    control_records = receive(peer)["records"]
    records = admin_records + control_records
    overlaps = [r for r in records if r[2] < commit and r[3] >= mutation_started]
    crossing = [r for r in overlaps if r[3] > commit]
    result = {"mutation_http_status": status, "mutation_http_ms": http_ms,
              "receipt_observed_ms": milliseconds(commit - mutation_started),
              "traffic_start_offset_ms": milliseconds(started - mutation_started),
              "overlapping_traffic": summary(overlaps),
              "in_flight_at_receipt_observation": dict(collections.Counter(r[0] for r in crossing)),
              "in_flight_drain_ms": {kind: milliseconds(max(r[3] for r in crossing if r[0] == kind) - commit)
                                     for kind in sorted({r[0] for r in crossing})},
              "traffic_after_receipt": summary([r for r in records if r[2] >= commit])}
    result["last_in_flight_completion_ms"] = (
        milliseconds(max(r[3] for r in crossing) - commit) if crossing else None
    )
    if probe:
        result["readiness"] = probe.result()
        for sample in result["readiness"]["samples"]:
            for field in ("started", "finished"):
                sample[field + "_offset_ms"] = milliseconds(sample.pop(field + "_us") - commit)
    return result, action, key, status, body


def workload(args, directory, cleanup):
    controller, admin, psk, address, source, logfile = setup_controller(args, directory, cleanup)
    target = admin.action("create_mesh", name="workload", auto_wireguard=True,
                          wireguard_family="both", mtu=1420)["mesh_id"]
    invite = admin.api("invites", {"max_uses": args.nodes, "expires_at": None, "join_mesh": target})
    observer = admin.api("invites", {"max_uses": 1, "expires_at": None, "join_mesh": None})
    peer = subprocess.Popen([str(args.control.resolve())], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True, cwd=directory)
    cleanup.callback(stop, peer)
    send(peer, {"address": address, "invite": invite["invite_code"], "psk": psk, "nodes": args.nodes,
                "observer_invite": observer["invite_code"]})
    assert receive(peer)["enrolled"] == args.nodes + 1
    print("Enrolled control peers; preparing alternate IPv4 mesh", file=sys.stderr, flush=True)
    alternate = admin.action("create_mesh", name="alternate", auto_wireguard=False, mtu=0)["mesh_id"]
    # Seed only inactive fixture memberships in one transaction. Joining each
    # separately would rebuild all 60 snapshots 60 times before the timed edit.
    db_path = directory / "controller.db"
    with contextlib.closing(sqlite3.connect(db_path)) as fixture, fixture:
        fixture.execute("INSERT INTO mesh_group_memberships(mesh_group_id,node_id,created_at) "
                        "SELECT ?,node_id,created_at FROM mesh_group_memberships WHERE mesh_group_id=?",
                        (alternate, target))
    db_uri = db_path.as_uri() + "?mode=ro"
    database = cleanup.enter_context(contextlib.closing(sqlite3.connect(db_uri, uri=True)))
    setup_key = "mesh-mtu-workload-prepare"
    setup = {"action": "update_mesh", "id": alternate, "auto_wireguard": True,
             "mtu": TARGET_MTU, "wireguard_family": "ipv4"}
    status, _, body = admin.request("actions", setup, setup_key)
    if status == 503:
        wait_for(lambda: has_receipt(database, setup_key), controller, "alternate mesh commit", timeout=120)
        admin.api("actions", setup, setup_key)
    elif status != 200:
        raise RuntimeError(f"Alternate mesh setup: HTTP {status}: {body!r}")
    before = admin.api("inventory")
    members = sorted(m["node_id"] for m in before["memberships"] if m["mesh_id"] == target)
    intents = args.nodes * (args.nodes - 1)
    old, reuse = state(before, target), state(before, alternate)
    assert len(old) == intents and len(reuse) == intents // 2 and not old.keys() & reuse.keys()
    revision = revisions(database)
    print(f"Running MTU-only update: {intents} intents", file=sys.stderr, flush=True)
    log_offset = logfile.stat().st_size
    measurements, action, key, status, body = load(args, directory, controller, admin, peer, database,
                                                    target, before, revision, reuse)
    if status == 200:
        original = json.loads(body)
    else:
        assert status == 503, (status, body)
        original = admin.api("actions", action, key)
    assert original["committed"] and sorted(original["affected_nodes"]) == members, original
    after = admin.api("inventory")
    current = state(after, target)
    assert len(current) == intents and all(t["mtu"] == TARGET_MTU for t in current.values())
    assert current.keys() & reuse.keys() == reuse.keys()
    assert state(after, alternate).keys() == reuse.keys()
    assert not {t["id"] for t in after["tunnels"]} & old.keys(), "old physical links survived"
    assert set(current) == {t["id"] for t in after["tunnels"]}, "unexpected physical links"
    addresses = set()
    for tunnel in current.values():
        a, b = (int(ipaddress.IPv4Address(tunnel[f"address_peer{side}"])) for side in (1, 2))
        assert a ^ b == 1 and not {a, b} & addresses, "overlapping or invalid WireGuard /31"
        addresses.update((a, b))
    expected = {node: r + (node in members) for node, r in revision.items()}
    assert revisions(database) == expected, "changed revisions must bump exactly once; observer must not bump"
    timer = time.monotonic_ns()
    assert admin.api("actions", action, key) == original
    retry_ms = milliseconds((time.monotonic_ns() - timer) // 1000)
    assert revisions(database) == expected, "same-key replay changed revisions"
    send(peer, plans(after, expected, reuse))
    assert receive(peer)["verified"] == args.nodes + 1
    with logfile.open() as log:
        log.seek(log_offset)
        stages = []
        queue_rejections = 0
        for line in log:
            if line.startswith(STAGES):
                stages.append(line.strip())
            elif line.startswith("[control] submission queue unavailable"):
                queue_rejections += 1
    return {"source": source, "nodes": args.nodes, "observer_nodes": 1, "intents": intents,
            "reused": len(reuse), "created": len(current.keys() - reuse.keys()), "l2tp_policies": 0,
            "target_mtu": TARGET_MTU,
            "control_peers": args.nodes, "admin_readers": 4, "period_ms": args.period_ms,
            "control_queue_rejection_log_count": queue_rejections,
            "same_key_replay_ms": retry_ms, **measurements, "stages": stages}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--image")
    mode.add_argument("--server", type=Path)
    parser.add_argument("--control", type=Path, default=ROOT / "target/debug/examples/mesh_mtu_control")
    parser.add_argument("--nodes", type=int, default=60, help="60 produces 3540 dual-family intents")
    parser.add_argument("--period-ms", type=int, default=150, help="interval per control peer and admin reader")
    parser.add_argument("--readyz", action="store_true", help="add a separate concurrent /readyz sampler")
    args = parser.parse_args()
    if not 2 <= args.nodes <= 60 or args.period_ms < 1:
        parser.error("expected --nodes 2..60 and positive --period-ms")
    if not args.control.is_file():
        parser.error("build the mesh_mtu_control Cargo example or pass --control")
    with TemporaryDirectory(prefix="mesh-mtu-workload-") as tmp, contextlib.ExitStack() as cleanup:
        directory = Path(tmp)
        try:
            result = workload(args, directory, cleanup)
        except Exception:
            # Print only bounded, known non-secret diagnostic categories from the private logs.
            logfile = directory / "controller.log"
            if logfile.exists():
                for line in logfile.read_text(errors="replace").splitlines()[-40:]:
                    if line.startswith(("Error:", "thread ", "[control] listening")):
                        print(line, file=sys.stderr)
            raise
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
