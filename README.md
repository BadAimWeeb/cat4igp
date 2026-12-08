## CAT4IGP - Controllable Array of Tunnels for Interior Gateway Protocol

This is inspired by [RAIT](https://gitlab.com/NickCao/RAIT), which is a piece of software that if given a registry, will create a bunch of "inexpensive" WireGuard tunnels. You can abuse those as a bunch of point-to-point link and run IGP like Babel to figure out best routes.

While it is great, it has some drawbacks:

- It does not have a daemon and therefore cannot do tricks like UDP hole-punching.
- It also requires a cron job to automatically update new link, or you have to manually go to each node and refresh it.
- You cannot easily control which links are created, only a full-mesh networks can be formed. The amount of tunnels will be ridiculously high if you have a large amount of nodes, and you may not be able to handle it.
- The binary size of it is large due to usage of Golang (although I don't know if I can optimize Rust to be more efficient...)
- You can only use WireGuard. I'd like to add more types of tunnel, and the capability to do tunnel over tunnel (e.g. L2TP over WireGuard, with IP fragmentation inside WireGuard to get a very high MTU capable of transmitting jumbo frames)

This will attempt to address those drawbacks.

**WORK-IN-PROGRESS**

**This is not available in Windows.**

### Install the client

Run the commands for your distribution as root, from a temporary directory with
`curl` and CA certificates installed. Stop if any command fails. Keep your
existing distro repositories enabled for dependencies.

```sh
base=https://c4i-repo.badaimweeb.me
```

#### Debian 13 and Arch Linux: verify the signing key

Download the key and verify its full primary fingerprint with `gpg` before
adding it to either package manager:

```sh
fingerprint=0A3A92B11675869A38444468E30E8532D99E7AEB
curl -fsS "$base/keys/cat4igp.asc" -o cat4igp.asc &&
  gpg --batch --with-colons --show-keys cat4igp.asc |
  awk -F: -v expected="$fingerprint" '
    $1 == "pub" { count++; primary = 1 }
    $1 == "fpr" && primary { fingerprint = $10; primary = 0 }
    END { exit !(count == 1 && fingerprint == expected) }
  '
```

#### Debian 13

```sh
install -d -m 0755 /etc/apt/keyrings &&
  install -m 0644 cat4igp.asc /etc/apt/keyrings/cat4igp.asc &&
  printf 'deb [signed-by=/etc/apt/keyrings/cat4igp.asc] %s/debian trixie main\n' "$base" \
    > /etc/apt/sources.list.d/cat4igp.list &&
  apt-get update -o APT::Update::Error-Mode=any && apt-get install cat4igp-client
```

#### Arch Linux (x86-64)

```sh
pacman-key --add cat4igp.asc && pacman-key --lsign-key "$fingerprint"
```

Add this section once to `/etc/pacman.conf`, then run
`pacman -Syu cat4igp/cat4igp-client`:

```ini
[cat4igp]
SigLevel = Required
Server = https://c4i-repo.badaimweeb.me/arch/$arch
```

#### Alpine 3.24

```sh
curl -fsS "$base/keys/cat4igp-alpine.rsa.pub" -o cat4igp-alpine.rsa.pub &&
  printf '%s\n' '3986352d31ee1c327aaf876437cfccb240a59e93a0c89165073f31eb0df959f6  cat4igp-alpine.rsa.pub' |
  sha256sum -c - && install -m 0644 cat4igp-alpine.rsa.pub /etc/apk/keys/
```

Add `https://c4i-repo.badaimweeb.me/alpine/v3.24` once to
`/etc/apk/repositories`, then run `apk update && apk add cat4igp-client`.

#### OpenWrt 25.12.x

Keep your firmware's own repositories enabled for `kmod-wireguard`. Select the feed
by firmware target, not by `apk --print-arch`, which can report plain `aarch64`.

```sh
curl -fsS "$base/keys/cat4igp-openwrt.pem.pub" -o cat4igp-openwrt.pem.pub &&
  printf '%s\n' '42c1391d628523162fbe22e01c6ae5a071401b5a4150d15f953a297924ba42f1  cat4igp-openwrt.pem.pub' |
  sha256sum -c - && cp cat4igp-openwrt.pem.pub /etc/apk/keys/
```

```sh
target=$(ubus call system board | jsonfilter -e '@.release.target')
case "$target" in
  x86/64) arch=x86_64 ;;
  armsr/armv8) arch=aarch64_generic ;;
  mediatek/filogic) arch=aarch64_cortex-a53 ;; # OpenWrt One
  *) printf 'Unsupported OpenWrt target: %s\n' "$target" >&2; arch= ;;
esac
[ -n "$arch" ] &&
  printf '%s/openwrt/25.12.x/%s/packages.adb\n' "$base" "$arch" \
    > /etc/apk/repositories.d/cat4igp.list &&
  apk update && apk add cat4igp-client
```

#### Portable downloads and enrollment

Portable x86-64 and ARM64 Linux binaries are available in the [signed download
directory](https://c4i-repo.badaimweeb.me/portable/v0.1.1/SHA256SUMS) and on
[GitHub Releases](https://github.com/BadAimWeeb/cat4igp/releases).

Packages do not start the service automatically. Review `/etc/cat4igp/client.toml`,
then start `cat4igp-client` with `systemctl`, `rc-service`, or
`/etc/init.d/cat4igp-client start` on OpenWrt. For a standalone binary, run
`cat4igp-client daemon` explicitly.

Create an invite in the controller Admin GUI and download its enrollment bundle.
The form prefills public libp2p TCP listeners, without probing reachability.
Set `CONTROL_ADVERTISE_ENDPOINTS=mesh.example:443,[2001:db8::10]:9000` to override
them, or `CONTROL_ADVERTISE_ENDPOINTS=off` to disable announcements.
Transfer the bundle securely, then run with the client daemon running:

```sh
cat4igp-client register-bundle --bundle ./cat4igp-enrollment.json
```

Treat the bundle like a password and delete it after registration.

For fileless enrollment, use **Create one-time link** in the invite panel and
run the generated command on the joining node:

```sh
cat4igp-client register-bundle --url 'https://controller.example/admin/enrollment-link/redeem#…'
```

The browser encrypts the bundle before uploading it. The URL fragment contains
the decryption key and stays on the client; the controller stores only
ciphertext and serves it once within 10 minutes. Fetching it does not consume
the invite. If the download never reached the daemon, generate a new link for
the same live invite. If the daemon saved the pending enrollment before a
connection error, run `cat4igp-client register-bundle --resume` to retry with
the same identity without downloading the bundle again.
If you run an HTTPS reverse proxy, allow request bodies up to 24 KiB on
`POST /admin/enrollment-link`.

For external hosting, copy the ciphertext to any paste that offers a direct raw
HTTPS URL without login or redirects. The GUI can also POST ciphertext to a
paste upload endpoint that accepts `text/plain` and permits cross-origin requests.
If upload is blocked or the service needs a different API, use the copy option.
Paste retention and one-use behavior depend on the provider.

Treat the full link and join command like a password: shell history, the clipboard,
and messaging tools may retain them. To keep the link out of command arguments,
run `cat4igp-client register-bundle --url -` and supply one URL on standard input.
Pass paste links to the CLI, not a browser: JavaScript on a paste site could
read the fragment if you open the full link there.
Never upload the plaintext bundle to a paste.

Clients built with DNS bootstrap support accept `/dns4` and `/dns6` controller
addresses in trusted bundles, alongside `/ip4` and `/ip6`. The controller must
still match the bundle's pinned peer ID and signing key. Updated clients pull
their first snapshot after enrollment without a service restart.

`cat4igp-client status` shows enrollment, verified snapshot age, and WireGuard
proposal progress separately. A locally unanswered proposal was seen by this
client; it does not mean that the peer received it. Without a verified topology
the client cannot tell which proposals the controller intended to deliver.

Run `cat4igp-client diagnostics > diagnostics.json` to export a redacted report.
It contains versions when known, snapshot age, proposal counts, and recent
observed transitions. It omits invite codes, keys, addresses, raw errors, and
real node and tunnel IDs. Transition history starts when the daemon starts.

### Controller

The server container image is published to [GitHub Packages](https://github.com/BadAimWeeb/cat4igp/pkgs/container/cat4igp-server).
