#!/usr/bin/env bash
set -euo pipefail
# A recorded commit must name its own objects, not local git-replace substitutes.
export GIT_NO_REPLACE_OBJECTS=1

die() { echo "$*" >&2; exit 1; }
root=${CAT4IGP_SOURCE_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$root/client/Cargo.toml" | head -n1)
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die 'Client version must be X.Y.Z'

stage_source() { git -C "$1" archive "$2" | tar -C "$3" -xf -; }
git_mounts_for() {
    local git_dir git_common_dir
    git_dir=$(git -C "$1" rev-parse --path-format=absolute --git-dir)
    git_common_dir=$(git -C "$1" rev-parse --path-format=absolute --git-common-dir)
    git_mounts=(-v "$git_dir:$git_dir:ro")
    [[ $git_common_dir == "$git_dir" ]] || git_mounts+=(-v "$git_common_dir:$git_common_dir:ro")
}

pkgversion() {
    local distro=$1 ref=$2 stamp=$3 sha=$4
    [[ $stamp =~ ^[0-9]{14}$ && $sha =~ ^[0-9a-f]{40}$ ]] || return 1
    case $distro in alpine|debian|arch|openwrt|static) ;; *) return 1 ;; esac
    if [[ $ref == refs/tags/* ]]; then
        [[ $ref == "refs/tags/v$version" ]] || return 1
        printf '%s\n' "$version"
    else
        case $distro in
            # Alpine suffixes accept numbers, not arbitrary hexadecimal hashes.
            alpine|openwrt) printf '%s_alpha%s_git%d\n' "$version" "$stamp" "$((16#${sha:0:12}))" ;;
            arch) printf '%salpha%s.g%s\n' "$version" "$stamp" "${sha:0:12}" ;;
            *) printf '%s~%s.g%s\n' "$version" "$stamp" "${sha:0:12}" ;;
        esac
    fi
}

if [[ ${1:-} == --check ]]; then
    [[ $# == 1 ]] || die 'Usage: build.sh --check'
    sha=0123456789abcdef0123456789abcdef01234567
    for distro in alpine debian arch openwrt static; do
        [[ $(pkgversion "$distro" "refs/tags/v$version" 20261001000000 "$sha") == "$version" ]]
        pkgversion "$distro" refs/heads/main 20261001000000 "$sha" >/dev/null
        if pkgversion "$distro" refs/tags/v999.0.0 20261001000000 "$sha"; then die 'Accepted mismatched tag'; fi
    done
    [[ $(pkgversion alpine main 20261001000000 "$sha") == "${version}_alpha20261001000000_git1250999896491" ]]
    [[ $(pkgversion openwrt main 20261001000000 "$sha") == "${version}_alpha20261001000000_git1250999896491" ]]
    [[ $(pkgversion arch main 20261001000000 "$sha") == "${version}alpha20261001000000.g0123456789ab" ]]
    [[ $(pkgversion debian main 20261001000000 "$sha") == "${version}~20261001000000.g0123456789ab" ]]
    if [[ ${GITHUB_REF:-} == refs/tags/* ]]; then
        pkgversion debian "$GITHUB_REF" 20261001000000 "$sha" >/dev/null || die 'Tag does not match client/Cargo.toml'
    fi
    grep -Eq '^Depends:.*[ ,]nftables([ ,]|$)' "$root/packaging/debian/control"
    grep -Eq '^depends=".* nftables([ ]|"$)' "$root/packaging/alpine/APKBUILD"
    grep -Eq "^depends=\(.*'nftables'" "$root/packaging/arch/PKGBUILD"
    grep -Eq '^[[:space:]]*DEPENDS:=.*\+nftables([[:space:]]|$)' "$root/packaging/openwrt/Makefile"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/repo" "$tmp/staged" "$tmp/template"
    git init -q --template="$tmp/template" "$tmp/repo"
    printf 'committed\n' > "$tmp/repo/input"
    mkdir "$tmp/repo/packaging"
    printf 'committed script\n' > "$tmp/repo/packaging/build.sh"
    git -C "$tmp/repo" add input packaging/build.sh
    git -C "$tmp/repo" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -qm initial
    source_sha=$(git -C "$tmp/repo" rev-parse HEAD)
    printf 'modified\n' > "$tmp/repo/input"
    printf 'modified script\n' > "$tmp/repo/packaging/build.sh"
    printf 'untracked\n' > "$tmp/repo/untracked"
    stage_source "$tmp/repo" "$source_sha" "$tmp/staged"
    [[ $(<"$tmp/staged/input") == committed && ! -e $tmp/staged/untracked ]] || die 'Source staging included uncommitted files'
    git -C "$tmp/repo" show "$source_sha:packaging/build.sh" > "$tmp/executing-build.sh"
    [[ $(<"$tmp/executing-build.sh") == 'committed script' ]] || die 'Executing script included uncommitted changes'
    # Replacement refs must not silently substitute another tree for source_sha.
    printf 'replacement\n' > "$tmp/repo/input"
    git -C "$tmp/repo" add input
    git -C "$tmp/repo" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -qm replacement
    replacement_sha=$(git -C "$tmp/repo" rev-parse HEAD)
    git -C "$tmp/repo" replace "$source_sha" "$replacement_sha"
    mkdir "$tmp/replaced-stage"
    stage_source "$tmp/repo" "$source_sha" "$tmp/replaced-stage"
    [[ $(<"$tmp/replaced-stage/input") == committed ]] || die 'Replacement ref changed staged source provenance'
    [[ $(git -C "$tmp/repo" show "$source_sha:input") == committed ]] || die 'Replacement ref changed source inspection'
    git -C "$tmp/repo" worktree add -q --detach "$tmp/linked" "$source_sha"
    git_mounts_for "$tmp/linked"
    [[ ${#git_mounts[@]} == 4 && ${git_mounts[1]} == "$tmp/repo/.git/worktrees/linked:$tmp/repo/.git/worktrees/linked:ro" && ${git_mounts[3]} == "$tmp/repo/.git:$tmp/repo/.git:ro" ]] || die 'Linked checkout Git mounts are incomplete'
    if pkgversion bogus main invalid invalid; then die 'Accepted invalid input'; fi
    echo 'Version/input checks passed'
    exit
fi

[[ $# == 2 || ($# == 3 && $3 == --inside) ]] || die 'Usage: build.sh DISTRO ARCH | --check'
distro=$1 arch=$2
case "$distro/$arch" in alpine/x86_64|alpine/aarch64|alpine/riscv64|debian/x86_64|debian/aarch64|debian/riscv64|arch/x86_64|openwrt/x86_64|openwrt/aarch64|openwrt/aarch64_cortex-a53|static/x86_64|static/aarch64) ;; *) die 'Unsupported target' ;; esac
expected_host=$arch
if [[ $distro == openwrt || $arch == riscv64 ]]; then expected_host=x86_64; fi
[[ $(uname -m) == "$expected_host" ]] || die "This build requires a $expected_host host"
ref=${GITHUB_REF:-refs/heads/local}
sha=${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD)}
committed_version=$(git -C "$root" show "$sha:client/Cargo.toml" | sed -n 's/^version = "\([^"]*\)"$/\1/p' | head -n1)
[[ $version == "$committed_version" ]] || die 'Client version differs from the source commit'
stamp=$(git -C "$root" show -s --format=%cI "$sha")
stamp=$(date -u -d "$stamp" +%Y%m%d%H%M%S)
pkgver=$(pkgversion "$distro" "$ref" "$stamp" "$sha") || die 'Invalid version inputs or tag does not match client/Cargo.toml'
export CAT4IGP_PKGVER=$pkgver

if [[ ${3:-} != --inside ]]; then
    case "$distro/$arch" in
        alpine/*|static/*) image=alpine@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6 ;;
        debian/*|openwrt/*) image=debian@sha256:9cc080028c43b27d2074d63a5f9caf7166d731494965616c1a6d2827a004585c ;;
        arch/x86_64) image=archlinux@sha256:b21322c663be387c0ed9cbc7bbbfe18e41633ad4e7b7c77cfad45f128be20040 ;;
    esac
    # Linked worktrees and --separate-git-dir checkouts store objects outside /repo.
    git_mounts_for "$root"
    mkdir -p "$root/dist/$distro-$arch"
    # RISC-V cross toolchains and OpenWrt SDKs execute on x86_64.
    docker run --rm -v "$root:/repo:ro" "${git_mounts[@]}" -v "$root/dist/$distro-$arch:/out" \
        -e GITHUB_REF="$ref" -e GITHUB_SHA="$sha" -e OUTPUT_UID="$(id -u)" -e OUTPUT_GID="$(id -g)" \
        "$image" sh -ec '
            export GIT_NO_REPLACE_OBJECTS=1
            case "$1" in
                alpine|static) apk add --no-cache bash git coreutils ;;
                debian|openwrt) apt-get update; apt-get install -y --no-install-recommends bash git ca-certificates ;;
                arch) pacman-key --init; pacman-key --populate; pacman -Syu --noconfirm bash git ;;
            esac
            git config --system --add safe.directory /repo
            # Execute the build logic from the same commit as the staged source.
            git -C /repo show "$GITHUB_SHA:packaging/build.sh" > /tmp/cat4igp-build.sh
            CAT4IGP_SOURCE_ROOT=/repo exec bash /tmp/cat4igp-build.sh "$1" "$2" --inside
        ' sh "$distro" "$arch"
    exit
fi

alpine_sysroot=/opt/cat4igp-riscv64-sysroot
export alpine_sysroot
[[ $(id -u) == 0 ]] || die 'Container bootstrap requires root'
case $distro in
    alpine|static)
        apk add --no-cache alpine-sdk cmake curl musl-dev gcc g++ libgcc coreutils perl linux-headers
        if [[ $arch == riscv64 ]]; then
            apk add --no-cache zig binutils-riscv64 qemu-riscv64
            apk --arch riscv64 --root "$alpine_sysroot" --initdb --keys-dir /usr/share/apk/keys/riscv64 \
                --repositories-file /etc/apk/repositories --no-scripts add musl libgcc
        fi
        adduser -D builder; addgroup builder abuild ;;
    debian|openwrt)
        apt-get install -y --no-install-recommends build-essential cmake curl debhelper devscripts fakeroot \
            python3 python3-setuptools unzip file rsync gawk gettext libncurses-dev zstd wget perl patch \
            bzip2 flex bison libssl-dev libelf-dev time
        if [[ $arch == riscv64 ]]; then
            dpkg --add-architecture riscv64
            apt-get update
            apt-get install -y --no-install-recommends g++-riscv64-linux-gnu libc6-dev-riscv64-cross qemu-user libc6:riscv64 libgcc-s1:riscv64
        fi
        useradd -m builder ;;
    arch)
        pacman -S --needed --noconfirm base-devel cmake curl nftables
        useradd -m builder ;;
esac
work=$(mktemp -d /tmp/cat4igp.XXXXXX)
trap 'rm -rf "$work"' EXIT
mkdir "$work/workspace"
stage_source "$root" "$sha" "$work/workspace"
for file in Cargo.lock LICENSE packaging/client.toml packaging/cat4igp-client.service packaging/cat4igp-client.openrc; do
    [[ -f $work/workspace/$file ]] || die "Missing shared input: $file"
done
chown -R builder:builder "$work"
chmod 755 "$work"
export WORK=$work DISTRO=$distro ARCH=$arch
if [[ $distro == alpine ]]; then
    su builder -s /bin/sh -c 'abuild-keygen -n -a'
    cp /home/builder/.abuild/*.rsa.pub /etc/apk/keys/
fi
# ponytail: standalone unsigned packages, no signed repositories; add repository metadata/signing when hosting repositories.
su builder -s /bin/bash <<'BUILD'
set -euo pipefail
cd "$WORK"
export PATH="$HOME/.cargo/bin:$PATH"
if [[ $DISTRO != openwrt ]]; then
    host="$ARCH-unknown-linux-gnu"
    [[ $ARCH != riscv64 ]] || host=x86_64-unknown-linux-gnu
    if [[ $DISTRO == alpine || $DISTRO == static ]]; then host="$(uname -m)-unknown-linux-musl"; fi
    curl -fL --retry 3 https://sh.rustup.rs -o rustup.sh
    sh rustup.sh -y --profile minimal --default-host "$host" --default-toolchain 1.94.0
    export RUSTUP_TOOLCHAIN=1.94.0
fi
if [[ $ARCH == riscv64 ]]; then
    if [[ $DISTRO == alpine ]]; then
        export CAT4IGP_RUST_TARGET=riscv64gc-unknown-linux-musl
        mkdir "$WORK/cross-bin"
        cat > "$WORK/cross-bin/cc-riscv64" <<'EOF'
#!/bin/bash
args=()
for arg; do
    case $arg in
        --target=riscv64-unknown-linux-musl) ;;
        -Wl,-z,pack-relative-relocs) ;; # Zig's RISC-V linker uses ordinary relocations.
        -Wp,-U_FORTIFY_SOURCE) args+=(-U_FORTIFY_SOURCE) ;;
        *) args+=("$arg") ;;
    esac
done
driver=cc
[[ ${0##*/} != cxx-riscv64 ]] || driver=c++
exec zig "$driver" -target riscv64-linux-musl -mcpu=baseline "${args[@]}"
EOF
        ln -s cc-riscv64 "$WORK/cross-bin/cxx-riscv64"
        chmod +x "$WORK/cross-bin/cc-riscv64"
        export CC_riscv64gc_unknown_linux_musl="$WORK/cross-bin/cc-riscv64"
        export CXX_riscv64gc_unknown_linux_musl="$WORK/cross-bin/cxx-riscv64"
        export AR_riscv64gc_unknown_linux_musl=riscv64-alpine-linux-musl-ar
        export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_LINKER="$CC_riscv64gc_unknown_linux_musl"
    else
        export CAT4IGP_RUST_TARGET=riscv64gc-unknown-linux-gnu
        export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc
        export CC_riscv64gc_unknown_linux_gnu=riscv64-linux-gnu-gcc
        export CXX_riscv64gc_unknown_linux_gnu=riscv64-linux-gnu-g++
        export AR_riscv64gc_unknown_linux_gnu=riscv64-linux-gnu-ar
    fi
    rustup target add "$CAT4IGP_RUST_TARGET"
fi
case $DISTRO in
    static)
        cd workspace
        target="$ARCH-unknown-linux-musl"
        case $ARCH in
            x86_64) cpu=x86-64; machine='Advanced Micro Devices X86-64' ;;
            aarch64) cpu=generic; machine=AArch64 ;;
        esac
        export RUSTFLAGS="-C target-cpu=$cpu -C target-feature=+crt-static"
        case $ARCH in
            x86_64) export CFLAGS='-O2 -march=x86-64' ;;
            aarch64) export CFLAGS='-O2 -march=armv8-a' ;;
        esac
        export CXXFLAGS="$CFLAGS"
        cargo build --locked --release -p cat4igp-client --target "$target"
        binary="target/$target/release/cat4igp-client"
        strip "$binary"
        # Native ELF checks reject accidental loader/shared-library dependencies.
        readelf -h "$binary" | grep -F "$machine"
        program_headers=$(readelf -l "$binary")
        if grep -q INTERP <<< "$program_headers"; then echo 'Static binary has an interpreter' >&2; exit 1; fi
        dynamic_section=$(readelf -d "$binary")
        if grep -q NEEDED <<< "$dynamic_section"; then echo 'Static binary has shared-library dependencies' >&2; exit 1; fi
        "$binary" --help >/dev/null
        install -m755 "$binary" "$WORK/cat4igp-client-$CAT4IGP_PKGVER-$target" ;;
    alpine)
        cp workspace/packaging/alpine/APKBUILD .
        # Dependencies installed above; no privileged dependency installation by the builder.
        if [[ $ARCH == riscv64 ]]; then
            CBUILDROOT="$alpine_sysroot" CHOST=riscv64-alpine-linux-musl pkgver="$CAT4IGP_PKGVER" abuild -d
        else
            pkgver="$CAT4IGP_PKGVER" abuild -d
        fi
        find "$HOME/packages" -name 'cat4igp-client-*.apk' -exec cp {} "$WORK/" \; ;;
    debian)
        cp -a workspace/packaging/debian workspace/debian
        cd workspace
        chmod +x debian/rules
        DEBFULLNAME=BadAimWeeb DEBEMAIL=badaimweeb@protonmail.com \
            dch --force-bad-version --newversion "$CAT4IGP_PKGVER-1" --distribution trixie 'CI client build.'
        package_arch=()
        if [[ $ARCH == riscv64 ]]; then package_arch=(-a riscv64); fi
        dpkg-buildpackage "${package_arch[@]}" -b -us -uc ;;
    arch)
        cp workspace/packaging/arch/PKGBUILD .
        makepkg --noconfirm ;;
    openwrt)
        # The SDK already supplies the target C toolchain. Use upstream Rust
        # binaries instead of rebuilding rustc/LLVM through rust/host.
        # Build with a pinned SDK; the userspace APK uses the firmware's own
        # kmod-wireguard, so the signed feed is shared across 25.12.x patches.
        curl -fL --retry 3 https://sh.rustup.rs -o rustup.sh
        sh rustup.sh -y --profile minimal --default-toolchain 1.94.0
        export RUSTUP_TOOLCHAIN=1.94.0
        rustup target add "${ARCH%_cortex-a53}-unknown-linux-musl"
        case $ARCH in
            x86_64) target=x86/64; name=x86-64; checksum=0c8df0151a1e88feb7c03d694d61f6a18d51872815b7c811d76e2b77504d5e9c ;;
            aarch64) target=armsr/armv8; name=armsr-armv8; checksum=1b0316604a3e820b2b008a1baff3f9dac6716af942bef800930e58c7de98c98b ;;
            aarch64_cortex-a53) target=mediatek/filogic; name=mediatek-filogic; checksum=ff4a38a397caa2cfe1c39e18f84ddede14878221b3593c3f2c4cfe24e3ec4c25 ;;
        esac
        sdk="openwrt-sdk-25.12.5-${name}_gcc-14.3.0_musl.Linux-x86_64"
        sdk_path="releases/25.12.5/targets/$target/$sdk.tar.zst"
        downloaded=false
        for origin in https://downloads.openwrt.org https://mirror-03.infra.openwrt.org https://mirrors.cicku.me/openwrt; do
            if curl --http1.1 -fsSL --connect-timeout 15 --speed-limit 1024 --speed-time 45 \
                --max-time 360 "$origin/$sdk_path" -o sdk.tar.zst &&
                printf '%s  sdk.tar.zst\n' "$checksum" | sha256sum -c -; then
                downloaded=true
                break
            fi
        done
        [[ $downloaded == true ]] || { echo 'Unable to download the verified OpenWrt SDK' >&2; exit 1; }
        tar --zstd -xf sdk.tar.zst
        cd "$sdk"
        printf '%s\n' 'src-git packages https://git.openwrt.org/feed/packages.git^5caa62e0bc9f7fb9b0c12a23267bceb7724214dd' > feeds.conf
        ./scripts/feeds update packages
        [[ $(git -C feeds/packages rev-parse HEAD) == 5caa62e0bc9f7fb9b0c12a23267bceb7724214dd ]]
        ./scripts/feeds install rust
        cp -a "$WORK/workspace/packaging/openwrt" package/cat4igp-client
        mkdir -p dl
        archive="cat4igp-client-$CAT4IGP_PKGVER"
        tar -C "$WORK" --transform="s,^workspace,$archive," -czf "dl/$archive.tar.gz" workspace
        hash=$(sha256sum "dl/$archive.tar.gz" | cut -d' ' -f1)
        # Scope overrides to our staged recipe, not rust/host or other SDK dependencies.
        sed -i "s/^PKG_VERSION?=.*/PKG_VERSION:=$CAT4IGP_PKGVER/; s/^PKG_HASH?=.*/PKG_HASH:=$hash/" package/cat4igp-client/Makefile
        printf '%s\n' 'CONFIG_PACKAGE_cat4igp-client=y' > .config
        make defconfig
        make -j"$(nproc)" package/cat4igp-client/compile V=s
        find bin/packages -name 'cat4igp-client-*.apk' -exec cp {} "$WORK/" \; ;;
esac
BUILD
# Record the resolved feed packages, not just the pinned container image: distro
# repositories can change independently of the image digest.
manifest="/out/BUILD-DEPENDENCIES.txt"
{
    printf 'target=%s/%s\nsource=%s\n' "$distro" "$arch" "$sha"
    case $distro in
        alpine|static) apk info -vv | LC_ALL=C sort ;;
        debian|openwrt) dpkg-query -W -f='${binary:Package}=${Version}\n' | LC_ALL=C sort ;;
        arch) pacman -Q | LC_ALL=C sort ;;
    esac
} > "$manifest"
chown "$OUTPUT_UID:$OUTPUT_GID" "$manifest"
mapfile -t packages < <(find "$work" -maxdepth 1 -type f \( -name '*.apk' -o -name '*.deb' -o -name '*.pkg.tar.zst' -o -name 'cat4igp-client-*-unknown-linux-musl' \))
[[ ${#packages[@]} == 1 ]] || die "Expected one client package, found ${#packages[@]}"
mode=644
[[ $distro != static ]] || mode=755
install -m"$mode" "${packages[0]}" /out/
chown "$OUTPUT_UID:$OUTPUT_GID" "/out/$(basename "${packages[0]}")"