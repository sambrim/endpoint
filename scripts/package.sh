#!/usr/bin/env bash
# Builds the files for a release in dist/: a .deb, a source archive and checksums.
# Uses only tools that Debian and Ubuntu install with dpkg-dev.
#
# MAINTAINER="Name <email>" sets the contact shown in the package.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022

maintainer=${MAINTAINER:-sambrim <sambrim@users.noreply.github.com>}
app_id=$(sed -n 's/^pub const APP_ID: &str = "\(.*\)";$/\1/p' src/main.rs)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
arch=$(dpkg --print-architecture)
[[ -n $app_id && -n $version ]] || { echo "Could not read the app ID or version" >&2; exit 1; }
grep -q "<release version=\"$version\"" data/app.metainfo.xml.in ||
    { echo "Add release $version to data/app.metainfo.xml.in" >&2; exit 1; }
grep -q "^## $version " CHANGELOG.md || { echo "Add $version to CHANGELOG.md" >&2; exit 1; }

# The same date everywhere gives the same files on every build.
date=$(sed -n "s/.*<release version=\"$version\" date=\"\(.*\)\".*/\1/p" data/app.metainfo.xml.in)
SOURCE_DATE_EPOCH=$(date -u -d "$date" +%s)
export SOURCE_DATE_EPOCH

work=target/package
root=$work/root
rm -rf "$root" "$work/debian" "$work/source" dist
mkdir -p "$root/DEBIAN" "$work/debian" dist

echo "Building Endpoint $version"
# Keeps the folder names of whoever builds the release out of the program.
separator=$'\x1f'
flags="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
flags+="${separator}--remap-path-prefix=$PWD=/endpoint"
CARGO_ENCODED_RUSTFLAGS=$flags cargo build --release --locked --target-dir "$work/build"

fill() { sed -e "s/@APP_ID@/$app_id/g" -e "s/@DEVELOPER_ID@/${app_id%.*}/g" "$1"; }
share=$root/usr/share
doc=$share/doc/endpoint
install -Dm755 "$work/build/release/endpoint" "$root/usr/bin/endpoint"
install -d "$share/applications" "$share/metainfo" "$doc"
fill data/app.desktop.in > "$share/applications/$app_id.desktop"
fill data/app.metainfo.xml.in > "$share/metainfo/$app_id.metainfo.xml"
install -Dm644 data/icon.svg "$share/icons/hicolor/scalable/apps/$app_id.svg"
install -m644 LICENSE "$doc/copyright"
gzip -9n < CHANGELOG.md > "$doc/changelog.gz"
host=$(rustc -vV | sed -n 's/^host: //p')
cargo metadata --locked --format-version 1 --filter-platform "$host" |
    python3 -I scripts/third-party-licenses.py > "$work/third-party.txt"
gzip -9n < "$work/third-party.txt" > "$doc/third-party-licenses.txt.gz"

# Works out which library versions the program needs.
printf 'Source: endpoint\n\nPackage: endpoint\nArchitecture: any\n' > "$work/debian/control"
libraries=$(cd "$work" && dpkg-shlibdeps -O root/usr/bin/endpoint | sed 's/^shlibs:Depends=//')
cat > "$root/DEBIAN/control" <<CONTROL
Package: endpoint
Version: $version
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $(du -k -s --exclude=DEBIAN "$root" | cut -f1)
Depends: $libraries, ca-certificates, glib-networking
Homepage: https://github.com/sambrim/endpoint
Section: net
Priority: optional
Description: look up domains and IP addresses
 Endpoint shows what is publicly known about a domain or an IP address in one
 window: DNS records, registration, network owner, HTTPS certificate and known
 content delivery networks. Lookups can go through an HTTP, HTTPS or SOCKS5
 proxy.
CONTROL
find "$root" -type d -exec chmod 755 {} +
find "$root" -type f ! -path '*/usr/bin/*' -exec chmod 644 {} +
dpkg-deb --root-owner-group --build "$root" "dist/endpoint_${version}_$arch.deb"

name=endpoint-$version
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    --transform "s,^,$name/," -cf - \
    .github .gitignore CHANGELOG.md CONTRIBUTING.md Cargo.lock Cargo.toml LICENSE README.md \
    RELEASING.md SECURITY.md data docs scripts src |
    gzip -9n > "dist/$name.tar.gz"

(cd dist && sha256sum -- * > SHA256SUMS)
ls -lh dist
