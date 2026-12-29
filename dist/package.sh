#!/bin/sh
# Packs the release binaries: dist/package.sh VERSION PLATFORM, from the root of the repository, after
# `cargo build --release`. Makes one archive for the client and one for the server.
set -eu
version=$1 platform=$2

pack() { # NAME FILE...
    name=$1-$version-$platform
    shift
    rm -rf "$name"
    mkdir "$name"
    cp "$@" README.md LICENSE-MIT LICENSE-APACHE "$name/"
    [ ! -e "$name/rosefs" ] || ln -s rosefs "$name/mount.rosefs"
    tar -czf "$name.tar.gz" --owner=0 --group=0 --numeric-owner "$name"
    rm -r "$name"
    echo "$name.tar.gz"
}

pack rosefs target/release/rosefs dist/config/client.toml dist/systemd/mnt-docs.mount dist/systemd/mnt-docs.automount
pack rosefs-server target/release/rosefsd dist/config/server.toml dist/systemd/rosefsd.service
