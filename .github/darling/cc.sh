#!/bin/sh
# darwin-cc / darwin-c++: cargo-zigbuild translates clang arguments for Zig.
# Zig enables UBSan by default, but rustc does not link its runtime.
tool=${0##*darwin-}
[ "$tool" = cc ] || tool=c++
exec cargo-zigbuild zig "$tool" -- -target x86_64-macos -fno-sanitize=undefined "$@"
