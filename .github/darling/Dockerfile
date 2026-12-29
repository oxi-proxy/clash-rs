# Prebuilt Darling + Zig + cargo-zigbuild cross image from oxi-proxy/cross-images.
# Kept as a target Dockerfile to override Cross.toml's global .cross/Dockerfile
# and pass ClashRS-specific test runner settings.
FROM ghcr.io/oxi-proxy/darling:latest

COPY skip.txt /opt/darling-runner/

ENV CLASH_RS_CI=true \
    DARLING_PARALLEL_PATTERN=clash_lib-*
