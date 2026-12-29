# Prebuilt Darling + Zig + cargo-zigbuild cross image published weekly by
# oxi-proxy/cross-images. Overlay this repository's compiler wrappers, runner
# scripts, and skip list so PRs can update them without rebuilding the base image.
FROM ghcr.io/oxi-proxy/darling:latest

COPY cc.sh /usr/local/bin/darwin-cc
COPY cc.sh /usr/local/bin/darwin-c++
COPY ar.sh /usr/local/bin/darwin-ar
COPY xcrun.sh /usr/local/bin/xcrun
COPY run.sh tests.sh skip.txt /opt/darling-runner/
RUN chmod +x /usr/local/bin/* /opt/darling-runner/*.sh
