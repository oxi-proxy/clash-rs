ARG CROSS_BASE_IMAGE
FROM $CROSS_BASE_IMAGE

RUN apt-get update && \
    apt-get install -y --no-install-recommends clang llvm && \
    rm -rf /var/lib/apt/lists/*

ENV CC=clang
ENV CXX=clang++
ENV AR=llvm-ar

# sccache: distributed compilation cache via host TCP server
COPY --from=ghcr.io/oxi-proxy/sccache:0.23.0 /usr/local/bin/sccache /usr/local/bin/sccache

# Container-local sccache server port (isolated from host on 4226)
ENV SCCACHE_SERVER_PORT=14266
