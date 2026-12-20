# Switch build image: devkitA64 + libnx (no Rust: lanproxy-nx is pure C++).
# Same pinned base and libnx as tailscale-nx, whose MITM scaffolding this
# project derives from.
FROM devkitpro/devkita64:20260219@sha256:1fc388c3a0d34bd2045a6dadcb1020e069d5f876a187fd705de14b4440c00282

# Atmosphère 1.12.0's libstratosphere needs libnx newer than the 4.12.0
# package (firmware 23 commands), so build a pinned libnx master.
ARG LIBNX_COMMIT=feebd026ca0f5dcc2119f46ad8e0d16ad3dd4973
RUN apt-get update && apt-get install -y --no-install-recommends git make && rm -rf /var/lib/apt/lists/* \
    && git clone https://github.com/switchbrew/libnx.git /tmp/libnx \
    && cd /tmp/libnx && git checkout ${LIBNX_COMMIT} \
    && . /opt/devkitpro/switchvars.sh 2>/dev/null; export DEVKITPRO=/opt/devkitpro \
    && make -C nx -j8 install && rm -rf /tmp/libnx

WORKDIR /src
