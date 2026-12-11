# SPDX-License-Identifier: GPL-3.0-or-later
# Runs unmodified iOS (arm64e) natively on an arm64 Linux Docker host via ikernel.

FROM gcc:14 AS ikernel-builder
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends cmake ninja-build && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt ./
COPY kernel ./kernel
RUN cmake -S . -B /build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
 && cmake --build /build \
 && strip /build/ikernel

FROM golang:1.26 AS fwprep-builder
WORKDIR /src/tools/fwprep
COPY tools/fwprep/go.mod tools/fwprep/go.sum ./
RUN go mod download
COPY tools/fwprep ./
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /build/fwprep .

FROM debian:bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ca-certificates \
      python3 \
      python3-pil \
      tini \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ikernel-builder /build/ikernel /usr/local/bin/ikernel
COPY --from=fwprep-builder /build/fwprep /usr/local/bin/fwprep
COPY tools/panel.py /opt/idroid/tools/panel.py
COPY docker/ /opt/idroid/docker/
RUN chmod +x /opt/idroid/docker/entrypoint.sh /opt/idroid/docker/fetch-firmware.py /opt/idroid/docker/web-panel.py /opt/idroid/tools/panel.py

ENV IDROID_DATA=/data \
    IDROID_DEVICE=iPhone14,7 \
    IDROID_PANEL_BIND=0.0.0.0 \
    IDROID_PANEL_PORT=27042 \
    IDROID_WEB_PORT=8080 \
    IDROID_REFRESH=60

VOLUME ["/data"]
EXPOSE 8080 27042 27043

ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/opt/idroid/docker/entrypoint.sh"]
