FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS xray-dist
ARG TARGETARCH=arm64
ARG XRAY_VERSION=26.11.9
ARG XRAY_ARM64_SHA256=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be
ARG XRAY_AMD64_SHA256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
RUN apk add --no-cache ca-certificates curl unzip \
    && if [ "$TARGETARCH" = "amd64" ]; then ARCH_PKG="Xray-linux-64.zip"; EXP_SHA="$XRAY_AMD64_SHA256"; else ARCH_PKG="Xray-linux-arm64-v8a.zip"; EXP_SHA="$XRAY_ARM64_SHA256"; fi \
    && curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/${ARCH_PKG}" -o /tmp/xray.zip \
    && test -n "$EXP_SHA" \
    && echo "${EXP_SHA}  /tmp/xray.zip" | sha256sum -c - \
    && unzip -j /tmp/xray.zip xray -d /usr/local/bin \
    && chmod 0755 /usr/local/bin/xray \
    && xray version

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk upgrade --no-cache && apk add --no-cache iproute2 nftables
COPY --from=xray-dist /usr/local/bin/xray /usr/local/bin/xray
COPY xray.json /etc/xray/xray.json
COPY nftables.conf /etc/nftables.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh \
    && xray run -test -config /etc/xray/xray.json
ENTRYPOINT ["/entrypoint.sh"]
