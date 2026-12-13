# Multi-stage build for the flow service (sirosid-dev + deployment).
#
# TLS is terminated upstream (the family convention): the binary binds
# plain HTTP behind a proxy/ingress.
#
# Issue #25: the static musl binary on FROM scratch — the base-image
# hardening line (siros-wallet-core #394 and siros-status-service #43
# are the precedents; the issuer service's #83 is the same milestone).
# The build fails loudly if the binary is not fully static (the readelf
# gate), the CA bundle ships for rustls-platform-verifier (reqwest 0.13
# rides transitively via siros-issuer-service — it reads /etc/ssl/certs,
# the Debian path below; SSL_CERT_FILE overrides for private CAs), and
# the healthcheck is the binary's own probe subcommand (scratch ships no
# shell, no curl).
#
# The flow definitions ship IN the image (the reviewed set — the
# deployment's config selects the directory; mounting over it installs
# another set). The service WRITES NOTHING under /etc/siros-flow: the
# definitions are read-only inputs, the flow instances live in the
# in-memory FlowStore (§10's retention sweep) or the deployment's Mongo,
# and the vault seals to the store — so the runtime uid needs only read
# access, which COPY --chown grants (scratch has no useradd).

FROM rust:slim AS build
WORKDIR /src
RUN rustup target add x86_64-unknown-linux-musl \
    && apt-get update \
    && apt-get install -y --no-install-recommends musl-tools cmake \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY testdata ./testdata
COPY flows ./flows
RUN cargo build --release --locked -p siros-flow-service --bin siros-flow-service \
    --target x86_64-unknown-linux-musl

# Scratch has no loader: refuse a binary that needs one — and refuse
# an INSPECTION THAT CANNOT RUN: readelf's own exit status is checked
# first (a failed readelf piped to grep reads as "no matches", which
# would otherwise pass the gate on a binary it never saw).
RUN bin=target/x86_64-unknown-linux-musl/release/siros-flow-service; \
    dyn=$(readelf -d "$bin") || { echo "readelf -d $bin failed" >&2; exit 1; }; \
    hdr=$(readelf -l "$bin") || { echo "readelf -l $bin failed" >&2; exit 1; }; \
    if printf '%s\n' "$dyn" | grep -q NEEDED || printf '%s\n' "$hdr" | grep -q 'program interpreter'; then \
      printf '%s\n' "$dyn"; echo "siros-flow-service is not statically linked" >&2; exit 1; \
    fi

# The runtime user's passwd/group entries (scratch has no useradd): the
# MINIMAL set — one account, the fixed uid/gid 10001 the issuer
# service's image convention uses — written HERE in the builder (the
# builder's own Debian account list never ships), copied into scratch.
RUN mkdir -p /rootfs/etc \
    && echo 'siros-flow:x:10001:10001:siros flow service:/nonexistent:/sbin/nologin' > /rootfs/etc/passwd \
    && echo 'siros-flow:x:10001:' > /rootfs/etc/group

FROM scratch
# The CA bundle the platform verifier reads (the builder's Debian set,
# at the Debian path). SSL_CERT_FILE overrides it at runtime.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/siros-flow-service /usr/local/bin/siros-flow-service
# The runtime user's passwd/group entries (scratch has no useradd):
# the MINIMAL set — one account, the fixed uid/gid 10001 the issuer
# service's image convention uses — written in the builder's /rootfs,
# never the builder's own Debian account list.
COPY --from=build /rootfs/etc/passwd /etc/passwd
COPY --from=build /rootfs/etc/group /etc/group
# The flow definitions: ROOT-owned (default COPY ownership), the
# repository's world-readable modes preserved — the runtime uid needs
# READ only (it writes nothing under /etc/siros-flow; the definitions
# are read once at startup), and root ownership keeps the image's
# shipped set immutable to the service account (Sonar S6471: --chown
# would let the runtime user MUTATE the reviewed set).
COPY flows /etc/siros-flow/flows
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=5s --retries=20 --start-period=10s \
  CMD ["/usr/local/bin/siros-flow-service", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/siros-flow-service"]
# The config path is the deployment's mount point: the image ships the
# definitions (above) and expects the operator to mount a config.toml
# (see config.example.toml) — nothing is baked in.
CMD ["/etc/siros-flow/config.toml"]