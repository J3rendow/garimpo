# syntax=docker/dockerfile:1.7
# Imagens da API, da sentinela e da sonda, compiladas juntas.

FROM rust:1.100-slim-trixie AS construcao
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY comum comum
COPY api api
COPY sentinela sentinela
COPY sonda sonda
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo test --release --locked -p garimpo-comum -p garimpo-api \
 && cargo build --release --locked -p garimpo-api -p garimpo-sentinela -p garimpo-sonda \
 && mkdir -p /saida \
 && cp target/release/garimpo-api target/release/garimpo-sentinela target/release/garimpo-sonda /saida/

# ---------- sentinela: sem rede, com ffprobe/ffmpeg ----------
FROM debian:trixie-slim AS sentinela
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 1500 garimpo \
 && useradd -u 10001 -g 1500 -M -d /nonexistent -s /usr/sbin/nologin sentinela
# O grupo 1000 (clamav, para o socket do antivírus) entra pelo group_add do compose.
COPY --from=construcao /saida/garimpo-sentinela /usr/local/bin/sentinela
USER 10001:1500
ENTRYPOINT ["/usr/local/bin/sentinela"]

# ---------- api (e porteiro, mesmo binário) ----------
FROM debian:trixie-slim AS api
RUN groupadd -g 1500 garimpo \
 && useradd -u 10002 -g 1500 -M -d /nonexistent -s /usr/sbin/nologin api
COPY --from=construcao /saida/garimpo-api /usr/local/bin/garimpo-api
USER 10002:1500
EXPOSE 8790
ENTRYPOINT ["/usr/local/bin/garimpo-api"]

# ---------- sonda: dentro da VPN, só mede peers ----------
FROM debian:trixie-slim AS sonda
RUN useradd -u 10003 -U -M -d /nonexistent -s /usr/sbin/nologin sonda
COPY --from=construcao /saida/garimpo-sonda /usr/local/bin/garimpo-sonda
USER 10003:10003
EXPOSE 8091
ENTRYPOINT ["/usr/local/bin/garimpo-sonda"]
