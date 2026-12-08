FROM rust:1-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN mkdir -p /data

COPY --from=builder /app/target/release/veyron_account_server /usr/local/bin/veyron_account_server

ENV VEYRON_DATABASE_FILE=/data/veyron_accounts.db

EXPOSE 3000

CMD ["veyron_account_server"]
