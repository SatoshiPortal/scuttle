# posd, the point-of-sale service, with its terminal web app embedded.
#
# Build posd first, with the web app: `nix build .#bark-pos-x86_64-unknown-linux-gnu`
# (or `just build-pos-web` then `cargo build --release -p bark-pos` on Debian bookworm),
# and copy the binary to ./posd-linux-x86_64.
#
# posd needs a Postgres database, the Ark server, a private barkd and a
# chain source of its own; this image runs posd only. Mount a config file
# and set POSD_CONFIG=/etc/posd/posd.toml (or pass --config), or set every
# value with POSD__ environment variables, and mount brand directories
# wherever the config's `assets` point.
FROM --platform=linux/amd64 debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

RUN useradd --system --home /nonexistent --shell /usr/sbin/nologin posd
COPY ./posd-linux-x86_64 /usr/local/bin/posd
RUN chmod a+x /usr/local/bin/posd

USER posd
EXPOSE 3080

CMD ["/usr/local/bin/posd", "start"]
