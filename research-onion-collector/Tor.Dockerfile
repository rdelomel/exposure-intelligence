FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tor ca-certificates util-linux && rm -rf /var/lib/apt/lists/* && install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor
COPY research-onion-collector/torrc /etc/tor/torrc
COPY research-onion-collector/tor-entrypoint.sh /usr/local/bin/tor-entrypoint
RUN chmod 0755 /usr/local/bin/tor-entrypoint
ENTRYPOINT ["/usr/local/bin/tor-entrypoint"]
