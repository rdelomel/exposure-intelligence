FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends tor ca-certificates gettext-base \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor/ei-research

COPY research-onion/railway/torrc.template /etc/tor/torrc.template
COPY research-onion/railway/start-tor.sh /usr/local/bin/start-tor.sh
RUN chmod 0755 /usr/local/bin/start-tor.sh

# Railway Volume mounts as root. The start script fixes ownership before Tor
# starts; Tor then drops privileges to debian-tor via the torrc User setting.
ENTRYPOINT ["/usr/local/bin/start-tor.sh"]
