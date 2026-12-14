#!/bin/sh
set -eu

: "${WEB_HOST:?Set WEB_HOST to the Railway private DNS name of the web service}"

case "$WEB_HOST" in
  *[!a-zA-Z0-9.-]*)
    echo "WEB_HOST contains unsupported characters" >&2
    exit 1
    ;;
esac

# Railway mounts volumes as root. Ensure Tor's persistent state is private
# and writable by the unprivileged daemon account.
mkdir -p /var/lib/tor/ei-research
chown -R debian-tor:debian-tor /var/lib/tor
chmod 0700 /var/lib/tor /var/lib/tor/ei-research

envsubst '${WEB_HOST}' < /etc/tor/torrc.template > /tmp/torrc
chown root:root /tmp/torrc
chmod 0644 /tmp/torrc

exec tor -f /tmp/torrc
