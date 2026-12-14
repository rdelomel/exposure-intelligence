#!/bin/sh
set -eu
install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor
exec runuser -u debian-tor -- tor -f /etc/tor/torrc
