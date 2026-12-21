#!/bin/sh
# Starts as root only long enough to make /data writable for the runtime
# user, then drops privileges. PUID/PGID let a bind-mounted data folder stay
# owned by your own account on Linux (set them to `id -u` / `id -g`).
set -e

PUID="${PUID:-10001}"
PGID="${PGID:-10001}"

if [ "$(id -u)" = "0" ]; then
    mkdir -p /data
    if [ "$(stat -c %u /data)" != "$PUID" ] || [ "$(stat -c %g /data)" != "$PGID" ]; then
        chown -R "$PUID:$PGID" /data
    fi
    export HOME=/data
    exec setpriv --reuid="$PUID" --regid="$PGID" --clear-groups -- "$@"
fi

exec "$@"
