#!/bin/sh
set -e

if ! id ocserv-tiny >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin ocserv-tiny
fi

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    # Only has an effect on upgrades of a running server.
    systemctl try-restart ocserv-tiny.service
fi

echo "Configure:  ocserv-tiny tui --db /var/lib/ocserv-tiny/server.db"
echo "Then start: systemctl enable --now ocserv-tiny"
