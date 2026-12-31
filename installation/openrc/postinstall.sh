#!/bin/sh
set -e

if ! id ocserv-tiny >/dev/null 2>&1; then
    addgroup -S ocserv-tiny 2>/dev/null || true
    adduser -S -D -H -h /nonexistent -s /sbin/nologin -G ocserv-tiny ocserv-tiny
fi

# Only has an effect on upgrades of a running server.
if command -v rc-service >/dev/null && rc-service ocserv-tiny status >/dev/null 2>&1; then
    rc-service ocserv-tiny restart
fi

echo "Configure:  ocserv-tiny tui --db /var/lib/ocserv-tiny/server.db"
echo "Then start: rc-update add ocserv-tiny && rc-service ocserv-tiny start"
