#!/bin/sh
if command -v rc-service >/dev/null; then
    rc-service --ifstarted ocserv-tiny stop || true
    rc-update del ocserv-tiny >/dev/null 2>&1 || true
fi
