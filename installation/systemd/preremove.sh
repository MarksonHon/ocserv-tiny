#!/bin/sh
# Debian passes "upgrade" and RPM passes 1 when the package is only replaced.
case "$1" in
    upgrade | 1) exit 0 ;;
esac

if [ -d /run/systemd/system ]; then
    systemctl disable --now ocserv-tiny.service || true
fi
