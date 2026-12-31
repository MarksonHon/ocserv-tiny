#!/bin/sh
. "${IPKG_INSTROOT}/lib/functions.sh"

if ! grep -q '^ocserv-tiny:' "${IPKG_INSTROOT}/etc/passwd"; then
    gid=$(group_add_next ocserv-tiny)
    user_add ocserv-tiny "" "$gid" ocserv-tiny /var/run/ocserv-tiny /bin/false
fi

# Only has an effect on upgrades of a running server.
if [ -z "$IPKG_INSTROOT" ] && /etc/init.d/ocserv-tiny running; then
    /etc/init.d/ocserv-tiny restart
fi

echo "Configure:  ocserv-tiny tui --db /etc/ocserv-tiny/server.db"
echo "Then start: /etc/init.d/ocserv-tiny enable && /etc/init.d/ocserv-tiny start"
