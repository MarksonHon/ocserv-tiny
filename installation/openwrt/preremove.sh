#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
/etc/init.d/ocserv-tiny stop || true
/etc/init.d/ocserv-tiny disable || true
