#!/bin/sh
set -eu
version=0.2.21-r1
mkdir -p out backend/usr/sbin backend/etc/config backend/etc/init.d backend/usr/libexec/rpcd \
  frontend/www translation/usr/lib/lua/luci/i18n translation/etc/uci-defaults
cp service backend/usr/sbin/capture-manager
cp files/capture-manager.conf backend/etc/config/capture-manager
cp files/capture-manager.init backend/etc/init.d/capture-manager
cp files/rpc backend/usr/libexec/rpcd/capture-manager
cp -R root/usr frontend/
cp -R htdocs/luci-static frontend/www/
cp capture-manager.zh-cn.lmo translation/usr/lib/lua/luci/i18n/
printf '%s\n' "uci set luci.languages.zh_cn='简体中文 (Simplified Chinese)'" 'uci commit luci' > translation/etc/uci-defaults/luci-i18n-capture-manager-zh-cn
find backend frontend translation -name '._*' -delete
find backend frontend translation -type f -exec chmod 644 '{}' +
find backend frontend translation -type d -exec chmod 755 '{}' +
chmod 600 backend/etc/config/capture-manager
chmod 755 backend/usr/sbin/capture-manager backend/etc/init.d/capture-manager backend/usr/libexec/rpcd/capture-manager
mkdir -p backend/lib/apk/packages
echo /etc/config/capture-manager > backend/lib/apk/packages/capture-manager.conffiles
(cd backend && sha256sum etc/config/capture-manager | awk '{print "/" $2, $1}') > backend/lib/apk/packages/capture-manager.conffiles_static

pack() {
  dir=$1 name=$2 arch=$3 depends=$4
  mkdir -p "$dir/lib/apk/packages"
  (cd "$dir" && find . -type f ! -path './lib/apk/*' | sed 's/^\.//' | sort) > "$dir/lib/apk/packages/$name.list"
  chown -R 0:0 "$dir"
  find "$dir" -exec touch -d "@$SOURCE_DATE_EPOCH" '{}' +
  printf '%s\n' '#!/bin/sh' '[ "$IPKG_NO_SCRIPT" = 1 ] && exit 0' '. "${IPKG_INSTROOT}/lib/functions.sh"' "export pkgname=$name" > base
  cp base post
  if [ "$dir" = backend ]; then
    echo '[ -n "$IPKG_INSTROOT" ] || chmod 0600 /etc/config/capture-manager || exit 1' >> post
    echo '[ -n "$IPKG_INSTROOT" ] || mkdir -p /etc/capture-manager' >> post
    echo '[ -n "$IPKG_INSTROOT" ] || chmod 0700 /etc/capture-manager || exit 1' >> post
    echo '[ -n "$IPKG_INSTROOT" ] || rm -f /usr/share/capture-manager/index.html /www/luci-static/resources/capture-desk.js /www/luci-static/resources/capture-desk.css /var/run/capture-manager/panel.port' >> post
  fi
  echo 'default_postinst || exit 1' >> post
  cp base pre
  if [ "$dir" = backend ]; then
    cat >> pre <<'EOF'
command -v nft >/dev/null 2>&1 && nft delete table inet capture_manager 2>/dev/null || :
EOF
  fi
  echo 'default_prerm' >> pre
  set -- --script post-install:post --script pre-deinstall:pre
  if [ "$dir" != translation ]; then
    echo '[ -z "$IPKG_INSTROOT" ] || exit 0' >> post
    echo 'rm -f /tmp/luci-indexcache.*' >> post
    echo 'rm -rf /tmp/luci-modulecache' >> post
    echo '[ -n "$IPKG_INSTROOT" ] || /etc/init.d/rpcd reload 2>/dev/null || :' >> post
    printf '%s\n' '#!/bin/sh' '[ -z "$IPKG_INSTROOT" ] && [ "$IPKG_NO_SCRIPT" != 1 ] || exit 0' > postrm
    if [ "$dir" = backend ]; then
      cat >> postrm <<'EOF'
command -v nft >/dev/null 2>&1 && nft delete table inet capture_manager 2>/dev/null || :
if [ -f /var/run/capture-manager/route_localnet.state ]; then
  read iface prior < /var/run/capture-manager/route_localnet.state
  case "$iface" in
    ''|*[!a-zA-Z0-9_.:-]*) ;;
    *) [ -w "/proc/sys/net/ipv4/conf/$iface/route_localnet" ] && echo "$prior" > "/proc/sys/net/ipv4/conf/$iface/route_localnet" ;;
  esac
  rm -f /var/run/capture-manager/route_localnet.state
fi
rm -rf /var/run/capture-manager /var/log/capture-manager
EOF
    else
      echo 'rm -f /tmp/luci-indexcache.*' >> postrm
    fi
    echo '/etc/init.d/rpcd reload 2>/dev/null || :' >> postrm
    set -- "$@" --script post-deinstall:postrm
  fi
  apk mkpkg --compat 3.0.5 --info "name:$name" --info "version:$version" --info "arch:$arch" \
    --info 'description:Capture Manager - selective LAN HTTPS capture' --info "depends:$depends" \
    "$@" --files "$dir" --output "out/$name-$version.apk" >&2
}
pack backend capture-manager "$1" 'procd rpcd uci ubus ca-bundle firewall4 nftables-json'
pack frontend luci-app-capture-manager noarch 'luci-base luci-lib-uqr capture-manager'
pack translation luci-i18n-capture-manager-zh-cn noarch 'luci-app-capture-manager'
cd out
tar cf - ./*.apk
