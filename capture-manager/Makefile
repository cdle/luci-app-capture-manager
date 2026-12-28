include $(TOPDIR)/rules.mk

PKG_NAME:=capture-manager
PKG_VERSION:=0.2.17
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=Capture Manager Contributors
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKG_BUILD_FLAGS:=no-mips16

ifeq ($(strip $(CM_PREBUILT_DIR)),)
  ifneq ($(wildcard $(TOPDIR)/feeds/packages/lang/golang/golang1.27),)
    PKG_BUILD_DEPENDS:=golang1.27/host
  else
    PKG_BUILD_DEPENDS:=golang/host
  endif
  GO_PKG:=capture-manager
  GO_PKG_BUILD_PKG:=$(GO_PKG)
endif

include $(INCLUDE_DIR)/package.mk

ifeq ($(strip $(CM_PREBUILT_DIR)),)
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk
CM_BINARY=$(GO_PKG_BUILD_BIN_DIR)/capture-manager
define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) $(filter-out %_test.go,$(wildcard ./src/*.go)) ./src/go.mod ./src/go.sum $(PKG_BUILD_DIR)/
endef
else
CM_BINARY=$(PKG_BUILD_DIR)/capture-manager
define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(INSTALL_BIN) "$(CM_PREBUILT_DIR)/capture-manager-$(ARCH)" $(CM_BINARY)
endef
define Build/Configure
endef
define Build/Compile
endef
endif

define Package/capture-manager
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Selective LAN HTTPS capture (Go transparent proxy + nft DNAT)
  DEPENDS:=@(aarch64||x86_64) +procd +rpcd +uci +ubus +ca-bundle +firewall4 +nftables-json
  URL:=https://example.invalid/capture-manager
endef

define Package/capture-manager/description
 Selective per-device domain capture for OpenWrt. Uses nftables MAC-based DNAT,
 a Go transparent HTTP/HTTPS proxy with selective TLS interception, SQLite or
 PostgreSQL storage, a Shadowrocket-style JavaScript flow engine, panel, MCP
 and LuCI integration. The management UI is a native LuCI JS view backed by
 rpcd/ACL; only the loopback MCP endpoint remains as a local HTTP listener.
 Disabled by default and captures no devices until explicitly configured.
endef

define Package/capture-manager/conffiles
/etc/config/capture-manager
endef

define Package/capture-manager/postinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
chmod 0600 /etc/config/capture-manager || exit 1
mkdir -p /etc/capture-manager && chmod 0700 /etc/capture-manager || exit 1
rm -f /usr/share/capture-manager/index.html /www/luci-static/resources/capture-desk.js /www/luci-static/resources/capture-desk.css /var/run/capture-manager/panel.port
/etc/init.d/rpcd reload 2>/dev/null || :
endef

define Package/capture-manager/postrm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
command -v nft >/dev/null 2>&1 && nft delete table inet capture_manager 2>/dev/null || :
if [ -f /var/run/capture-manager/route_localnet.state ]; then
	read iface prior < /var/run/capture-manager/route_localnet.state
	case "$$iface" in
		''|*[!a-zA-Z0-9_.:-]*) ;;
		*) [ -w "/proc/sys/net/ipv4/conf/$$iface/route_localnet" ] && echo "$$prior" > "/proc/sys/net/ipv4/conf/$$iface/route_localnet" ;;
	esac
	rm -f /var/run/capture-manager/route_localnet.state
fi
rm -rf /var/run/capture-manager /var/log/capture-manager
/etc/init.d/rpcd reload 2>/dev/null || :
endef

define Package/capture-manager/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec/rpcd
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d
	$(INSTALL_BIN) $(CM_BINARY) $(1)/usr/sbin/capture-manager
	$(INSTALL_BIN) ./files/capture-manager.init $(1)/etc/init.d/capture-manager
	$(INSTALL_CONF) ./files/capture-manager.conf $(1)/etc/config/capture-manager
	$(INSTALL_BIN) ./files/rpc $(1)/usr/libexec/rpcd/capture-manager
endef

$(eval $(call BuildPackage,capture-manager))
