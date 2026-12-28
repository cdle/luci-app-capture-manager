include $(TOPDIR)/rules.mk

PKG_VERSION:=0.2.16
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=Capture Manager Contributors
LUCI_TITLE:=LuCI support for Capture Manager
LUCI_DEPENDS:=+luci-base +luci-lib-uqr +capture-manager
LUCI_PKGARCH:=all

define Package/luci-app-capture-manager/postinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
rm -f /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache
/etc/init.d/rpcd reload 2>/dev/null || :
endef

define Package/luci-app-capture-manager/postrm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
rm -f /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache
/etc/init.d/rpcd reload 2>/dev/null || :
endef

include $(TOPDIR)/feeds/luci/luci.mk
