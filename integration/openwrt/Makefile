include $(TOPDIR)/rules.mk

PKG_NAME:=recheck
PKG_VERSION:=0.1.0
PKG_RELEASE:=2
PKG_LICENSE:=Proprietary MIT BSD-2-Clause GPL-3.0-only Apache-2.0
PKG_BUILD_PARALLEL:=1
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/recheck
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Private adaptive DPI engine for steer
  DEPENDS:=+libopenssl +libgcc +ca-bundle +kmod-nfnetlink-queue
endef

define Package/recheck/description
  Bounded native traffic monitor, detector and modification selector.
  Requires the private steer recheck controller adapter. Installation does
  not enable interception or change firewall rules.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./source/Makefile ./source/src ./source/vendor $(PKG_BUILD_DIR)/
endef

define Build/Compile
	+$(MAKE) -C $(PKG_BUILD_DIR) live \
		CC="$(TARGET_CC)" \
		CPPFLAGS="$(TARGET_CPPFLAGS) -Isrc -DRECHECK_REQUIRE_QUIC_CLIENT=1" \
		CFLAGS="$(TARGET_CFLAGS) -std=c11 -Wall -Wextra -Werror" \
		LDFLAGS="$(TARGET_LDFLAGS)" TLS_FLAGS="-lssl -lcrypto"
endef

define Package/recheck/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/share/recheck/licenses $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/build/steer-dpi-live $(1)/usr/sbin/steer-dpi-live
	$(INSTALL_BIN) ./files/steer-recheck $(1)/usr/sbin/steer-recheck
	$(INSTALL_BIN) ./files/recheck-wan-event $(1)/usr/sbin/recheck-wan-event
	$(INSTALL_DATA) ./files/96-recheck $(1)/etc/hotplug.d/iface/96-recheck
	$(INSTALL_DATA) ./files/wan.map.example $(1)/usr/share/recheck/wan.map.example
	$(INSTALL_DATA) ./files/example.conf $(1)/usr/share/recheck/example.conf
	$(INSTALL_DATA) ./files/COPYING $(1)/usr/share/recheck/licenses/steer-adapter.txt
	$(INSTALL_DATA) ./source/vendor/zapret2/LICENSE.txt $(1)/usr/share/recheck/licenses/zapret2.txt
	$(INSTALL_DATA) ./source/vendor/rfc/LICENSE.md $(1)/usr/share/recheck/licenses/rfc.txt
	$(INSTALL_DATA) ./source/NOTICE $(1)/usr/share/recheck/licenses/preset-domains-NOTICE.txt
	$(INSTALL_DATA) ./source/LICENSE-APACHE-2.0 $(1)/usr/share/recheck/licenses/preset-domains-Apache-2.0.txt
endef

$(eval $(call BuildPackage,recheck))
