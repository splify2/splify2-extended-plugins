#!/bin/sh
# Сборка пакета recheck для OpenWrt без SDK: один .apk (и .ipk) со всем внутри — движок
# steer-dpi-live статически (musl + OpenSSL), служба, хук WAN и страница LuCI.
#
#   sh build.sh                     aarch64_cortex-a53 и x86_64
#   RECHECK_ARCH=<арх> sh build.sh  одна архитектура (id из arches.sh ядра steer)
#
# Как у steer и steer-box-connector: образ steer-builder:wolfssl (zig-кросскомпилятор), цели и mcpu —
# из steer/build/arches.sh (STEER_DIR, по умолчанию ../steer; нет — встроенный список двух
# целей), упаковка — apk mkpkg в alpine и ipkg-build. OpenSSL нужной версии собирается под цель в
# контейнере и кэшируется ВНЕ репозитория: RECHECK_OPENSSL_CACHE (по умолчанию
# ~/.cache/recheck-openssl/<арх>). Нужна сеть (apk в контейнерах, загрузка OpenSSL один раз);
# docker — с --network=host. Файлы, что пишет docker, чистятся и отдаются chown внутри контейнера:
# сборка идёт и не от root.
set -eu
cd "$(dirname "$0")"
ROOT="$PWD"
VERSION="$(cat VERSION)"
OUT="$ROOT/out"
mkdir -p "$OUT" build

OPENSSL_VERSION=3.5.7
OPENSSL_SHA256=a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz"
CACHE_ROOT="${RECHECK_OPENSSL_CACHE:-$HOME/.cache/recheck-openssl}"
BASE_IMAGE="${STEER_BUILDER_IMAGE:-steer-builder:wolfssl}"
IMAGE=recheck-builder:1
OWNER="$(id -u):$(id -g)"

STEER_DIR="${STEER_DIR:-$ROOT/../steer}"
if [ -f "$STEER_DIR/build/arches.sh" ]; then
    . "$STEER_DIR/build/arches.sh"
else
    ISAS="
aarch64_cortex-a53:aarch64-linux-musl:cortex_a53
x86_64:x86_64-linux-musl:baseline
"
fi
WANT="${RECHECK_ARCH:-aarch64_cortex-a53 x86_64}"

docker image inspect "$BASE_IMAGE" >/dev/null 2>&1 || { echo "нет образа $BASE_IMAGE (собирается из steer/build/Dockerfile)" >&2; exit 1; }
# Образ сборщика плюс perl и make для Configure OpenSSL; один раз.
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    printf 'FROM %s\nRUN apk add --no-cache perl make\n' "$BASE_IMAGE" | docker build -q --network=host -t "$IMAGE" - >/dev/null 2>&1
fi

# Исходники OpenSSL — один раз, с проверкой sha256.
SRC_TGZ="$CACHE_ROOT/openssl-$OPENSSL_VERSION.tar.gz"
mkdir -p "$CACHE_ROOT"
if [ ! -f "$SRC_TGZ" ] || ! echo "$OPENSSL_SHA256  $SRC_TGZ" | sha256sum -c - >/dev/null 2>&1; then
    curl -fsSL "$OPENSSL_URL" -o "$SRC_TGZ.part"
    echo "$OPENSSL_SHA256  $SRC_TGZ.part" | sha256sum -c - >/dev/null || { rm -f "$SRC_TGZ.part"; echo "sha256 OpenSSL не совпала" >&2; exit 1; }
    mv "$SRC_TGZ.part" "$SRC_TGZ"
fi

openssl_target() {  # ТРОЙКА -> цель Configure
    case "$1" in
        aarch64-*) echo linux-aarch64 ;;
        x86_64-*) echo linux-x86_64 ;;
        *) echo linux-generic32 ;;
    esac
}

NAME=recheck
DESC="recheck: адаптивный обход DPI для прямого трафика (движок, служба и страница LuCI)"
DEPS="kmod-nfnetlink-queue kmod-nft-queue kmod-nf-conntrack-netlink ca-bundle"

tree() {  # АРХ БИНАРНИК -> каталог дерева
    _r="build/pkg/$1"
    rm -rf "$_r"
    mkdir -p "$_r/usr/sbin" "$_r/www" "$_r/usr/share/recheck/licenses"
    cp "$2" "$_r/usr/sbin/steer-dpi-live"
    cp -a integration/openwrt/root/. "$_r/"
    cp -a integration/openwrt/luci/htdocs/. "$_r/www/"
    cp integration/openwrt/recheck-wan-event "$_r/usr/sbin/recheck-wan-event"
    cp vendor/zapret2/LICENSE.txt "$_r/usr/share/recheck/licenses/zapret2.txt"
    cp vendor/rfc/LICENSE.md "$_r/usr/share/recheck/licenses/rfc.txt"
    cp NOTICE "$_r/usr/share/recheck/licenses/preset-domains-NOTICE.txt"
    cp LICENSE-APACHE-2.0 "$_r/usr/share/recheck/licenses/preset-domains-Apache-2.0.txt"
    cp "build/openssl-LICENSE.txt" "$_r/usr/share/recheck/licenses/openssl.txt"
    find "$_r" -type d -exec chmod 0755 {} +
    find "$_r" -type f -exec chmod 0644 {} +
    chmod 0755 "$_r/usr/sbin/steer-dpi-live" "$_r/usr/sbin/recheck-wan-event" "$_r/etc/init.d/recheck" \
        "$_r/etc/hotplug.d/iface/96-recheck" "$_r/usr/libexec/rpcd/recheck"
    echo "$_r"
}

pack_apk() {  # АРХ ДЕРЕВО
    docker run --rm --network=host -v "$ROOT":/w -w /w alpine:latest sh -c \
        "apk add --no-cache apk-tools >/dev/null 2>&1; rm -rf /tmp/t; cp -a $2 /tmp/t; chown -R 0:0 /tmp/t; apk mkpkg \
           --info name:$NAME --info version:$VERSION-r1 --info description:'$DESC' \
           --info arch:$1 --info depends:'$DEPS' \
           --script post-install:integration/openwrt/scripts/postinst --script post-upgrade:integration/openwrt/scripts/postinst \
           --script pre-deinstall:integration/openwrt/scripts/prerm --script post-deinstall:integration/openwrt/scripts/postrm \
           -F /tmp/t -o out/$NAME-$VERSION-1_$1.apk; rc=\$?; chown $OWNER out/$NAME-$VERSION-1_$1.apk 2>/dev/null; exit \$rc" >/dev/null 2>&1 \
        || { echo "    (apk не собрался: $1)"; return 1; }
}

IPKG=build/ipkg-build
pack_ipk() {  # АРХ ДЕРЕВО
    [ -x "$IPKG" ] || { [ -x "$STEER_DIR/build/ipkg-build" ] && cp "$STEER_DIR/build/ipkg-build" "$IPKG"; } || return 0
    mkdir -p "$2/CONTROL"
    {
        echo "Package: $NAME"
        echo "Version: $VERSION-1"
        echo "Depends: $(echo $DEPS | sed 's/ /, /g')"
        echo "Architecture: $1"
        echo "Maintainer: splify2"
        echo "Section: net"
        echo "Description: $DESC"
    } > "$2/CONTROL/control"
    echo /etc/config/recheck > "$2/CONTROL/conffiles"
    for _h in postinst prerm postrm; do cp "integration/openwrt/scripts/$_h" "$2/CONTROL/$_h"; chmod 0755 "$2/CONTROL/$_h"; done
    if "$IPKG" "$2" "$OUT" >/dev/null 2>&1; then
        mv "$OUT/${NAME}_${VERSION}-1_$1.ipk" "$OUT/$NAME-$VERSION-1_$1.ipk" 2>/dev/null || true
    else
        echo "    (ipk не собрался: $1)"
    fi
    rm -rf "$2/CONTROL"
}

echo "$NAME $VERSION (OpenSSL $OPENSSL_VERSION, статически)"
for arch in $WANT; do
    spec="$(printf '%s\n' "$ISAS" | grep "^$arch:" || true)"
    [ -n "$spec" ] || { echo "неизвестная архитектура: $arch" >&2; exit 1; }
    rest=${spec#*:}; target=${rest%%:*}; mcpu=${rest#*:}
    printf '  %-24s ' "$arch"
    cache="$CACHE_ROOT/$arch"
    mkdir -p "$cache" "build/$arch"
    # Всё в контейнере: OpenSSL (если нет в кэше) и движок; снаружи остаются только выходные файлы.
    docker run --rm --network=host --entrypoint sh \
        -v "$ROOT":/w:ro -v "$CACHE_ROOT":/cache -v "$ROOT/build/$arch":/out \
        -e CC="zig cc -target $target -mcpu=$mcpu" -e AR="zig ar" -e RANLIB="zig ranlib" \
        -e CTARGET="$(openssl_target "$target")" -e OSSL="$OPENSSL_VERSION" -e ARCH="$arch" -e OWNER="$OWNER" \
        "$IMAGE" -c '
set -eu
P=/cache/$ARCH
if [ ! -f $P/lib/libssl.a ] || [ ! -f $P/lib/libcrypto.a ]; then
    rm -rf /tmp/ossl && mkdir /tmp/ossl && tar -xzf /cache/openssl-$OSSL.tar.gz -C /tmp/ossl --strip-components=1
    cd /tmp/ossl
    # no-asm: сборка не зависит от ассемблерных вставок perlasm под zig; движку криптография QUIC
    # нужна на первых пакетах соединения, а не на потоке.
    ./Configure $CTARGET no-shared no-asm no-tests no-docs no-apps no-engine no-dso no-afalgeng \
        no-ui-console no-comp no-ssl3 no-weak-ssl-ciphers --prefix=$P --libdir=lib >/tmp/conf.log 2>&1 || { tail -20 /tmp/conf.log; exit 1; }
    make -j"$(nproc)" build_libs >/tmp/mk.log 2>&1 || { tail -30 /tmp/mk.log; exit 1; }
    make install_dev >/dev/null 2>&1
    cp LICENSE.txt $P/LICENSE.txt
fi
rm -rf /tmp/b && mkdir -p /tmp/b && cp -a /w/Makefile /w/src /w/vendor /tmp/b/ && cd /tmp/b
make live CC="$CC" \
    CPPFLAGS="-Isrc -I$P/include -DRECHECK_REQUIRE_QUIC_CLIENT=1" \
    CFLAGS="-O2 -std=c11 -Wall -Wextra -ffunction-sections -fdata-sections" \
    LDFLAGS="-static -Wl,--gc-sections -s" TLS_FLAGS="$P/lib/libssl.a $P/lib/libcrypto.a" 2>&1 | tail -30
cp build/steer-dpi-live /out/steer-dpi-live
cp $P/LICENSE.txt /out/openssl-LICENSE.txt
chown -R $OWNER /out /cache/$ARCH 2>/dev/null || true
' >"build/$arch.log" 2>&1 && [ -s "build/$arch/steer-dpi-live" ] || { echo "FAILED — build/$arch.log"; tail -15 "build/$arch.log"; exit 1; }
    cp "build/$arch/openssl-LICENSE.txt" build/openssl-LICENSE.txt
    r="$(tree "$arch" "build/$arch/steer-dpi-live")"
    pack_apk "$arch" "$r" && pack_ipk "$arch" "$r" &&
        echo "$(stat -c %s "build/$arch/steer-dpi-live") bytes, apk $(stat -c %s "out/$NAME-$VERSION-1_$arch.apk")"
done
