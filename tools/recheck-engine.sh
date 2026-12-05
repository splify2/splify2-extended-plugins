#!/bin/sh
# 64 бита: тот же подписанный Alpine sysroot, что в steer/build/recheck-s2p.sh.
# Для MIPS и ARM Alpine не даёт всех нужных float ABI: собираем разделяемый OpenSSL
# под ту же цель zig. В архив .so не попадают: на устройстве их даёт libopenssl3.
set -eu
docker run -i --rm --network=host --entrypoint sh -v "$1:/source:ro" -v "$2:/out" \
    -e "CC=zig cc -target $3 -mcpu=$4" -e "TARGET=$3" -e "INTERP=$5" -e "OWNER=$(id -u):$(id -g)" \
    "${STEER_BUILDER_IMAGE:-steer-builder:wolfssl}" -es <<'BUILD'
set -eu
case "$TARGET" in
    aarch64-*|x86_64-*)
        arch=${TARGET%%-*}
        apk --arch "$arch" --root /tmp/sys --initdb --no-scripts --keys-dir "/usr/share/apk/keys/$arch" \
            --repositories-file /etc/apk/repositories add --no-cache openssl-dev
        inc=-I/tmp/sys/usr/include; libs='-L/tmp/sys/usr/lib -L/tmp/sys/lib' ;;
    *)
        apk add --no-cache perl linux-headers
        ver=3.5.7
        curl -fsSL "https://github.com/openssl/openssl/releases/download/openssl-$ver/openssl-$ver.tar.gz" -o /tmp/ossl.tgz
        echo 'a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8  /tmp/ossl.tgz' | sha256sum -c -
        tar xzf /tmp/ossl.tgz -C /tmp; cd "/tmp/openssl-$ver"
        AR='zig ar' RANLIB='zig ranlib' ./Configure linux-generic32 shared no-asm no-tests no-apps no-docs no-afalgeng
        make -j"$(nproc)" build_libs
        inc="-I$PWD/include"; libs="-L$PWD" ;;
esac
mkdir /tmp/engine; cd /tmp/engine; cp -R /source/Makefile /source/src /source/vendor .
make live CC="$CC" CPPFLAGS="-Isrc $inc -DRECHECK_REQUIRE_QUIC_CLIENT=1" \
    CFLAGS='-Os -std=c11 -ffunction-sections -fdata-sections' LDFLAGS="-Wl,--gc-sections -Wl,--dynamic-linker=$INTERP -s" \
    TLS_FLAGS="$libs -lssl -lcrypto"
cp build/steer-dpi-live /out/steer-dpi-live; chown "$OWNER" /out/steer-dpi-live
BUILD
