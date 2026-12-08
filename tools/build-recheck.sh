#!/bin/sh
# Этап RECHECK_SRC ядра, отдельно от семени. Исходные деревья только для чтения.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/../plugins/recheck/steer.src"
. "$STEER_DIR/build/arches.sh"
src=$(cd "${RECHECK_SRC:?укажите дерево движка (ветка steer-plugin)}" && pwd)
plugin=$STEER_DIR/$STEER_PATH
helper=$STEER_DIR/tools/recheck-helper
version=$(cat "$src/VERSION")
case "$version" in ''|*[!0-9.]*) echo 'Некорректная VERSION движка' >&2; exit 1;; esac
if [ -n "${RECHECK_ENGINE:-}" ]; then : "${STEER_ARCH:?готовый движок можно использовать только для одной цели}"; fi
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
for arch in ${STEER_ARCH:-$RECHECK_ARCHES}; do
    case " $RECHECK_ARCHES " in *" $arch "*) ;; *) echo "Нет цели ReCheck: $arch" >&2; exit 1;; esac
    spec=$(printf '%s\n' "$ISAS" | grep "^$arch:") || { echo "Нет $arch в build/arches.sh" >&2; exit 1; }
    rest=${spec#*:}; target=${rest%%:*}; cpu=${rest#*:}
    case "$target" in
        x86_64-*) goarch=amd64;; aarch64-*) goarch=arm64;;
        arm-*) goarch=arm;; mipsel-*) goarch=mipsle;; mips-*) goarch=mips;; *) exit 1;;
    esac
    stage=$work/$arch; mkdir -p "$stage/bin" "$stage/licenses"
    cp -R "$plugin/." "$stage/"
    # s2p допускает --arch только из plugin.json. В архиве заявляем ровно ABI его файлов.
    python3 - "$stage/plugin.json" "$version" "$arch" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1]); m = json.loads(p.read_text())
if m['version'] == '@VERSION@':
    m['version'] = sys.argv[2]
m['arch'] = [sys.argv[3]]
p.write_text(json.dumps(m, ensure_ascii=False, indent=2) + '\n')
PY
    if [ -n "${RECHECK_ENGINE:-}" ]; then cp "$RECHECK_ENGINE" "$stage/bin/steer-dpi-live"
    else
        sh "$here/recheck-engine.sh" "$src" "$stage/bin" "$target" "$cpu" "$(interp_of "$target" "$cpu")"
    fi
    engine=$stage/bin/steer-dpi-live
    readelf -d "$engine" > "$work/dynamic"
    for lib in libssl.so.3 libcrypto.so.3; do grep -Fq "[$lib]" "$work/dynamic" || { echo "Нет зависимости $lib" >&2; exit 1; }; done
    readelf -lW "$engine" | grep -Fq "$(interp_of "$target" "$cpu")]" || { echo "Неверный загрузчик: $arch" >&2; exit 1; }
    grep -aFq -- '--panel-fd3' "$engine" || { echo 'Движок не поддерживает команды панели; проверьте recheck_ref' >&2; exit 1; }
    # ARM OpenWrt имеет как soft-, так и hard-float цели; не исполняем VFP на soft-float.
    case "$target" in *musleabi) goarm=7,softfloat;; *) goarm=7;; esac
    CGO_ENABLED=0 GOOS=linux GOARCH=$goarch GOARM=$goarm GOMIPS=softfloat go build -trimpath -ldflags='-s -w' \
        -o "$stage/bin/adapter" "$helper/main.go" "$helper/panel.go"
    cp "$(go env GOROOT)/LICENSE" "$stage/licenses/go-BSD.txt"
    cp "$src/integration/steer/COPYING" "$stage/licenses/adapter-GPL-3.0.txt"
    cp "$src/NOTICE-preset-domains" "$stage/licenses/preset-domains-NOTICE.txt"
    cp "$src/LICENSE-APACHE-2.0" "$stage/licenses/preset-domains-Apache-2.0.txt"
    (cd "$src" && find vendor -type f \( -iname 'license*' -o -iname 'notice*' -o -name COPYING \) \
        -exec cp --parents -t "$stage/licenses/" '{}' +)
    "$S2P" lint --official --arch "$arch" "$stage"
    if [ -n "${S2P_KEY:-}" ]; then set -- --key "$S2P_KEY"; else set -- --unsigned; fi
    "$S2P" build "$stage" --arch "$arch" "$@" -o "$S2P_OUT_DIR"
done
