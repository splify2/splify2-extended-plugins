# splify2-extended-plugins

Расширенные плагины платформы splify2/steer: то, что не входит в основную поставку, но делается тем же API и ставится
из вкладки «Плагины» splify2. Пользуются платформой только через её API
([plugin-sdk](https://github.com/splify2/plugin-sdk)): `s2p lint --official` чистый, тест совместимости SDK проходит.

| Плагин | Что делает |
|---|---|
| [`recheck`](plugins/recheck) | обработчик очередей для выбранного прямого трафика. Манифест, команды `recheck-info` / `recheck-forget` и Go-адаптер — из steer; движок `steer-dpi-live` и его версия — из [`plugins/recheck/engine`](plugins/recheck/engine) (GPL-3.0-only) |
| [`desktop-api`](plugins/desktop-api) | шлюз `/v1/...` для приложений вне LuCI (Desktop): вход устройств по токенам, вызовы, задания, события ядра. Файл `cgi/splify2-api` (ucode) хост splify2 выставляет в `/www/cgi-bin`, пока плагин включён (`splify2.cgi`, splify2-api 1.2, право `splify2.cgi`); устройства — в `/etc/steer/plugins/conf/desktop-api`. Тексты отказов — кодами `gateway.*`, словари `i18n/backend` |
| [`tgws`](plugins/tgws) | мост Telegram: соединения клиентов сети с дата-центрами Telegram уходят веб-сокетом через Cloudflare, в приложении ничего не настраивается; пул доменов, пути дата-центров и туннели WARP — в настройках во вкладке «Плагины». Исходник — в дереве ядра steer (`plugins/tgws`, программа на C), отсюда собирается архив |

## Сборка и проверка

```sh
sh plugins/build.sh                      # lint и сборка плагинов в plugins/dist (без подписи)
S2P_KEY=ключ.sec sh plugins/build.sh     # с подписью
STEER_DIR=/путь/к/steer RECHECK_SRC=plugins/recheck/engine STEER_ARCH=x86_64 sh plugins/build.sh recheck
STEER_DIR=<steer> sh plugins/build.sh tgws   # tgws: .s2p по архитектурам, под которые steer собрал программу (./build.sh)

PLUGIN_SDK=<plugin-sdk> sh tests/desktopapimatch.sh   # стенд desktop-api (ucode из docker-образа openwrt/rootfs)
```

ReCheck требует **steer ≥ 2.4** (`steer-api ^1.7`) и **OpenSSL ≥ 3.2 с QUIC** (`libopenssl3` в OpenWrt 25.12).
Для сборки нужны `s2p`, Go ≥ 1.22 и Docker-образ ядра (`docker build -t steer-builder:wolfssl /путь/к/steer/build`).
`RECHECK_SRC` должен поддерживать `--panel-fd3` (ветка `steer-plugin`); без `STEER_ARCH` собираются все десять целей ReCheck.
Если движок уже собран этим же рецептом ядра, задайте `STEER_ARCH` и `RECHECK_ENGINE` — путь к соответствующему `steer-dpi-live`.
Если в прежнем индексе уже опубликован ReCheck 0.3.0, переход на 0.2.1 не будет обычным обновлением: проверьте выбор версии перед выпуском.
