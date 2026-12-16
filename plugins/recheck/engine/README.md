# Движок ReCheck

> Прежняя панель splify2 скоро закроется. Проект переходит на [SteerUI](https://github.com/splify2/releases/tree/steerui-dist). Подробности перехода для текущих пользователей появятся в [README](https://github.com/splify2/splify2-extended-plugins).

Из этих исходников собирается `steer-dpi-live` для плагина `recheck`. [Манифест и обёртка](https://github.com/splify2/steer/tree/main/plugins/recheck) находятся в репозитории Steer. Версию движка задаёт [VERSION](VERSION).

[Чат в Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/splify2-extended-plugins/issues) · [Поддержать проект](https://pay.cloudtips.ru/p/fb925110)

## Быстрый старт

Для проверки уже установленного плагина выполните на роутере `steer plugin status recheck` и `steer version --json`. Архив ReCheck 0.3.5 требует `steer-api ^1.7` и `splify2-api ^1.0`. Доступные архитектуры указаны в [индексе](https://splify2.github.io/splify2-extended-plugins/index.json).

## Поддержка

[Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/splify2-extended-plugins/issues) · [CloudTips](https://pay.cloudtips.ru/p/fb925110)

Укажите версию плагина, архитектуру роутера, версию OpenWrt и текст ошибки. Уберите из журнала адреса серверов и ключи.

## Сборка для одной архитектуры

Нужны `s2p` из [SDK](https://github.com/splify2/plugin-sdk), дерево Steer, Docker, Go 1.22, Python 3 и `readelf`. Команды рассчитаны на соседние клоны `steer` и `plugin-sdk`. Запускайте их из корня репозитория.

```sh
export STEER_DIR="$PWD/../steer"
export PLUGIN_SDK="$PWD/../plugin-sdk"
export RECHECK_SRC="$PWD/plugins/recheck/engine"
docker build -t steer-builder:wolfssl "$STEER_DIR/build"
STEER_ARCH=x86_64 sh plugins/build.sh recheck
```

[Скрипт сборки](../../../tools/build-recheck.sh) берёт список целей из [steer.src](../steer.src), проверяет загрузчик и зависимости `libssl.so.3` и `libcrypto.so.3`. Без `S2P_KEY` результат в `plugins/dist/` не подписан. [Параметры сборки в CI](../../../.github/workflows/release.yml).

## Лицензия

Для исходников движка указана [GPL-3.0-only](integration/steer/COPYING). В манифесте всего плагина указано `GPL-3.0-only AND LicenseRef-ReCheck-Proprietary`.

[Условия zapret2](vendor/zapret2/LICENSE.txt) · [Условия RFC](vendor/rfc/LICENSE.md) · [Источники списков](NOTICE-preset-domains) · [Apache License 2.0](LICENSE-APACHE-2.0)
