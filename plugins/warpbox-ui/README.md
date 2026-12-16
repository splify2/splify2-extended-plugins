# warpbox-ui для Andromeda

> Прежняя панель splify2 скоро закроется. Проект переходит на [SteerUI](https://github.com/splify2/releases/tree/steerui-dist). Подробности перехода для текущих пользователей появятся в [README](https://github.com/splify2/splify2-extended-plugins).

Плагин показывает состояние выходов WARP и добавляет их настройки в интерфейс прежней панели. Туннелями управляет плагин Steer `warpbox`.

[Чат в Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/splify2-extended-plugins/issues) · [Поддержать проект](https://pay.cloudtips.ru/p/fb925110)

## Установка

На вкладке **Плагины** проверьте `warpbox` и установите `warpbox-ui`. [Манифест](plugin.json) требует `warpbox ^2.1`, `host-api ^1.0` и `splify2-api ^1.0`. Проверьте состояние обоих плагинов по SSH.

```sh
steer plugin status warpbox
steer plugin status warpbox-ui
```

## Поддержка

[Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/splify2-extended-plugins/issues) · [CloudTips](https://pay.cloudtips.ru/p/fb925110)

Укажите версии обоих плагинов, Steer и Andromeda. Не прикладывайте ключи туннелей.

## Настройка выхода

В карточке **WARP** создайте выход, задайте число туннелей и способ выбора. В правиле откройте **Куда** и выберите этот выход. Для новых выходов в [настройках](settings.schema.json) доступны протоколы `awg` и `masque`, от 1 до 255 туннелей и режимы `latency` или `order`.

[Интерфейс](ui-src/index.tsx) читает состояние через `status.outputs` и записывает изменения через `host.core.edit`. [Обработчик RPC](rpc/warpbox) предоставляет четыре метода.

| Метод | Права | Действие |
|---|---|---|
| `scan {group}` | write | Запускает фоновый подбор точек входа |
| `scan_state {group}` | read | Возвращает ход и результат подбора |
| `defaults_get` | read | Читает настройки новых выходов |
| `defaults_set` | write | Сохраняет настройки новых выходов |

## Для разработчиков

Команды выполняются из `plugins/warpbox-ui/`. Нужны Node.js, npm, соседний клон [SDK](https://github.com/splify2/plugin-sdk) и `s2p` в `PATH`. Пакет `@splify2/plugin-api` берётся из SDK.

```sh
export PLUGIN_SDK="$(cd ../../../plugin-sdk && pwd)"
(cd "$PLUGIN_SDK/packages/plugin-api" && npm install && npm run build)
npm install --no-save "$PLUGIN_SDK/packages/plugin-api" preact@^10.29.7 vite@^7 typescript@~6.0.2 esbuild
npm run check
npm test
sh tests/rpc.sh
s2p lint --official .
s2p build . --unsigned
```

[Сборка в CI](../../.github/workflows/release.yml) · [Настройки Vite](vite.config.ts) · [Host API](https://github.com/splify2/plugin-sdk/blob/main/docs/host-api.md)

## Лицензия

В [манифесте](plugin.json) указана GPL-3.0-only.
