# Дополнительные плагины Steer и прежней панели LuCI

> Прежняя панель splify2 скоро закроется. Проект переходит на [SteerUI](https://github.com/splify2/releases/tree/steerui-dist). Подробности перехода для текущих пользователей появятся здесь.

Здесь собраны плагины для приложения Windows, WARP, Telegram и проверки прямого трафика. Версии API и зависимости указаны в [индексе](https://splify2.github.io/splify2-extended-plugins/index.json).

[Чат в Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/splify2-extended-plugins/issues) · [CloudTips](https://pay.cloudtips.ru/p/fb925110) · [Криптовалюта](#поддержать-проект)

## Установка

В прежней панели откройте **Плагины** и выберите расширение. Пакет `splify2` 26.11 подключает репозиторий `splify2-extended-plugins`.

Для установки Desktop API по SSH сначала проверьте, есть ли этот репозиторий в выводе `steer plugin repo list`. Если репозиторий подключён, установите плагин и проверьте его состояние.

```sh
steer plugin install desktop-api
steer plugin status desktop-api
```

## Поддержка

Задайте вопрос в [Telegram](https://t.me/ssplify). В [GitHub Issues](https://github.com/splify2/splify2-extended-plugins/issues) укажите ID и версию плагина, вывод `steer version --json` и текст ошибки. Скройте ключи и адреса подписок.

## Поддержать проект

[Поддержать через CloudTips](https://pay.cloudtips.ru/p/fb925110)

<details>
<summary>Донаты в криптовалюте</summary>

**Bitcoin (BTC)**

`bc1q0d2j8zgrfnr33j83y9hza3mk0py8xtpzg5wxxv`

<img src="docs/img/donate-btc.png" width="160" alt="QR для Bitcoin">

**TON и USDT в сети TON**

`UQA_zsyjS1uVC4r0aGfCiY6skZvMsqeeUb7K425eq42KYVai`

<img src="docs/img/donate-ton.png" width="160" alt="QR для TON и USDT в сети TON">

В кошельке выберите Toncoin (TON) или USDT. Отправляйте USDT только в сети TON. Сети Ethereum и Tron для этого адреса не подходят.

**ETH только в сети Ethereum**

`0xD6dc71Eba770A4527a94FBa9D369cf6f2B2CFB15`

<img src="docs/img/donate-eth.png" width="160" alt="QR для ETH в сети Ethereum">

</details>

## Какой плагин выбрать

| ID | Назначение | Требования из индекса |
|---|---|---|
| [desktop-api](plugins/desktop-api) | HTTP API роутера для [клиента Windows](https://github.com/splify2/splify2-desktop) | `host-api ^1.0`, `splify2-api ^1.2` |
| [warpbox-ui](plugins/warpbox-ui) | Настройка выходов WARP в Andromeda | `host-api ^1.0`, `splify2-api ^1.0`, плагин `warpbox ^2.1` |
| [recheck](plugins/recheck/engine) | Обработка выбранного прямого трафика через NFQUEUE | `steer-api ^1.7`, `splify2-api ^1.0` |
| [tgws](plugins/tgws) | Мост Telegram | `steer-api ^1.5`, `splify2-api ^1.0`, `steer-crypto ^2.0` для архива 2.5.0 |

## Для разработчиков

Следующая команда собирает Desktop API из корня репозитория при соседнем клоне [SDK](https://github.com/splify2/plugin-sdk).

```sh
PLUGIN_SDK=../plugin-sdk sh plugins/build.sh desktop-api
```

[Скрипт](plugins/build.sh) запускает `s2p lint --official` и пишет архив в `plugins/dist/`. Без `S2P_KEY` архив не подписан.

- [WARP](plugins/warpbox-ui/README.md) использует локальный пакет `@splify2/plugin-api` из SDK.
- [ReCheck](plugins/recheck/engine/README.md) собирается из исходников движка и адаптера в Steer.
- Для `tgws` укажите `STEER_DIR` с исходниками Steer и готовой программой в `build/libs/<архитектура>/plugins/tgws/bin/tgws`. [Порядок сборки в CI](.github/workflows/release.yml).

## Лицензия

В индексе для `desktop-api`, `warpbox-ui` и `tgws` указана GPL-3.0-only. Для `recheck` указано `GPL-3.0-only AND LicenseRef-ReCheck-Proprietary`. У [исходников движка](plugins/recheck/engine/README.md#лицензия) и его зависимостей свои условия.
