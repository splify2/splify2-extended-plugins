# recheck

Кодовое имя: **recheck**. Приватный каркас DPI-модуля steer для небольших Linux/OpenWrt-роутеров.
Цель после обучения — точечный детект, подбор модификаций и переключение за
500–700 мс. Первичное обучение может быть дольше. Этот срок пока не измерен на роутере.

Единый порядок проверки **модификаций**, затем проверка взаимодействий. Рабочая
стратегия — сохранённая комбинация для конкретной цели и сетевого пути, а не
готовый BAT-профиль сервиса. Эвристика использует только сопоставимую историю.

## Под управлением steer 2.3

Предпочтительный путь — штатный steer с API 1.7 и приватный плагин `recheck`, **не** оверлей для 2.0.3. В дереве steer выполните `STEER_ARCH=x86_64 S2P=/путь/к/s2p RECHECK_SRC=/путь/к/recheck sh build.sh`. В `out-private/` получится `recheck-<VERSION>-x86_64.s2p`; OpenWrt SDK не используется. GPL-адаптер и приватный движок запускаются отдельно. Нужен OpenSSL с QUIC API (не ниже 3.2). Полный пример и контракт — `docs/recheck.md` дерева steer.

В спеке `version: 2` задайте выход, например `adaptive: {kind: recheck, on_fail: direct, persist: false}`, и назначьте его правилу. Ключи из старого `opts_file` перенесите в YAML выхода. Очереди, процессы, WAN-эпохи и исключение из offload при fw4 reload ведёт steer. `steer status` показывает две очереди, готовность и состояние движка; `steer diag` — отдельные проверки. Отдельная служба `/etc/init.d/recheck`, UCI и rpcd `recheck` остаются **только** для standalone: остановите и удалите его до установки плагина. При переходе обратно сначала удалите выход и плагин. Два владельца одновременно не поддерживаются.

После таймаута или сброса прямой пробы законченный HTTPS-ответ по проверенному TLS подтверждает фактически применённый рецепт для того же IP, порта, имени, протокола и WAN-эпохи. Статусы 3xx/4xx не отбрасываются; редиректы не выполняются. Если direct вернул такой же ответ, проба не доказывает обход. Только рукопожатие даёт временный `trial`, а 64 КиБ на медиахосте — дополнительное свидетельство передачи, не порог включения рецепта.

`steer recheck-info` читает `sites` из checkpoint, а не из журнала. Первый снимок пишется при первой возможности; следующие штатные записи — с интервалом не менее пяти минут. При `persist: false` (по умолчанию) снимок находится в runtime-каталоге выхода; при `persist: true` — в каталоге конфигурации плагина (`<выход>.checkpoint`). Опрос панели сам по себе не пишет на диск.

Проверка из этой копии ReCheck, без установки на систему: соберите штатный `steerd` и `make live`, затем `python3 tests/adapter_netns.py --controller "$STEER_SRC/build/steerd"` и `python3 tests/adapter_routed_netns.py --controller "$STEER_SRC/build/steerd" --flow-offload`. `STEER_SRC` — каталог штатного steer. Нужны Go, `ip`, `nft`, OpenSSL, права для изолированных сетевых пространств и NFQUEUE; при запрете `unshare` скрипты возвращают 77. Правила и файлы плагина создаются только для теста.

Материалы:

- `docs/01-detectors.md` — исходный разбор наблюдателя; оговорки и свежая перепроверка в `04`.
- `docs/02-modifications.md` — корпус zapret1, recommendations.txt, компоненты и единый поиск.
- `docs/03-router-core.md` — архитектура, бюджет, интеграция со steer, оставшиеся адаптеры.
- `docs/04-detector-review.md` — что оставить, ускорить, переделать; границы доказательств.
- `docs/05-live-server.md` — живой контур, серверный namespace-стенд и ограничения.
- `docs/08-udp-quic-recheck.md` — UDP/QUIC, таблицы, доказательства и замеры стенда.
- `docs/10-evidence-guided-composition.md` — разбор гибридов zapret/b4 и подбор по результатам проверок.
- `docs/11-durable-learning-and-live-watch.md` — долговременный опыт, первые handshake и живое наблюдение заголовков.
- `docs/06-pc101-pilot.md` — пилот на ПК 10.8.1.101; отключён 13.10.2026.
- `docs/07-discord-and-bounded-learning.md` — Discord: компонентные тесты и ограниченное обучение.
- `docs/09-conntrack-and-rtc.md` — восстановление conntrack и Discord RTC по живым замерам; экспериментально, включается `RECHECK_EXPERIMENTAL_QUIC_MIGRATION=1`.
- `docs/12-client-capabilities-and-outcomes.md` — возможности клиента и результаты точных параметров вместо общей статистики fake.
- `docs/13-discovery-class-priors.md` — перенос опыта между discovery endpoint (Discord IP discovery).
- `docs/14-rejection-axis-search.md` — когда менять способ отбрасывания fake: доставка настоящего запроса и причина отказа.
- `docs/15-family-storage-bounds.md` — свёртка snapshot (ограничение четырёх записей на контекст снято, см. 22).
- `docs/16-tls-family-first-trial.md` — первое соединение из ограниченного TLS-опыта.
- `docs/17-warm-body-rechecks.md` — перепроверка работающего рецепта при зависании тела.
- `docs/18-steer-controller-adapter.md` — контроллерный адаптер recheck для steer 2.0.3.
- `docs/19-routed-quic-validation.md` — QUIC/HTTP3 в маршрутизируемом стенде с SNAT.
- `docs/20-openwrt-package.md` — приватный пакет OpenWrt.
- `docs/21-runtime-path-state.md` — изменение WAN path в работающем native engine (`--path-file`).
- `docs/22-learning-state-and-prediction.md` — снимок DPI8 без предела размера, растущие таблицы, семейства модификаций, склеивание доменов, предсказание рабочего, горячий путь NFQUEUE с замером «до/после».
- `research/` — агрегаты и версии источников; `tools/` — воспроизводимые анализаторы.

```sh
make
make test
make sanitize
make live
make netns-test
make udp-test quic-test quic-sanitize
make nfq-burst-test hot-bench   # замер горячего пути
./build/steer-dpi-replay < tests/tls-silent.replay
```

Библиотека на C11 без сторонних зависимостей: парсер L3, ограниченный монитор,
детекторы, составитель модификаций, планировщик двух проб, кэш комбинаций и
экспорт ограниченного плана в синтаксис nfqws2. Replay принимает строки
`ms conntrack_id reply L3_hex` и `tick ms`, без root и сетевых изменений.

Живой контур `steer-dpi-live` уже включает NFQUEUE через Linux UAPI, native
split/disorder/fake, QUIC Initial v1/v2, STUN/Discord IP Discovery, два TLS/HTTP3 probe sockets, контроль прямого пути, точечное
переключение в памяти, фоновое подтверждение/откат и сохранение кэша. Он проверен
на этом сервере в отдельном network namespace. Полный zapret2/Lua не требуется;
OpenSSL нужен для live runtime как на сервере, так и на роутере.

Приватный адаптер steer supervise и маршрутизируемый стенд с SNAT уже проверены:
TCP recovery, UDP discovery и HTTP/3 с полным CA-проверенным телом. В стенде
замена переставшей работать QUIC-модификации заняла 440–509 мс. Это не замер
реального WAN p95 или производительности роутера. Наблюдение за зависшим body
реализовано и проверялось на серверном пилоте; реальный голос Discord пользователь подтверждал,
но время первого подключения было около 10 с и реальный warm p95 ещё не измерен.

Рецепт приватного OpenWrt пакета и экспорт в SDK описаны в
[docs/20-openwrt-package.md](docs/20-openwrt-package.md). Пять native проверок
выполнены под aarch64/musl через QEMU; полный ARM netfilter path на железе пока
не проверен. Runtime path-file/SIGHUP backend очищает знания при смене epoch и меняет
WAN binding без перезапуска; [подробности](docs/21-runtime-path-state.md).
Ещё нужны автоматический WAN event producer, fw4 reload integration, проверка
ресурсов устройства, автоматические v2/ECH контрольные пробы и замеры живого
детекта/переключения после обучения.

Исходники до релиза размещаются в приватном `xyzmean/steer-dpi` на git.yo1nk.app.
Ветка каркаса — `codex/router-dpi-core`.

ПК 10.8.1.101 возвращён в штатный betternet по просьбе пользователя.
Пилот отключён; текущие проверки выполняются изолированно.
