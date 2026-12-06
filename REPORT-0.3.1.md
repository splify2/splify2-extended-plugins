# ReCheck 0.3.1 — подтверждение по законченному HTTPS-ответу

База: `c79d99c` (0.3.0). Все проверки ниже локальные. Подключений к роутеру и стенду не было, коммитов нет. `git switch -c recheck-031` не смог создать `.git/refs/heads/recheck-031.lock`: `.git` смонтирован только для чтения. Изменения остались в рабочем дереве на `master`; версия обновлена в `VERSION:1`.

## Что исправлено

1. **301/404 и короткие ответы больше не считаются отказом рецепта.** В 0.3.0 оба HTTP-транспорта отбрасывали статусы, отличные от 200/206, а picker требовал 65 536 байт. Теперь проверяется окончание HTTP-сообщения: для HTTP/1.x — `Content-Length`, завершённый chunked, статус без тела или штатное закрытие TLS у ответа без длины (`src/probe.c:211`, `src/probe.c:373`, `src/probe.c:394`); для HTTP/3 — корректные фреймы и FIN потока (`src/h3.c:202`, `src/h3.c:285`, `src/probe.c:302`). После таймаута или транспортного отказа direct без HTTP-статуса завершённый ответ 200–599 по проверенному TLS с реально применённой модификацией подтверждает рецепт. Совпадающие статус и длина завершённых ответов direct и рецепта дают `reason=2` без голоса в статистике. Другой завершённый ответ direct тоже не доказывает необходимость обхода (`src/live.c:428`, `src/live.c:470`, `src/picker.c:564`). Редиректы не выполняются, усечённый ответ не подтверждает рецепт даже после 64 КиБ. Для `googlevideo.com` порог лишь разделяет стадии свидетельства: короткий законченный ответ применяет рецепт, а 64 КиБ дополнительно отмечаются как свидетельство тела (`src/live.c:431`).
2. **TLS-only применяется как trial.** Если direct не ответил, а с модификацией проверено рукопожатие, но HTTP-ответа нет, рецепт получает активную пробную аренду на пять минут, а не статус `confirmed`. Если HTTP позже истёк по таймауту, учитывается время самого рукопожатия: оно должно произойти до дедлайна (`src/probe.c:161`, `src/picker.c:319`, `src/live.c:527`). У HTTP с заголовками, но незавершённым телом, такого разрешения нет.
3. **`reason=11` сам по себе не заполняет `sites`.** Событие означает, что picker подтвердил рецепт в памяти. Панель steer читает `sites` из checkpoint, а не из событий; в доступном локальном адаптере `readSites` поддерживает DPI9 и фильтрует текущую эпоху. В 0.3.0 запись зависела от пяти минут монотонного времени и полностью свободного цикла: `pending`/`round_start` могли занять его до проверки, а накопившиеся пользовательские UDP-состояния тоже мешали сохранению. В 0.3.1 первый снимок может быть записан сразу после завершения пробы, до запуска новой работы. При непрерывной занятости просроченная запись откладывается не более чем на 10 секунд; между успешными штатными записями остаётся 5 минут. Запись атомарная, при отсутствии создаётся непосредственный родительский каталог выбранного файла (`src/live.c:1118`, `src/live.c:1278`, `src/state.c:101`). `persist: false` по-прежнему пишет в runtime-каталог, `persist: true` — в каталог конфигурации плагина (для выхода `recheck` это `/etc/steer/plugins/conf/recheck/recheck.checkpoint`). По присланному логу нельзя определить режим `persist` или точную причину отсутствия файла на устройстве.
4. **Точный ключ не ослаблен; рабочий QUIC-рецепт перепроверяется первым.** Проба и трафик используют тот же ключ: SNI, IP, порт, семейство адреса, транспорт, версия QUIC и WAN-эпоха. Результат чужой цели/эпохи игнорируется, активный QUICv1-рецепт не переносится на v2 или TCP. В 0.3.0 тёплый QUIC-поиск исключал текущий рецепт; теперь он проверяется первым, как в TCP. Победа по законченному HTTP завершает эпизод до `learning-exhausted`; одинаковый ответ direct завершает его без исчерпания. Исчерпание остаётся для поиска без пригодного результата (`src/picker.c:15`, `src/live.c:554`, `src/live.c:681`, `src/live.c:987`, `src/live.c:1034`).

## Регрессии и вывод проверок

- `tests/test_probe.c:11` — HTTP/1.x через TLS в BIO-паре: 301, 403, 404, короткий 200/206, 103→204, 304, усечённые `Content-Length`/chunked, ошибка сертификата и таймаут HTTP после TLS. `tests/test_quic.c:301` — фреймы HTTP/3 с 301/404; усечённые DATA не дают законченного ответа.
- `tests/test_panel.c:30` — восемь вариантов 301/404 из журнала плюс Discord HTTP/3 200 на 66 530 байтах и медиапробы по обе стороны порога. Проверены TLS-only trial и срок аренды, контроль с совпадающим ответом, отказ без модификации/сертификата/полного тела, границы точного ключа, отсечение чужой эпохи и запись checkpoint даже при занятом цикле. В отдельной локальной проверке Go-парсер панели прочитал фактический DPI9-снимок тестового движка и вернул `sites: target=discord.com proto=QUIC state=confirmed addresses=1`.

```text
$ make test
core tests passed
native packet/netlink/state/fragment/reset tests passed (including step 2 TCP)
bounded path file validation passed
TLS evidence, resource selection and chunked framing passed
live HTTP 301/404, handshake trial, exact QUIC key and checkpoint scheduling passed
live panel counters and checkpoint reset passed
flow=1 signal=tls-silent elapsed_ms=480 host= port=443

$ make quic-test
QUIC v1/v2 RFC vectors, AEAD, CRYPTO conservation, default620 and independent fake CIDs passed

$ make udp-test
typed UDP correlation, NAT scope, Discord STUN/dbank x6 and bounded observed state passed

$ make sanitize
LeakSanitizer has encountered a fatal error.
HINT: LeakSanitizer does not work under ptrace (strace, gdb, etc)

$ ASAN_OPTIONS=detect_leaks=0 make sanitize
core tests passed
native packet/netlink/state/fragment/reset tests passed (including step 2 TCP)
TLS evidence, resource selection and chunked framing passed
live HTTP 301/404, handshake trial, exact QUIC key and checkpoint scheduling passed
live panel counters and checkpoint reset passed
```

`make live`, `make build/recheck-quic-probe` и `git diff --check` прошли. Примеры синтетического журнала: `googleads.g.doubleclick.net recipe=2 reason=11 status=301 bytes=0`, `accounts.youtube.com recipe=101 reason=11 status=404 bytes=1561`, `discord.com recipe=101 reason=11 status=200 bytes=66530`, затем `event=state-saved epoch=42`. Недоступный поиск в отдельном отрицательном тесте по-прежнему даёт `learning-exhausted`.

Ограничения: OpenSSL хоста — 3.0.13, поэтому активный OpenSSL QUIC-клиент (собирается с OpenSSL ≥3.2) и сквозной трафик с NFQUEUE не проверялись. Локально проверены парсер HTTP/3, QUIC-ключ и логика обработки результата; это не подтверждение доступности названных сайтов у провайдера. Проверка утечек также не выполнялась до конца из-за ограничения окружения; ASan и UBSan отработали с `detect_leaks=0`.
