The bounded TCP option walker is extracted from nfq2/darkmagic.c at
bol-van/zapret2 a1adf7b868e65c8a77aab608c8bbd9ec8b30a256 (MIT).
Only its symbol, includes and constants changed. Other upstream sources are not linked.
Native reconstruction/rawsend and modification scheduling live in src/backend.c.
The optimized upstream checksum routine is not imported: it cites Linux-derived code.

The 517-byte pinned TLS seed in tls_seed.h is a byte-for-byte extraction of
files/fake/tls_clienthello_iana_org.bin at the same commit and license.
It is opt-in via fake:md5:seed, never an entire upstream strategy.

`stun_seed.h` содержит 100 байт `files/fake/stun.bin` из той же MIT-ревизии:
это шаблон TCP-перекрытия и UDP-образец для STUN; Lua и upstream-демон не линкуются.

`google_tls_seed.h` содержит ровно 681 байт
`bol-van/zapret2@a1adf7b868e65c8a77aab608c8bbd9ec8b30a256:files/fake/tls_clienthello_www_google_com.bin`
под MIT (`LICENSE.txt`). SHA-256 исходного blob:
`936c2bee4cfb80aa3c426b2dcbcc834b3fbcd1adb17172959dc569c73a14275c`.
Для рецептов Google-TLS-681 и Discord-652 используются первые 681 и 652 байта
соответственно. Это не STUN-681.

`dbank_seed.h` содержит ровно 1250 байт
`Zapret-Manager-Exp@34a5c3d87fdc99f6e87c5655d812e8b77750e4f2:files/quic_initial_dbankcloud_ru.bin`
(файл добавлен коммитом `9b8f8f981b409edad52cb21bcc4a65096c66719a`). SHA-256:
`e065870cb0d13152e6132807bbf42218a9e7cd8d96f5602b61674cc540f3a56e`.
Для этого файла в локальном дереве ZM не указана отдельная лицензия; MIT zapret2
выше относится только к заимствованиям из zapret2.
