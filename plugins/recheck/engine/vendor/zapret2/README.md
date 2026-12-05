The bounded TCP option walker is extracted from nfq2/darkmagic.c at
bol-van/zapret2 a1adf7b868e65c8a77aab608c8bbd9ec8b30a256 (MIT).
Only its symbol, includes and constants changed. Other upstream sources are not linked.
Native reconstruction/rawsend and modification scheduling live in src/backend.c.
The optimized upstream checksum routine is not imported: it cites Linux-derived code.

The 517-byte pinned TLS seed in tls_seed.h is a byte-for-byte extraction of
files/fake/tls_clienthello_iana_org.bin at the same commit and license.
It is opt-in via fake:md5:seed, never an entire upstream strategy.

`stun_seed.h` contains the 100-byte files/fake/stun.bin from the same pinned
MIT upstream commit. It is only a bounded stale TCP overlap pattern; no Lua
runtime or upstream daemon is linked.
