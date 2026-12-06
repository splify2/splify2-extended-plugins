CC ?= cc
CPPFLAGS += -Isrc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Werror -Wpedantic
CORE = src/path.c src/migration.c src/ctwire.c src/pkt.c src/udp.c src/table.c src/quic_wire.c src/hello.c src/detector.c src/picker.c src/monitor.c src/nfqws2_plan.c src/composer.c src/predict.c src/backend.c src/nfqueue.c src/state.c
VENDOR = vendor/zapret2/tcp_options.c
LIBSRC = $(CORE) $(VENDOR)
PROBE_SRC = src/probe.c src/h3.c src/quic_wire.c src/udp.c src/table.c src/pkt.c
QUIC_CRYPTO = src/h3.c src/quic_crypto.c src/quic_transform.c src/quic_session.c
TLS_FLAGS = $(shell pkg-config --cflags --libs openssl 2>/dev/null || echo -lssl -lcrypto)
.PHONY: wan-event-test all nfq-burst-test hot-bench live live-sanitize test probe-test quic-test udp-test quic-netns-test netns-test watch-netns-test sanitize quic-sanitize clean
all: build/steer-dpi-replay build/libsteer-dpi.a
build:
	mkdir -p build
build/steer-dpi-replay: $(LIBSRC) src/replay.c $(wildcard src/*.h vendor/zapret2/*.h vendor/rfc/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LIBSRC) src/replay.c $(LDFLAGS) -o $@
build/%.o: src/%.c $(wildcard src/*.h vendor/zapret2/*.h vendor/rfc/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@
build/tcp_options.o: $(VENDOR) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $(VENDOR) -o $@
live: build/steer-dpi-live
build/steer-dpi-live: $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c src/live.c $(wildcard src/*.h vendor/zapret2/*.h vendor/rfc/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c src/live.c $(LDFLAGS) $(TLS_FLAGS) -o $@
live-sanitize: | build
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c src/live.c $(TLS_FLAGS) -o build/steer-dpi-live-sanitize
netns-test: live
	python3 tests/live_netns.py
watch-netns-test: live
	python3 tests/watch_netns.py
wan-event-test: live
	python3 tests/wan_event_netns.py
build/test-probe: $(PROBE_SRC) tests/test_probe.c $(wildcard src/*.h vendor/zapret2/*.h vendor/rfc/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(PROBE_SRC) tests/test_probe.c $(LDFLAGS) $(TLS_FLAGS) -o $@
probe-test: build/test-probe
	./build/test-probe
build/libsteer-dpi.a: $(patsubst src/%.c,build/%.o,$(CORE)) build/tcp_options.o
	$(AR) rcs $@ $^
build/test-core: $(LIBSRC) tests/test_core.c $(wildcard src/*.h vendor/zapret2/*.h vendor/rfc/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LIBSRC) tests/test_core.c $(LDFLAGS) -o $@
build/test-native: $(LIBSRC) tests/test_native.c $(wildcard src/*.h vendor/zapret2/*.h vendor/rfc/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LIBSRC) tests/test_native.c $(LDFLAGS) -o $@
test: build/test-bgpick build/test-core build/test-native build/test-path build/test-probe build/test-panel build/test-held build/steer-dpi-replay
	./build/test-bgpick
	./build/test-core
	./build/test-native
	./build/test-path
	./build/test-probe
	./build/test-panel
	./build/test-held
	./build/steer-dpi-replay < tests/tls-silent.replay
sanitize: | build
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(PROBE_SRC) src/composer.c tests/test_bgpick.c $(TLS_FLAGS) -o build/test-bgpick-sanitize
	./build/test-bgpick-sanitize
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(LIBSRC) tests/test_core.c -o build/test-sanitize
	./build/test-sanitize
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(LIBSRC) tests/test_native.c -o build/test-native-sanitize
	./build/test-native-sanitize
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(PROBE_SRC) tests/test_probe.c $(TLS_FLAGS) -o build/test-probe-sanitize
	./build/test-probe-sanitize
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c tests/test_panel.c $(TLS_FLAGS) -o build/test-panel-sanitize
	./build/test-panel-sanitize
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c tests/test_held.c $(TLS_FLAGS) -o build/test-held-sanitize
	./build/test-held-sanitize
clean:
	rm -rf build

build/test-quic: $(LIBSRC) $(QUIC_CRYPTO) tests/test_quic.c $(wildcard src/*.h vendor/zapret2/*.h vendor/rfc/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LIBSRC) $(QUIC_CRYPTO) tests/test_quic.c $(TLS_FLAGS) -o $@
quic-test: build/test-quic
	./build/test-quic

build/recheck-quic-probe: $(PROBE_SRC) tools/quic_probe.c $(wildcard src/*.h vendor/rfc/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(PROBE_SRC) tools/quic_probe.c $(TLS_FLAGS) -o $@

build/test-udp: $(LIBSRC) tests/test_udp.c $(wildcard src/*.h vendor/zapret2/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_POSIX_C_SOURCE=200809L $(LIBSRC) tests/test_udp.c $(LDFLAGS) -o $@
udp-test: build/test-udp
	./build/test-udp

quic-netns-test: live build/recheck-quic-probe
	python3 tests/quic_netns.py $(if $(TEST_PYTHON_PATH),--python-path $(TEST_PYTHON_PATH))
quic-sanitize: | build
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(LIBSRC) $(QUIC_CRYPTO) tests/test_quic.c $(TLS_FLAGS) -o build/test-quic-sanitize
	./build/test-quic-sanitize
	$(CC) $(CPPFLAGS) -D_POSIX_C_SOURCE=200809L -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined $(LIBSRC) tests/test_udp.c -o build/test-udp-sanitize
	./build/test-udp-sanitize

build/recheck-ct-probe: src/migration.c src/ctwire.c tools/ct_probe.c src/migration.h src/ctwire.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) src/migration.c src/ctwire.c tools/ct_probe.c $(LDFLAGS) -o $@

.PHONY: adapter-test adapter-netns-test
adapter-test:
	python3 tests/test_adapter_wrapper.py
adapter-netns-test: live
	python3 tests/adapter_netns.py --controller $(STEER_CONTROLLER)

.PHONY: adapter-routed-netns-test
adapter-routed-netns-test: live
	python3 tests/adapter_routed_netns.py --controller $(STEER_CONTROLLER)

.PHONY: fw4-guard-test
fw4-guard-test:
	python3 tests/test_fw4_guard.py

.PHONY: adapter-routed-h3-test
adapter-routed-h3-test: live build/recheck-quic-probe
	@test -n "$(TEST_PYTHON_PATH)" || { echo 'Set TEST_PYTHON_PATH to the test-only aioquic installation'; exit 1; }
	python3 tests/adapter_routed_netns.py --controller $(STEER_CONTROLLER) --python-path $(TEST_PYTHON_PATH)

build/test-path: src/path.c src/path.h tests/test_path.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) src/path.c tests/test_path.c $(LDFLAGS) -o $@

# Всплеск NFQUEUE: BURST=число пакетов, QUEUE_ARGS="LEN failopen" — длина очереди и режим.
build/nfq-bench: src/nfqueue.c src/ctwire.c src/nfqueue.h tools/nfq_bench.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -DBENCH_HAS_OPEN_EX src/nfqueue.c src/ctwire.c tools/nfq_bench.c -o $@
nfq-burst-test: build/nfq-bench
	python3 tests/nfq_burst.py --burst $(or $(BURST),3000) $(QUEUE_ARGS)
build/hot-bench: $(LIBSRC) $(QUIC_CRYPTO) tools/hot_bench.c $(wildcard src/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -DBENCH_NEW $(LIBSRC) $(QUIC_CRYPTO) tools/hot_bench.c $(TLS_FLAGS) -o $@
hot-bench: build/hot-bench
	./build/hot-bench $(or $(FLOWS),200)

.PHONY: panel-test
panel-test: build/test-panel
	./build/test-panel
build/test-panel: $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c src/live.c tests/test_panel.c $(wildcard src/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c tests/test_panel.c $(LDFLAGS) $(TLS_FLAGS) -o $@
build/test-held: $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c src/live.c tests/test_held.c $(wildcard src/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LIBSRC) $(QUIC_CRYPTO) src/bgpick.c src/probe.c tests/test_held.c $(LDFLAGS) $(TLS_FLAGS) -o $@

build/test-bgpick: $(PROBE_SRC) src/composer.c tests/test_bgpick.c src/bgpick.c $(wildcard src/*.h) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(PROBE_SRC) src/composer.c tests/test_bgpick.c $(TLS_FLAGS) -o $@
.PHONY: bgpick-netns-test
bgpick-netns-test: live
	python3 tests/bgpick_netns.py
