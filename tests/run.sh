#!/bin/sh
# nfq2 test suite: C unit tests, Lua strategy tests, shell tests.
#   tests/run.sh                build and run everything against this tree
#   BENCH=1 SAN=0 tests/run.sh  also run the C microbenchmarks (sanitizers distort timings)
#   tests/run.sh unit           only the C unit tests. Same for "lua" and "shell"
#
# A/B against another tree, to show a test is non-vacuous (on unpatched master the memory safety
# tests report heap-buffer-overflow, unit_lua dies in the Lua panic handler, and the tests that
# target code the patches add do not compile, reported as NA) :
#   TREE=/path/nfq2 BASE=/path/repo NFQWS2=/path/repo/nfq2/nfqws2 tests/run.sh
set -u
cd "$(dirname "$0")/.."
ROOT="$PWD"
BASE="${BASE:-$ROOT}"
TREE="${TREE:-$ROOT/nfq2}"
NFQWS2="${NFQWS2:-$TREE/nfqws2}"
BUILD="${BUILD:-build}"
[ "$TREE" = "$ROOT/nfq2" ] || BUILD="$BUILD-$(basename "$(dirname "$TREE")")"
WHAT="${1:-all}"
OUT="tests/$BUILD"
mkdir -p "$OUT"
rc=0

unit()
{
	mk="SAN=${SAN:-1} TREE=$TREE BUILD=$BUILD"
	for t in unit_pools unit_desync unit_protocol unit_helpers unit_lua unit_instances unit_nfqws; do
		if ! make -C tests $mk "$BUILD/$t" > "$OUT/$t.build.log" 2>&1; then
			printf 'NA   %-16s the tree has no code this test targets (%s)\n' "$t" "$OUT/$t.build.log"
			continue
		fi
		# detect_leaks=0 : the tests leave pools and Lua references allocated on purpose, the point is
		# memory safety of the code under test, not the test fixtures
		out=$(UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ASAN_OPTIONS=detect_leaks=0 BENCH="${BENCH:-0}" "./$OUT/$t" 2>&1)
		trc=$?
		line=$(printf '%s\n' "$out" | grep -m1 -E "checks,|ERROR: AddressSanitizer|runtime error|PANIC:")
		if [ "$trc" = 0 ]; then
			printf 'PASS %-16s %s\n' "$t" "$line"
			[ "${BENCH:-0}" = 1 ] && printf '%s\n' "$out" | grep '^bench' | sed 's/^bench /       /'
			true
		else
			printf 'FAIL %-16s %s\n' "$t" "$line"
			rc=1
		fi
	done
}

lua()
{
	# the strategies need a daemon to host the Lua state. --interpreter disables the sandbox and
	# interception, so no root, no nfqueue and no network. The test file comes from this tree, the
	# strategy files from $BASE, which is what makes the A/B possible
	if [ ! -x "$NFQWS2" ]; then
		printf 'SKIP lua strategy      no %s (make -C nfq2)\n' "$NFQWS2"
		return
	fi
	out=$("$NFQWS2" --interpreter \
		--lua-init="@$BASE/lua/zapret-lib.lua" \
		--lua-init="@$BASE/lua/zapret-antidpi.lua" \
		--lua-init="@$BASE/lua/zapret-auto.lua" \
		--lua-init="@$BASE/lua/zapret-obfs.lua" \
		--lua-init=@lua/zapret-strategy-tests.lua \
		--lua-init="test_all_strategy()" 2>&1)
	if printf '%s\n' "$out" | grep -q 'strategy tests: OK'; then
		printf 'PASS %-16s %s\n' "lua_strategy" "$(printf '%s\n' "$out" | grep -c '^\*') cases"
	else
		printf 'FAIL %-16s %s\n' "lua_strategy" "$(printf '%s\n' "$out" | grep -m1 -E 'LUA ERROR|test failed')"
		rc=1
	fi
	if [ "${BENCH:-0}" = 1 ]; then
		"$NFQWS2" --interpreter \
			--lua-init="@$BASE/lua/zapret-lib.lua" \
			--lua-init="@$BASE/lua/zapret-antidpi.lua" \
			--lua-init="@$BASE/lua/zapret-auto.lua" \
			--lua-init="@$BASE/lua/zapret-obfs.lua" \
			--lua-init=@lua/zapret-strategy-tests.lua \
			--lua-init="test_bench_strategy()" 2>&1 | grep -E "ns/call|test failed"
	fi
}

shell_()
{
	out=$(BASE="$BASE" sh tests/shell-tests.sh 2>&1)
	printf '%s\n' "$out" | grep -v '^PASS'
	if printf '%s\n' "$out" | grep -q '^FAIL'; then
		rc=1
	else
		printf 'PASS %-16s %s\n' "shell" "$(printf '%s\n' "$out" | grep -c '^PASS') groups"
	fi
}

case "$WHAT" in
	unit) unit ;;
	lua) lua ;;
	shell) shell_ ;;
	all) unit; lua; shell_ ;;
	*) printf 'usage: tests/run.sh [unit|lua|shell|all]\n' ; exit 2 ;;
esac
exit $rc
