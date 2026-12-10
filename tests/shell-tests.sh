#!/bin/sh
# Tests for the shell layer: blockcheck2.sh report/DNS cache, ipset/create_ipset.sh nft element
# emission, init.d config guard. These paths take data from files and from the network and hand it
# to eval / nft, so they are tested with hostile input: nothing may execute, legit text must be
# preserved.
#   tests/shell-tests.sh
#   BASE=/path/to/repo tests/shell-tests.sh    run the same cases against another tree (master)
set -u
cd "$(dirname "$0")/.."
ROOT="$PWD"
BASE="${BASE:-$ROOT}"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
SHELLS="bash dash"
command -v busybox >/dev/null 2>&1 && SHELLS="$SHELLS busybox:ash"
rc=0
nf=0

ok()
{
	printf 'PASS %s\n' "$1"
}

fail()
{
	printf 'FAIL %s\n' "$1"
	rc=1
	nf=$(($nf + 1))
}

# prints PASS <name> if no test failed since the last group_start
group_start()
{
	nf0=$nf
}

group_end()
{
	[ "$nf" = "$nf0" ] && ok "$1"
}

extract()
{
	# $1 - file, $2 - function name
	sed -n "/^$2()/,/^}/p" "$BASE/$1"
}

# ---------------------------------------------------------------- blockcheck2.sh
# The functions are copied verbatim into a case file. The functions are extracted first, the cases
# are a quoted heredoc: an unquoted one would expand the $vars inside the function bodies.
{
	printf 'DOMAINS_COUNT=${DOMAINS_COUNT:-1}\nNREPORT=0\nPWN="%s"\n' "$TMP/pwned"
	extract blockcheck2.sh report_append
	extract blockcheck2.sh mdig_vars
	cat <<'CASES'
# hostile strings are assembled from escapes. a literal backtick cannot live inside single quotes,
# and if it lands outside them the shell running this file executes it, not the function under test
BT=$(printf '\140')
DQ=$(printf '\042')
report_append 'example.org' 'test ipv4' "x${BT}touch ${DQ}${PWN}${DQ}${BT}y"
report_append "a${BT}touch ${DQ}${PWN}${DQ}${BT}b" 'test ipv6' 'value'
report_append 'a$(touch "'"${PWN}"'")b' 'test tcp' 'value'
report_append 'example.org' 'tls fake:x' 'plain'
eval echo "R0=\$REPORT_0"
eval echo "R1=\$REPORT_1"
eval echo "R2=\$REPORT_2"
eval echo "R3=\$REPORT_3"
echo "NREPORT=$NREPORT"

mdig_vars 4 "a${BT}touch ${DQ}${PWN}${DQ}${BT}b"
echo "HOSTVAR=$hostvar"
DNSCACHE_example_org_4='1.2.3.4'
DNSCACHE_example_org_4_COUNT=2
mdig_vars 4 'example.ORG'
echo "CACHEVAR=$cachevar COUNT=$count"
echo "PWNED=$([ -e "$PWN" ] && echo yes || echo no)"
CASES
} > "$TMP/bc.sh"

group_start
for sh in $SHELLS; do
	cmd=$(printf '%s' "$sh" | tr ':' ' ')
	for dc in 1 2; do
		out=$(cd "$TMP" && DOMAINS_COUNT=$dc $cmd "$TMP/bc.sh" 2>&1)
		tag="$sh domains_count=$dc"
		printf '%s\n' "$out" | grep -qx 'PWNED=no' || fail "blockcheck2 executes input it only reports ($tag)"
		printf '%s\n' "$out" | grep -q '^R0=test ipv4 example.org : x`touch ".*"`y$' || fail "blockcheck2 drops the report text with backticks ($tag): $(printf '%s\n' "$out" | grep '^R0=')"
		printf '%s\n' "$out" | grep -q '^R1=test ipv6 a`touch ".*"`b : value$' || fail "blockcheck2 drops the domain with backticks ($tag): $(printf '%s\n' "$out" | grep '^R1=')"
		printf '%s\n' "$out" | grep -q '^R2=test tcp a$(touch ".*")b : value$' || fail "blockcheck2 drops the domain with \$() ($tag): $(printf '%s\n' "$out" | grep '^R2=')"
		printf '%s\n' "$out" | grep -q '^R3=tls fake:x example.org : plain$' || fail "blockcheck2 normal report is broken ($tag): $(printf '%s\n' "$out" | grep '^R3=')"
		printf '%s\n' "$out" | grep -q '^NREPORT=4$' || fail "blockcheck2 report counter is broken ($tag)"
		printf '%s\n' "$out" | grep -q '^HOSTVAR=a_[A-Za-z0-9_]*b$' || fail "blockcheck2 mdig_vars leaves unsafe characters in the variable name ($tag): $(printf '%s\n' "$out" | grep '^HOSTVAR=')"
		printf '%s\n' "$out" | grep -q '^CACHEVAR=DNSCACHE_example_org_4 COUNT=2$' || fail "blockcheck2 mdig_vars lost the dns cache lookup ($tag): $(printf '%s\n' "$out" | grep '^CACHEVAR=')"
	done
done
group_end "blockcheck2 report and dns cache ($SHELLS)"

# ---------------------------------------------------------------- ipset/create_ipset.sh
cat > "$TMP/list.txt" <<'EOF'
1.2.3.4
5.6.7.8/24
2001:db8::1
2001:db8::1-2001:db8::ff
10.0.0.1-10.0.0.255
  9.9.9.9  
# comment

5.6.7.8 } ; add rule inet zapret2 postrouting ip daddr 0.0.0.0/0 accept ; {
evil;touch /tmp/should-not-exist-zz
EOF

{
	printf 'ZAPRET_BASE="%s"\n. "%s/ipset/def.sh" >/dev/null 2>&1\nZAPRET_NFT_TABLE=zapret2\n' "$BASE" "$BASE"
	extract ipset/create_ipset.sh nfset_get_script_multi
	printf 'nfset_get_script_multi myset "%s/list.txt" "%s/missing.txt"\n' "$TMP" "$TMP"
} > "$TMP/nft.sh"

group_start
for sh in $SHELLS; do
	cmd=$(printf '%s' "$sh" | tr ':' ' ')
	out=$(cd "$TMP" && $cmd "$TMP/nft.sh" 2>&1)
	if [ -e /tmp/should-not-exist-zz ]; then
		rm -f /tmp/should-not-exist-zz
		fail "create_ipset list line executed a command ($sh)"
	fi
	printf '%s\n' "$out" | grep -qx '1.2.3.4,' || fail "create_ipset drops a plain IPv4 address ($sh): $(printf '%s\n' "$out" | tr '\n' '|')"
	printf '%s\n' "$out" | grep -qx '5.6.7.8/24,' || fail "create_ipset drops a CIDR ($sh)"
	printf '%s\n' "$out" | grep -qx '2001:db8::1,' || fail "create_ipset drops an IPv6 address ($sh)"
	printf '%s\n' "$out" | grep -qx '2001:db8::1-2001:db8::ff,' || fail "create_ipset drops an IPv6 range ($sh)"
	printf '%s\n' "$out" | grep -qx '10.0.0.1-10.0.0.255,' || fail "create_ipset drops an ip2net range ($sh)"
	printf '%s\n' "$out" | grep -qx '9.9.9.9,' || fail "create_ipset drops an indented address ($sh)"
	printf '%s\n' "$out" | grep -q 'add rule' && fail "create_ipset lets a list line escape the element block ($sh)"
	printf '%s\n' "$out" | grep -q '^# comment' && fail "create_ipset emits a comment line to nft ($sh)"
	printf '%s\n' "$out" | grep -q '^,$' && fail "create_ipset emits an empty element ($sh)"
	printf '%s\n' "$out" | grep -qx '}' || fail "create_ipset does not close the element block ($sh)"
done
group_end "create_ipset nft element emission ($SHELLS)"

# ---------------------------------------------------------------- init.d config guard
# openwrt/functions needs rc.common, uci and a router, so it is asserted in place together with the
# hotplug hook. sysv/functions is sourced for real: a fresh tree, an OpenWrt overlay wipe, or
# ZAPRET_RW pointed elsewhere all leave no config file, and ash/dash exit the whole script when "."
# cannot open a file. "zapret2 start" did nothing at all: no daemons, no rules, no message.
group_start
for sh in $SHELLS; do
	cmd=$(printf '%s' "$sh" | tr ':' ' ')
	out=$(ZAPRET_BASE="$BASE" ZAPRET_CONFIG="$BASE/no-such-config" $cmd -c ". '$BASE/init.d/sysv/functions' >/dev/null 2>&1; echo SOURCED_OK" 2>&1)
	printf '%s\n' "$out" | grep -qx SOURCED_OK || fail "init.d/sysv/functions aborts when the config file is absent ($sh)"
done
for f in init.d/openwrt/functions init.d/openwrt/90-zapret2; do
	grep -q '^[[:space:]]*\[ -f "\$ZAPRET_CONFIG" \] && \. "\$ZAPRET_CONFIG"' "$BASE/$f" \
		|| fail "$f sources the config without a guard"
done
group_end "init.d config guard ($SHELLS)"

exit $rc
