// nfq2/pools.c unit tests
// ipcache key builders: the bounded copy must leave exactly the bytes snprintf left,
// including the NUL and the truncation of over long interface names. The key is hashed
// and compared byte wise, so any difference in the tail changes lookup results.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "harness.h"
#include "params.h"
#include "pools.h"
#include "pools.c"

struct params_s params;	// the real binary defines it in nfqws.c

// reference: pools.c as it was on master, before the bounded copy
static void ipcache4Key_master(ip4if *key, const struct in_addr *a, const char *iface)
{
	memset(key,0,sizeof(*key));
	key->addr = *a;
	if (iface) snprintf(key->iface,sizeof(key->iface),"%s",iface);
}
static void ipcache6Key_master(ip6if *key, const struct in6_addr *a, const char *iface)
{
	memset(key,0,sizeof(*key));
	key->addr = *a;
	if (iface) snprintf(key->iface,sizeof(key->iface),"%s",iface);
}

static void test_key_parity(void)
{
	// IFNAMSIZ is 16: 15 fits exactly, 16 and 63 must truncate like snprintf did.
	// names are allocated with the exact size, so asan flags any read past the string
	static const int lens[] = {0,1,2,15,16,63};
	struct in_addr a4;
	struct in6_addr a6;
	size_t i;

	a4.s_addr = htonl(0x01020304);
	memset(&a6,0,sizeof(a6));
	a6.s6_addr[15] = 1;

	for (i = 0 ; i < sizeof(lens)/sizeof(*lens) ; i++)
	{
		int n = lens[i];
		char *iface = malloc(n+1);
		ip4if k4, m4;
		ip6if k6, m6;

		memset(iface,'a',n);
		iface[n] = 0;
		ipcache4Key(&k4,&a4,iface);
		ipcache4Key_master(&m4,&a4,iface);
		CHECK(!memcmp(&k4,&m4,sizeof(k4)), "ipcache4Key bytes differ from the snprintf version");
		ipcache6Key(&k6,&a6,iface);
		ipcache6Key_master(&m6,&a6,iface);
		CHECK(!memcmp(&k6,&m6,sizeof(k6)), "ipcache6Key bytes differ from the snprintf version");
		free(iface);
	}
}

static void test_key_roundtrip(void)
{
	// a key built for lookup must find the entry inserted with the same address + iface
	ip_cache cache;
	struct in_addr a4;
	memset(&cache,0,sizeof(cache));
	a4.s_addr = htonl(0x08080808);

	CHECK(ipcacheTouch(&cache,&a4,NULL,"eth3"), "ipcacheTouch: insert failed");
	CHECK(ipcacheFind(&cache,&a4,NULL,"eth3"), "ipcacheFind: entry not found by the same key");
	CHECK(!ipcacheFind(&cache,&a4,NULL,"eth4"), "ipcacheFind: iface is part of the key, eth4 must miss");
	ipcacheDestroy(&cache);
}


static void bench(void)
{
	static ip4if k4;
	struct in_addr a4;

	a4.s_addr = htonl(0x01020304);
	BENCH("ipcache4Key  snprintf (master)", 20000000, {
		ipcache4Key_master(&k4,&a4,"eth3"); zt_sink += k4.iface[0]; });
	BENCH("ipcache4Key  bounded memcpy", 20000000, {
		ipcache4Key(&k4,&a4,"eth3"); zt_sink += k4.iface[0]; });
}

int main(int argc, char **argv)
{
	(void)argc; (void)argv;
	init_params(&params);
	test_key_parity();
	test_key_roundtrip();
	if (getenv("BENCH")) bench();
	return zt_done("unit_pools");
}
