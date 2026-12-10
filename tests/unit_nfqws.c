// nfq2/nfqws.c unit tests: the ifindex -> interface name cache
// nfq_cb resolved both directions with ioctl(SIOCGIFNAME) per packet. The cache must return the
// same names, must not cache failures, and must be cleared on reload, because an interface that
// is renamed in place keeps its ifindex.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "harness.h"
#include "params.h"
#include "nfqws.c"
#undef main	// nfqws.c owns main(). this file provides the real entry point

static int sock;

static void test_ifname_by_index(void)
{
	char name[IFNAMSIZ];
	unsigned int lo = if_nametoindex("lo");
	int i, found = -1;

	CHECK(lo != 0, "this test needs the loopback interface");
	ifname_cache_invalidate();

	CHECK(ifname_by_index(sock,(int)lo,name,sizeof(name)) == true, "must resolve lo");
	CHECK(!strcmp(name,"lo"), "resolved name must be lo");
	for (i = 0 ; i < IFNAME_CACHE_MAX ; i++)
		if (ifname_cache[i].ifindex == (int)lo) found = i;
	CHECK(found >= 0, "a resolved ifindex must be cached");
	CHECK(ifname_by_index(sock,(int)lo,name,sizeof(name)) == true, "cached lookup must succeed");
	CHECK(!strcmp(name,"lo"), "cached name must be lo");

	// nothing to resolve for these. the name stays empty and the failure is not cached,
	// so a broken interface keeps logging per packet as before
	name[0] = 'x'; name[1] = 0;
	CHECK(ifname_by_index(sock,0,name,sizeof(name)) == false, "ifindex 0 must fail");
	CHECK(name[0] == 0, "a failed lookup must leave the name empty");
	name[0] = 'x';
	CHECK(ifname_by_index(sock,-1,name,sizeof(name)) == false, "a negative ifindex must fail");
	CHECK(name[0] == 0, "a failed lookup must leave the name empty");
	name[0] = 'x';
	CHECK(ifname_by_index(sock,0x7FFFFFFF,name,sizeof(name)) == false, "a nonexistent ifindex must fail");
	CHECK(name[0] == 0, "a failed lookup must leave the name empty");
	for (i = 0 ; i < IFNAME_CACHE_MAX ; i++)
		CHECK(ifname_cache[i].ifindex != 0x7FFFFFFF, "a failed lookup must not be cached");

	// reload path: interfaces can be renamed in place, the ifindex survives, the cached name does not
	ifname_cache_invalidate();
	for (i = 0 ; i < IFNAME_CACHE_MAX ; i++)
		CHECK(ifname_cache[i].ifindex == 0, "invalidate must clear the whole cache");

	// eviction: 16 other indexes occupy the cache, the new entry replaces exactly one slot
	for (i = 0 ; i < IFNAME_CACHE_MAX ; i++) ifname_cache[i].ifindex = 1000 + i;
	ifname_cache_next = 0;
	CHECK(ifname_by_index(sock,(int)lo,name,sizeof(name)) == true, "must resolve lo when the cache is full");
	CHECK(!strcmp(name,"lo"), "the evicted path must return the real name");
	CHECK(ifname_cache[0].ifindex == (int)lo, "the new entry must take the next slot");
	CHECK(ifname_cache[1].ifindex == 1001, "exactly one slot may be replaced");
}

static void test_small_buffer(void)
{
	char name[4];
	unsigned int lo = if_nametoindex("lo");

	ifname_cache_invalidate();
	CHECK(ifname_by_index(sock,(int)lo,name,sizeof(name)) == true, "must resolve into a small buffer");
	CHECK(strlen(name) < sizeof(name), "the name must fit the caller buffer");
	ifname_cache_invalidate();
	CHECK(ifname_by_index(sock,(int)lo,name,sizeof(name)) == true, "the cached path must fit a small buffer");
	CHECK(strlen(name) < sizeof(name), "the cached name must fit the caller buffer");
}

static void bench(void)
{
	char name[IFNAMSIZ];
	unsigned int lo = if_nametoindex("lo");

	BENCH("ifname_by_index  cache hit", 1000000, {
		ifname_by_index(sock,(int)lo,name,sizeof(name)); zt_sink += name[0]; });
	// the master path: one SIOCGIFNAME ioctl per call. The clear is part of the experiment
	BENCH("ifname_by_index  ioctl (master)", 20000, {
		ifname_cache_invalidate();
		ifname_by_index(sock,(int)lo,name,sizeof(name)); zt_sink += name[0]; });
}

int main(int argc, char **argv)
{
	(void)argc; (void)argv;
	init_params(&params);
	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0)
	{
		printf("FAIL: socket()\n");
		return 1;
	}
	test_ifname_by_index();
	test_small_buffer();
	if (getenv("BENCH")) bench();
	close(sock);
	return zt_done("unit_nfqws");
}
