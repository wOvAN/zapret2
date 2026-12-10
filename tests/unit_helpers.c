// nfq2/helpers.c unit tests
// ipv6_addr_is_zero() compared 16 bytes against a literal that held 15 NULs. The behaviour
// is what matters here: every byte position must be examined, and an all zero address is zero.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "harness.h"
#include "params.h"
#include "helpers.h"
#include "helpers.c"

struct params_s params;	// the real binary defines it in nfqws.c

static void test_ipv6_addr_is_zero(void)
{
	struct in6_addr a;
	int i;

	memset(&a, 0, sizeof(a));
	CHECK(ipv6_addr_is_zero(&a) == true, "all zero address must be zero");
	// the exact size heap buffer makes asan report a read past the address
	{
		struct in6_addr *hp = malloc(sizeof(*hp));

		memset(hp, 0, sizeof(*hp));
		CHECK(ipv6_addr_is_zero(hp) == true, "heap all zero address must be zero");
		free(hp);
	}
	for (i = 0 ; i < 16 ; i++)
	{
		memset(&a, 0, sizeof(a));
		a.s6_addr[i] = 1;
		CHECK(ipv6_addr_is_zero(&a) == false, "address with a set byte must not be zero");
	}
	memset(&a, 0xFF, sizeof(a));
	CHECK(ipv6_addr_is_zero(&a) == false, "all ones address must not be zero");
}

int main(int argc, char **argv)
{
	(void)argc; (void)argv;
	init_params(&params);
	test_ipv6_addr_is_zero();
	return zt_done("unit_helpers");
}
