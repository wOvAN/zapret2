// nfq2/desync.c unit tests
// - feed_dns_response: the header counters were read before the length check, so a short
//   DNS packet read past the buffer. Run this under asan (make -C tests SAN=1) to catch it.
// - ipcache_get_hostname: the bounded copy must leave the bytes snprintf left, including
//   truncation, and it is the string the hostlist filter and the Lua tree expose.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "harness.h"
#include "params.h"
#include "desync.c"

struct params_s params;	// the real binary defines it in nfqws.c

static const uint8_t QNAME[] = {7,'e','x','a','m','p','l','e',3,'o','r','g',0};

// one A record answer for example.org
static size_t mk_dns_response(uint8_t *b, const uint8_t *ip4, int qcount, int ancount)
{
	size_t n = 0;

	b[n++]=0x12; b[n++]=0x34;
	b[n++]=0x81; b[n++]=0x80;	// response, no error
	b[n++]=(qcount>>8)&0xFF; b[n++]=qcount&0xFF;
	b[n++]=(ancount>>8)&0xFF; b[n++]=ancount&0xFF;
	b[n++]=0; b[n++]=0; b[n++]=0; b[n++]=0;
	memcpy(b+n,QNAME,sizeof(QNAME)); n += sizeof(QNAME);
	b[n++]=0; b[n++]=1;		// type A
	b[n++]=0; b[n++]=1;		// class IN
	while (ancount-- > 0)
	{
		b[n++]=0xC0; b[n++]=0x0C;	// name: pointer to the question
		b[n++]=0; b[n++]=1;		// type A
		b[n++]=0; b[n++]=1;		// class IN
		b[n++]=0; b[n++]=0; b[n++]=0; b[n++]=60;	// ttl
		b[n++]=0; b[n++]=4;		// rdlength
		memcpy(b+n,ip4,4); n += 4;
	}
	return n;
}

static void test_dns(void)
{
	uint8_t full[128];
	uint8_t *pkt;
	size_t len, cut;
	struct in_addr a4;
	char host[256];
	bool is_ip = true;

	params.cache_hostname = 1;
	a4.s_addr = htonl(0x5D5D5D5D);
	len = mk_dns_response(full,(const uint8_t *)&a4,1,1);

	// every prefix shorter than the header must be rejected. the counters at offset 4..7
	// are read here, so on master this is a heap-buffer-overflow for len < 8
	for (cut = 0 ; cut < 12 ; cut++)
	{
		pkt = malloc(cut ? cut : 1);
		memset(pkt,0xFF,cut ? cut : 1);	// response bit set, qcount and ancount nonzero
		CHECK(feed_dns_response(pkt,cut) == false, "short DNS packet must be rejected");
		free(pkt);
	}
	// not a response
	pkt = malloc(len);
	memcpy(pkt,full,len);
	pkt[2] &= 0x7F;
	CHECK(feed_dns_response(pkt,len) == false, "a query must be rejected");
	// qcount 0
	memcpy(pkt,full,len);
	pkt[4] = pkt[5] = 0;
	CHECK(feed_dns_response(pkt,len) == false, "qcount 0 must be rejected");
	// answer cut in the middle
	pkt[len-2] = 0;	// keep the length, corrupt rdlength: the record no longer fits
	pkt[len-6] = 0xFF; pkt[len-5] = 0xFF;
	CHECK(feed_dns_response(pkt,len) == false, "answer that does not fit must be rejected");
	free(pkt);

	// valid response: the name must land in the ipcache for the answer address
	pkt = malloc(len);
	memcpy(pkt,full,len);
	CHECK(feed_dns_response(pkt,len) == true, "valid DNS response was rejected");
	free(pkt);
	host[0] = 0;
	CHECK(ipcache_get_hostname(&a4,NULL,host,sizeof(host),&is_ip) == true, "hostname was not cached");
	CHECK(!strcmp(host,"example.org"), "cached hostname is not the query name");
	CHECK(is_ip == false, "hostname_is_ip must be false for a DNS name");
}

static void test_hostname_copy(void)
{
	// 40 chars into a 16 byte buffer: must be 15 chars + NUL, exactly like snprintf
	char want[16], got[16];
	struct in_addr a4;
	bool is_ip;
	char longname[64];
	size_t i;

	params.cache_hostname = 1;
	for (i = 0 ; i < sizeof(longname)-1 ; i++) longname[i] = 'z';
	longname[sizeof(longname)-1] = 0;

	a4.s_addr = htonl(0x7F000001);
	CHECK(ipcache_put_hostname(&a4,NULL,longname,false), "ipcache_put_hostname failed");
	snprintf(want,sizeof(want),"%s",longname);
	got[sizeof(got)-1] = 'X';
	params.debug = 1;	// the DLOG branch reads the same string
	CHECK(ipcache_get_hostname(&a4,NULL,got,sizeof(got),&is_ip) == true, "get failed");
	params.debug = 0;
	CHECK(!strcmp(got,want), "truncated hostname differs from snprintf");
	CHECK(got[15] == 0, "hostname buffer must stay NUL terminated");
}

int main(int argc, char **argv)
{
	(void)argc; (void)argv;
	init_params(&params);
	test_dns();
	test_hostname_copy();
	return zt_done("unit_desync");
}
