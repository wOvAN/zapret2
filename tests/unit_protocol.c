// nfq2/protocol.c unit tests
// TLSMod read fake_tls[43] (session id length) before checking the buffer size.
// IsTLSClientHello() is true for an 11 byte record, so 32 bytes were read past the end.
// Run under asan to see the overread on master: make -C tests SAN=1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "harness.h"
#include "params.h"
#include "protocol.h"
#include "protocol.c"

struct params_s params;	// the real binary defines it in nfqws.c

// minimal TLS record carrying a ClientHello, cut to exactly `size` bytes.
// the record and handshake length fields are set so IsTLSClientHello() is true for the
// truncated size, which is the case that reached the overread
static void mk_clienthello(uint8_t *b, size_t size)
{
	size_t body = size - 5 - 4;	// everything after the record header and the handshake header
	size_t n = 0;

	b[n++] = 0x16;			// content type: handshake
	b[n++] = 0x03; b[n++] = 0x01;	// record version
	b[n++] = ((body+4) >> 8) & 0xFF; b[n++] = (body+4) & 0xFF;
	b[n++] = 0x01;			// handshake type: client hello
	b[n++] = (body >> 16) & 0xFF; b[n++] = (body >> 8) & 0xFF; b[n++] = body & 0xFF;
	if (size >= 11)
	{
		b[n++] = 0x03; b[n++] = 0x03;	// legacy version. IsTLSHandshakeHello() requires it
	}
	if (size >= 43)
	{
		memset(b+n, 0xAB, 32); n += 32;	// random
	}
}

// full ClientHello: version + random + 32 byte session id + 1 ciphersuite + 1 compression
static size_t mk_clienthello_full(uint8_t *b)
{
	size_t n;

	mk_clienthello(b, 82);
	n = 5 + 4 + 2 + 32;
	b[n++] = 32;				// session id length
	memset(b+n, 0xCD, 32); n += 32;
	b[n++] = 0x00; b[n++] = 0x02;	// cipher suites length
	b[n++] = 0x13; b[n++] = 0x01;
	b[n++] = 0x01; b[n++] = 0x00;	// compression methods
	return n;
}

static void test_tlsmod_short_blob(void)
{
	static const size_t sizes[] = {11, 43};	// the old code read offset 43 on both
	struct fake_tls_mod mod;
	size_t i;

	memset(&mod, 0, sizeof(mod));
	for (i = 0 ; i < sizeof(sizes)/sizeof(*sizes) ; i++)
	{
		size_t size = sizes[i], size_ref = size;
		// exact size allocation: asan reports the overread as heap-buffer-overflow
		uint8_t *b = calloc(size,1);
		uint8_t *payload = calloc(size,1);

		mk_clienthello(b, size);
		memset(payload, 0, size);
		CHECK(IsTLSClientHello(b,size,false) == true, "fixture: IsTLSClientHello must be true for the truncated record");
		CHECK(TLSMod(&mod,payload,size,b,&size_ref,size) == false, "TLSMod must reject a record shorter than 44 bytes");
		free(b);
		free(payload);
	}
	// session id length claims more data than the record has
	{
		uint8_t b[64];
		size_t size = 44, size_ref = 44;

		mk_clienthello(b, 39);
		b[43] = 32;
		CHECK(TLSMod(&mod,b,44,b,&size_ref,64) == false, "TLSMod must reject a session id that does not fit");
	}
}

static void test_tlsmod_valid_blob(void)
{
	// the guard must not reject a normal ClientHello: with mod=0 TLSMod is a no-op
	uint8_t b[256];
	struct fake_tls_mod mod;
	size_t size = mk_clienthello_full(b), size_ref = size;

	memset(&mod, 0, sizeof(mod));
	CHECK(IsTLSClientHello(b,size,false) == true, "fixture: full ClientHello must be recognized");
	CHECK(TLSMod(&mod,b,size,b,&size_ref,256) == true, "TLSMod with mod=0 must accept a valid ClientHello");
	CHECK(size_ref == size, "TLSMod with mod=0 must not change the record size");
}

int main(int argc, char **argv)
{
	(void)argc; (void)argv;
	init_params(&params);
	test_tlsmod_short_blob();
	test_tlsmod_valid_blob();
	return zt_done("unit_protocol");
}
