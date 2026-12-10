// nfq2/lua.c unit tests
// The reconstruct and cutoff helpers run after the desync lua_pcall returned, so a Lua error
// raised inside them reaches the panic handler and kills the daemon. Two contracts:
//  - a bad dissect table returns false, it does not raise
//  - the stack is left where it was found (the stack guard macro raises on a mismatch)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "harness.h"
#include "params.h"
#include "lua.c"

struct params_s params;	// the real binary defines it in nfqws.c

static lua_State *L;


static void test_reconstruct_no_raise(void)
{
	struct ip ip;
	struct ip6_hdr ip6;
	struct tcphdr tcp;
	struct udphdr udp;
	struct icmp46 icmp;
	size_t len;
	int top = lua_gettop(L);

	// empty table: every required field is nil, so each builder takes its error path
	lua_newtable(L);
	len = sizeof(ip);
	CHECK(lua_reconstruct_iphdr(L,-1,&ip,&len) == false, "ip: empty table must fail");
	len = sizeof(ip6);
	CHECK(lua_reconstruct_ip6hdr(L,-1,&ip6,&len,0,false) == false, "ip6: empty table must fail");
	len = sizeof(tcp);
	CHECK(lua_reconstruct_tcphdr(L,-1,&tcp,&len) == false, "tcp: empty table must fail");
	CHECK(lua_reconstruct_udphdr(L,-1,&udp) == false, "udp: empty table must fail");
	CHECK(lua_reconstruct_icmphdr(L,-1,&icmp) == false, "icmp: empty table must fail");
	lua_pop(L,1);
	CHECK(lua_gettop(L) == top, "reconstruct error paths must leave the stack balanced");

	// wrong type in one field, valid in the rest: the builder must report failure, not raise
	lua_newtable(L);
	lua_pushstring(L,"16");		// ip6_plen as a string
	lua_setfield(L,-2,"ip6_plen");
	lua_pushlstring(L,(const char *)"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",16);
	lua_setfield(L,-2,"ip6_src");
	lua_pushlstring(L,(const char *)"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02",16);
	lua_setfield(L,-2,"ip6_dst");
	len = sizeof(ip6);
	CHECK(lua_reconstruct_ip6hdr(L,-1,&ip6,&len,0,false) == false, "ip6: string plen must fail");
	lua_pop(L,1);
	CHECK(lua_gettop(L) == top, "ip6 error path must leave the stack balanced");

	// valid ip table: the guard must not fire on the success path
	lua_newtable(L);
	lua_pushnumber(L,64);	lua_setfield(L,-2,"ip_ttl");
	lua_pushnumber(L,6);	lua_setfield(L,-2,"ip_p");
	lua_pushlstring(L,"\x7f\x00\x00\x01",4);	lua_setfield(L,-2,"ip_src");
	lua_pushlstring(L,"\x7f\x00\x00\x02",4);	lua_setfield(L,-2,"ip_dst");
	len = sizeof(ip);
	CHECK(lua_reconstruct_iphdr(L,-1,&ip,&len) == true, "ip: valid table must reconstruct");
	CHECK(ip.ip_v == IPVERSION && ip.ip_ttl == 64, "ip: reconstructed fields must match the table");
	lua_pop(L,1);
	CHECK(lua_gettop(L) == top, "reconstruct success path must leave the stack balanced");
}

static void test_push_ctrack_lua_state(void)
{
	t_ctrack ct;
	int top = lua_gettop(L);

	memset(&ct, 0, sizeof(ct));
	ct.lua_state = LUA_NOREF;	// set by ConntrackClearLua(), happens in the middle of a connection
	lua_push_ctrack(L, &ct, NULL, true);
	CHECK(lua_istable(L,-1) == true, "lua_push_ctrack must push a table");
	lua_getfield(L,-1,"lua_state");
	CHECK(lua_istable(L,-1) == true, "track.lua_state must be a table when the reference is released. strategies index it unconditionally");
	lua_pop(L,2);

	// a live reference must still be pushed as the table it points to
	lua_newtable(L);
	lua_rawseti(L,LUA_REGISTRYINDEX,17);
	ct.lua_state = 17;
	lua_push_ctrack(L, &ct, NULL, true);
	lua_getfield(L,-1,"lua_state");
	CHECK(lua_istable(L,-1) == true, "track.lua_state must be the referenced table");
	lua_pop(L,2);
	CHECK(lua_gettop(L) == top, "lua_push_ctrack must leave the stack balanced");
}

static void test_instance_cutoff_check(void)
{
	struct desync_profile dp;
	t_ctrack ct;
	t_lua_desync_context ctx;
	int top = lua_gettop(L);

	memset(&dp, 0, sizeof(dp));
	dp.n = 1;
	memset(&ct, 0, sizeof(ct));
	memset(&ctx, 0, sizeof(ctx));
	ctx.ctrack = &ct;
	ctx.dp = &dp;
	ctx.instance = "fake_1_1";

	// registry reference released by lua_cutoff() in the middle of the desync function list
	ct.lua_instance_cutoff = LUA_NOREF;
	CHECK(lua_instance_cutoff_check(L,&ctx,true) == false, "cutoff check must return false when the reference is released");
	CHECK(lua_gettop(L) == top, "cutoff check must leave the stack balanced when the reference is released");

	// registry[7] = { fake_1_1 = { [1] = { [1]=true, [0]=false } } }
	lua_newtable(L);
	lua_pushboolean(L,1); lua_rawseti(L,-2,1);
	lua_pushboolean(L,0); lua_rawseti(L,-2,0);
	lua_newtable(L);
	lua_pushvalue(L,-2); lua_rawseti(L,-2,1);
	lua_newtable(L);
	lua_pushvalue(L,-2); lua_setfield(L,-2,"fake_1_1");
	lua_rawseti(L,LUA_REGISTRYINDEX,7);
	lua_pop(L,2);
	ct.lua_instance_cutoff = 7;
	CHECK(lua_instance_cutoff_check(L,&ctx,true) == true, "cutoff check: incoming cutoff must be reported");
	CHECK(lua_instance_cutoff_check(L,&ctx,false) == false, "cutoff check: outgoing must not be cut");
	CHECK(lua_gettop(L) == top, "cutoff check must leave the stack balanced");
}


int main(int argc, char **argv)
{
	(void)argc; (void)argv;
	init_params(&params);
	L = luaL_newstate();
	if (!L)
	{
		printf("FAIL: luaL_newstate()\n");
		return 1;
	}
	params.L = L;
	test_reconstruct_no_raise();
	test_push_ctrack_lua_state();
	test_instance_cutoff_check();
	lua_close(L);
	return zt_done("unit_lua");
}
