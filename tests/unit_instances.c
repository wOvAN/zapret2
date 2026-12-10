// nfq2 instance name tests (lua.c desync_instance / desync_profile_instances_refresh, pools.c
// funclist_entry_alloc). The instance name is the key of the per connection cutoff table, so the
// precomputed value must be byte identical to the string the packet path used to snprintf per
// function per packet.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "harness.h"
#include "params.h"
#include "lua.c"
#include "pools.c"

struct params_s params;	// the real binary defines it in nfqws.c


static void test_instance_names(void)
{
	struct desync_profile dp;
	struct func_list *f1 = funclist_entry_alloc("fake:hex=00"), *f2 = funclist_entry_alloc("tcrop");
	char want[256];

	memset(&dp, 0, sizeof(dp));
	LIST_INIT(&dp.lua_desync);
	dp.n = 3;
	LIST_INSERT_HEAD(&dp.lua_desync, f1, next);
	LIST_INSERT_AFTER(f1, f2, next);
	desync_profile_instances_refresh(&dp);

	desync_instance("fake:hex=00", 3, 1, want, sizeof(want));
	CHECK(!strcmp(f1->instance,want), "first instance name differs from desync_instance()");
	desync_instance("tcrop", 3, 2, want, sizeof(want));
	CHECK(!strcmp(f2->instance,want), "second instance name differs from desync_instance()");
	CHECK(strlen(f1->instance) < sizeof(f1->instance), "instance name must stay inside the buffer");
	free((void*)f1->func); free(f1);
	free((void*)f2->func); free(f2);
}

static void test_funclist_alloc(void)
{
	// instance is the key of the per connection cutoff table. garbage there reads past the
	// buffer if a func_list is ever created after desync_profile_instances_refresh() ran
	struct func_list *e = funclist_entry_alloc("fake:hex=00");

	CHECK(e, "funclist_entry_alloc returned NULL");
	if (e)
	{
		CHECK(e->instance[0] == '\0', "func_list.instance must be an empty string after alloc");
		free((void*)e->func);
		free(e);
	}
}
static void bench(void)
{
	struct func_list *f = funclist_entry_alloc("fake:hex=00");
	char name[256];

	// the master path: the instance name is formatted per function per packet in the desync loop
	BENCH("desync_instance snprintf", 1000000, {
		desync_instance("fake:hex=00", 1, 1, name, sizeof(name)); zt_sink += name[0]; });
	// the patched path: formatted once when the profile is built, the packet path copies it
	BENCH("instance name copy", 1000000, {
		zt_sink += f->instance[0]; });
	free((void*)f->func); free(f);
}

int main(int argc, char **argv)
{
	(void)argc; (void)argv;
	init_params(&params);
	test_instance_names();
	test_funclist_alloc();
	if (getenv("BENCH")) bench();
	return zt_done("unit_instances");
}
