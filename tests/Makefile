# nfq2 unit tests. Standalone on purpose: the root Makefile always cleans, these build incrementally.
#   make -C tests                 build
#   make -C tests SAN=1           asan + ubsan build (the memory safety tests need it)
#   make -C tests TREE=/path/nfq2 build against another tree (used to show a test fails on unpatched master)
# tests/run.sh builds and runs everything.

TREE ?= ../nfq2
BUILD ?= build
CC ?= gcc
CFLAGS ?= -O1 -g -std=gnu11 -Wall
LUA_CFLAGS ?= $(shell pkg-config --cflags luajit 2>/dev/null || echo -I/usr/include/luajit-2.1)
LUA_LIBS ?= $(shell pkg-config --libs luajit 2>/dev/null || echo -lluajit-5.1)
CPPFLAGS += -I$(TREE) -I. $(LUA_CFLAGS)
LDLIBS += $(LUA_LIBS) -lz -lnetfilter_queue -lnfnetlink -lmnl -lm

ifeq ($(SAN),1)
CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS += -fsanitize=address,undefined
endif

# nfqws.o is never linked: it owns main() and struct params, which every test provides itself.
# stubs.o covers the rest of nfqws.c's globals. unit_nfqws includes nfqws.c, so it skips stubs.o.
LIB_OBJS := $(addprefix $(BUILD)/,$(notdir $(wildcard $(TREE)/*.c)))
LIB_OBJS := $(filter-out $(BUILD)/nfqws.o,$(LIB_OBJS:.c=.o))
LIB_OBJS += $(BUILD)/stubs.o
CRYPTO_OBJS := $(addprefix $(BUILD)/crypto-,$(notdir $(wildcard $(TREE)/crypto/*.c)))
CRYPTO_OBJS := $(CRYPTO_OBJS:.c=.o)

TESTS := $(addprefix $(BUILD)/,unit_pools unit_desync unit_protocol unit_helpers unit_lua unit_instances unit_nfqws)

all: $(TESTS)

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/%.o: $(TREE)/%.c | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

$(BUILD)/crypto-%.o: $(TREE)/crypto/%.c | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

$(BUILD)/stubs.o: stubs.c | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

# Each test includes the nfq2 source under test to reach its statics, so that object must not be
# linked a second time.
# $(1) test name, $(2) nfq2 sources the test includes and that must not be linked in
NOTLINK = $(addprefix $(BUILD)/,$(addsuffix .o,$(1)))
define link_test
$(BUILD)/$(1): $(1).c $(filter-out $(call NOTLINK,$(2)),$(LIB_OBJS)) $(CRYPTO_OBJS) | $(BUILD)
	$$(CC) $$(CFLAGS) $$(CPPFLAGS) -o $$@ $$< $$(filter-out $(call NOTLINK,$(2)),$(LIB_OBJS)) $$(CRYPTO_OBJS) $$(LDFLAGS) $$(LDLIBS)
endef

$(eval $(call link_test,unit_pools,pools))
$(eval $(call link_test,unit_desync,desync))
$(eval $(call link_test,unit_protocol,protocol))
$(eval $(call link_test,unit_helpers,helpers))
$(eval $(call link_test,unit_lua,lua))
$(eval $(call link_test,unit_instances,lua pools))

# nfqws.c owns main(). The rename lets the test include it; #undef main in the test file
# restores the entry point. stubs.o is left out: nfqws.c defines the same globals.
$(BUILD)/unit_nfqws: unit_nfqws.c $(LIB_OBJS) $(CRYPTO_OBJS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Dmain=nfqws_main_unused -o $@ $< \
		$(filter-out $(BUILD)/stubs.o,$(LIB_OBJS)) $(CRYPTO_OBJS) $(LDFLAGS) $(LDLIBS)

clean:
	rm -rf $(BUILD)
