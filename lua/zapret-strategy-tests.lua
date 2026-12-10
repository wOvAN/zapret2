-- tests for the Lua strategy layer (zapret-lib / zapret-antidpi / zapret-auto / zapret-obfs).
-- zapret-tests.lua covers the C helpers; this file covers the Lua side, which is where the
-- attacks live. No root, no nfqueue, no network: the functions get hand built desync tables and
-- the few C entry points they call are stubbed where a real packet would be needed.
--
-- to run :
--   ./nfq2/nfqws2 --intercept=0 \
--     --lua-init=@lua/zapret-lib.lua --lua-init=@lua/zapret-antidpi.lua \
--     --lua-init=@lua/zapret-auto.lua --lua-init=@lua/zapret-obfs.lua \
--     --lua-init=@lua/zapret-strategy-tests.lua --lua-init="test_all_strategy()"

function test_strategy_assert(b,msg)
	assert(b, "test failed: "..(msg or ""))
end

-- one desync context as the daemon would hand it to a strategy function
local function fake_desync(func,instance)
	return {
		func = func,
		func_instance = instance,
		outgoing = true,
		arg = {},
		track = { lua_state = {}, pos = { direct = { tcp = { scale = 7 } } } },
		dis = { tcp = { th_win = 1024, options = {} }, payload = "" },
	}
end

-- per instance state in lua_state, same keying as cutoff_shim. a flat key is shared by every
-- instance of the function in the connection, so the second instance runs with the first one's
-- scale delta and cutoff
function test_wssize_fixer_state(...)
	print("* wssize_fixer per instance state")
	local d1 = fake_desync("wssize_fixer","wssize_fixer_1_1")
	local d2 = fake_desync("wssize_fixer","wssize_fixer_1_2")
	d2.track = d1.track	-- one connection: lua_state is shared by every instance of the function
	local ls = d1.track.lua_state

	d1.arg.scale = "3"	-- 3 < 7 -> delta 4
	d2.arg.scale = nil	-- -> delta 0
	wssize_fixer(nil, d1)
	wssize_fixer(nil, d2)
	test_strategy_assert(ls.wssize_fixer, "lua_state.wssize_fixer table is absent. state is stored flat, shared by all instances")
	test_strategy_assert(ls.wssize_fixer_scale_delta==nil, "flat lua_state.wssize_fixer_scale_delta must not be used")
	test_strategy_assert(ls.wssize_fixer.wssize_fixer_1_1 and ls.wssize_fixer.wssize_fixer_1_1.scale_delta==4, "instance 1 scale delta must be 4")
	test_strategy_assert(ls.wssize_fixer.wssize_fixer_1_2 and ls.wssize_fixer.wssize_fixer_1_2.scale_delta==0, "instance 2 scale delta must be 0")

	-- the fixer path must use the delta of its own instance, not of the first one
	local d3 = fake_desync("wssize_fixer","wssize_fixer_1_2")
	d3.track = ls and d1.track
	d3.arg.scale = nil
	local st = ls.wssize_fixer.wssize_fixer_1_2
	st.scale_delta = 1
	st.cutoff = true
	local verdict = wssize_fixer(nil, d3)
	test_strategy_assert(verdict==VERDICT_MODIFY, "fixer path must return VERDICT_MODIFY")
	test_strategy_assert(d3.dis.tcp.th_win==2048, "fixer must shift the window by its own instance delta, got "..tostring(d3.dis.tcp.th_win))
end

-- a cutoff argument that does not parse must be reported once. reporting it per packet buries the
-- log and the strategy never stops being attempted
function test_wssize_fixer_bad_cutoff(...)
	print("* wssize_fixer invalid cutoff is reported once")
	local d = fake_desync("wssize_fixer","wssize_fixer_2_1")
	local st
	d.arg.cutoff = "bogus"
	local ok1 = pcall(wssize_fixer,nil,d)
	test_strategy_assert(ok1==false, "an unparsable cutoff must be reported")
	st = d.track.lua_state.wssize_fixer and d.track.lua_state.wssize_fixer.wssize_fixer_2_1
	local ok2 = pcall(wssize_fixer,nil,d)
	test_strategy_assert(ok2==true, "the same bad cutoff must not be reported again on the next packet")
end

-- the orchestrator keys its per host and per connection records the same way, so key= shares both
function test_automate_keys(...)
	print("* automate state keys")
	local d = { arg = {}, func_instance = "automate_1_1" }
	test_strategy_assert(automate_state_key(d)=="automate_1_1", "key defaults to the function instance")
	d.arg.key = "shared"
	test_strategy_assert(automate_state_key(d)=="shared", "key= must override the function instance")

	local track = { lua_state = {} }
	local a = automate_conn_record({ track = track, arg = {}, func_instance = "automate_1_1" })
	local b = automate_conn_record({ track = track, arg = {}, func_instance = "automate_1_2" })
	test_strategy_assert(a~=b, "two orchestrator instances must not share one connection record. the second one never gets its failures counted")
	track.lua_state.automate = nil
	local c = automate_conn_record({ track = track, arg = { key = "shared" }, func_instance = "automate_1_1" })
	local e = automate_conn_record({ track = track, arg = { key = "shared" }, func_instance = "automate_1_2" })
	test_strategy_assert(c==e, "key= must make both instances share one connection record")
end

-- ippxor rewrites the payload and the l3 protocol number. if the packet cannot be rebuilt the
-- strategy must drop it: returning no verdict leaves the original cleartext packet intact
function test_ippxor_drop(...)
	print("* ippxor drop on rebuild failure")
	local rs, ds = reconstruct_dissect, dissect
	local function d()
		return {
			func = "ippxor", func_instance = "ippxor_1_1", outgoing = true,
			arg = { ippxor = "21", rebuild = "1" },	-- 4 (IPv4) xor 21 = 17 (UDP)
			dis = { ip = { ip_p = 4 }, payload = "" },
		}
	end
	local t, verdict
	local real_dissect = dissect

	-- reconstruct_dissect raises on failure, it does not return nil
	reconstruct_dissect = function() error("cannot rebuild") end
	t = d()
	verdict = nil
	local ok = pcall(function() verdict = ippxor(nil,t) end)
	test_strategy_assert(ok, "ippxor must not let a rebuild failure escape as a Lua error")
	test_strategy_assert(verdict==VERDICT_DROP, "ippxor must drop the packet when the rebuild fails")

	-- rebuild returns something dissect does not accept as a packet
	reconstruct_dissect = function() return "raw" end
	dissect = function() return {} end
	t = d()
	verdict = ippxor(nil,t)
	test_strategy_assert(verdict==VERDICT_DROP, "ippxor must drop the packet when the rebuilt data has no ip header")

	-- success path must stay as it was
	dissect = function() return { ip = { ip_p = 17 }, payload = "" } end
	t = d()
	verdict = ippxor(nil,t)
	test_strategy_assert(verdict==(VERDICT_MODIFY + VERDICT_PRESERVE_NEXT), "successful rebuild must keep MODIFY|PRESERVE_NEXT")
	test_strategy_assert(t.dis.ip.ip_p==17, "dis must be replaced by the rebuilt packet")

	reconstruct_dissect, dissect = rs, real_dissect
end

-- the debug strings on the per packet path are built by the caller, so DLOG() with a concatenated
-- argument costs a string allocation per packet even with debug off
function test_dlog_gating(...)
	print("* per packet debug strings are gated")
	local saved_dlog, saved_debug = DLOG, b_debug
	local n = 0
	DLOG = function() n = n + 1 end
	local desync = {
		func_instance = "fake_1_1", l7payload = "unknown", arg = {},
		track = { lua_state = {} },
	}
	local instance = { func = "fake", payload_filter = "known" }	-- payload does not match -> the log line is the branch

	b_debug = false
	plan_instance_execute_preapplied(desync, VERDICT_PASS, instance)
	test_strategy_assert(n==0, "no debug string must be built with b_debug = false, built "..n)
	b_debug = true
	plan_instance_execute_preapplied(desync, VERDICT_PASS, instance)
	test_strategy_assert(n>=1, "the log line must appear with b_debug = true")
	DLOG, b_debug = saved_dlog, saved_debug
end

-- microbenchmark for the per packet hot path (perf PR #378 preapplied dispatch, #383 debug string
-- gating). b_debug is false in production, so the log lines are the interesting case: the
-- concatenation for them is paid by the caller, before DLOG is entered. Measured with the JIT on
-- (steady state) and off (interpreter: the first packets of a connection, trace aborts).
-- Bytes per call is not reported: collectgarbage("count") reads flat with and without concatenation
-- on LuaJIT (short strings are interned, the JIT sinks allocations), so it cannot show the gain.
--   --lua-init="test_bench_strategy()"
function test_bench_strategy(...)
	local N = 1000000
	local calls = 0
	local desync = {
		func_instance = "fake_1_1", l7payload = "unknown", arg = {},
		track = { lua_state = {} },
	}
	-- payload_match_filter("unknown","known") is false, so this instance takes the early exit
	local miss = { func = "bench_noop", payload_filter = "known" }
	-- filter "all" matches, range mode 'a' is unconditional: the whole path runs, apply_arg_prefix +
	-- the strategy call
	local call = {
		func = "bench_noop", payload_filter = "all",
		range = { from = { mode = 'a', pos = 0 }, to = { mode = 'a', pos = 0 }, upper_cutoff = false },
	}

	function bench_noop(session, desync) calls = calls + 1 return VERDICT_PASS end

	local function median3(inst)
		local t = {}
		for r = 1, 3 do
			local t0 = os.clock()
			for i = 1, N do plan_instance_execute_preapplied(desync, VERDICT_PASS, inst) end
			t[r] = (os.clock()-t0)/N*1e9
		end
		table.sort(t)
		return t[2]
	end

	local function suite(label)
		local a = median3(miss)
		test_strategy_assert(calls == 0, "the filter miss case must not reach the strategy function")
		calls = 0
		local b = median3(call)
		test_strategy_assert(calls == 3*N, "the call case must reach the strategy function")
		calls = 0
		print(string.format("%s filter miss %6.1f ns/call   strategy call %6.1f ns/call", label, a, b))
	end

	for i = 1, 200000 do
		plan_instance_execute_preapplied(desync, VERDICT_PASS, miss)
		plan_instance_execute_preapplied(desync, VERDICT_PASS, call)
	end
	calls = 0
	suite("jit on ")
	jit.off()
	jit.flush()
	suite("jit off")
	jit.on()
end

-- bytes allocated per call. the GC must be stopped: in a steady state loop it collects the garbage as
-- it is produced, so the change in collectgarbage("count") says nothing about the allocation rate.
-- N is small because nothing is freed while the GC is off
local function bytes_per_call(n, inst)
	collectgarbage("collect")
	collectgarbage("stop")
	local m0 = collectgarbage("count")
	for i = 1, n do plan_instance_execute_preapplied(desync, VERDICT_PASS, inst) end
	local dm = collectgarbage("count") - m0
	collectgarbage("restart")
	collectgarbage("collect")
	return dm*1024/n
end

function test_all_strategy(...)
	test_wssize_fixer_state(...)
	test_wssize_fixer_bad_cutoff(...)
	test_automate_keys(...)
	test_ippxor_drop(...)
	test_dlog_gating(...)
	print("* strategy tests: OK")
end
