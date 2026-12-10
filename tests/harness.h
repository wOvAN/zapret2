// minimal test harness for the nfq2 unit tests. no deps, POSIX, works under asan
#ifndef _ZTEST_H
#define _ZTEST_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int zt_checks;
static int zt_fails;
volatile long zt_sink;	// keeps the optimizer from deleting benchmark work

#define CHECK(cond, msg) do { \
	zt_checks++; \
	if (!(cond)) { zt_fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); } \
} while (0)

#define BENCH(label, iters, body) do { \
	long i_; \
	double t0_ = now_ns(); \
	for (i_ = 0 ; i_ < (long)(iters) ; i_++) { body; } \
	printf("bench %-44s %9.1f ns/op\n", (label), (now_ns()-t0_)/(long)(iters)); \
} while (0)

static double now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec*1e9 + (double)ts.tv_nsec;
}

static int zt_done(const char *who)
{
	printf("%s: %d checks, %d failures\n", who, zt_checks, zt_fails);
	return zt_fails ? 1 : 0;
}
#endif
