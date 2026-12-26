#define _POSIX_C_SOURCE 200809L
#include "lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { \
    if (!(x)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); \
        return 1; \
    } \
} while (0)

typedef struct {
    int64_t now;
} FakeClock;

static int64_t fake_clock_fn(void *arg) {
    FakeClock *fc = arg;
    return fc->now;
}

static Record make_rec(int server, const char *service, const char *severity, const char *msg) {
    Record r;
    memset(&r, 0, sizeof r);
    r.server = server;
    snprintf(r.timestamp, sizeof r.timestamp, "2026-10-01T08:00:00Z");
    snprintf(r.service, sizeof r.service, "%s", service);
    snprintf(r.severity, sizeof r.severity, "%s", severity);
    snprintf(r.message, sizeof r.message, "%s", msg);
    return r;
}

static int test_queue_invalid_and_streak_reset(void) {
    Queue q;
    CHECK(queue_init(&q, 0) != 0);
    CHECK(queue_init(&q, 6) == 0);

    /* Push 2 ERRORs while normal lane is empty, pop both -> high_streak must reset to 0 */
    Record r1 = make_rec(1, "api", "ERROR", "e1");
    Record r2 = make_rec(2, "api", "WARN", "w1");
    CHECK(queue_push(&q, &r1) == 1);
    CHECK(queue_push(&q, &r2) == 1);

    Record out;
    CHECK(queue_pop(&q, &out) == 1 && out.server == 1);
    CHECK(queue_pop(&q, &out) == 1 && out.server == 2);

    /* Now push 1 INFO then 4 high (ERROR/WARN). Since high_streak was reset,
     * 3 high must pop first, then 1 normal, then the 4th high. */
    Record n1 = make_rec(10, "api", "INFO", "n1");
    Record h1 = make_rec(3, "api", "ERROR", "h1");
    Record h2 = make_rec(4, "api", "WARN", "h2");
    Record h3 = make_rec(5, "api", "ERROR", "h3");
    Record h4 = make_rec(6, "api", "WARN", "h4");

    CHECK(queue_push(&q, &n1) == 1);
    CHECK(queue_push(&q, &h1) == 1);
    CHECK(queue_push(&q, &h2) == 1);
    CHECK(queue_push(&q, &h3) == 1);
    CHECK(queue_push(&q, &h4) == 1);

    queue_close(&q);
    /* Pushing after close must fail and return 0 */
    CHECK(queue_push(&q, &n1) == 0);

    const int expected[] = {3, 4, 5, 10, 6};
    for (int i = 0; i < 5; i++) {
        CHECK(queue_pop(&q, &out) == 1);
        CHECK(out.server == expected[i]);
    }
    CHECK(queue_pop(&q, &out) == 0);
    CHECK(q.accepted == 7);
    CHECK(q.peak == 5);
    queue_destroy(&q);
    return 0;
}

typedef struct {
    Queue *q;
    int count;
    int id;
} ProdArg;

static void *cap1_producer(void *arg) {
    ProdArg *pa = arg;
    for (int i = 0; i < pa->count; i++) {
        int srv = (i % MAX_SERVERS) + 1;
        const char *sev = (i % 5 == 0) ? "ERROR" : ((i % 3 == 0) ? "WARN" : "INFO");
        Record r = make_rec(srv, "auth", sev, (i % 3 == 0) ? "Login failed" : "ok");
        if (!queue_push(pa->q, &r)) {
            break;
        }
    }
    return NULL;
}

static int test_queue_capacity_one_blocking(void) {
    Queue q;
    CHECK(queue_init(&q, 1) == 0);

    pthread_t prod;
    ProdArg pa = { .q = &q, .count = 500, .id = 0 };
    CHECK(pthread_create(&prod, NULL, cap1_producer, &pa) == 0);

    int popped = 0;
    Record out;
    for (int i = 0; i < 500; i++) {
        CHECK(queue_pop(&q, &out) == 1);
        popped++;
    }
    pthread_join(prod, NULL);
    queue_close(&q);
    CHECK(queue_pop(&q, &out) == 0);
    CHECK(popped == 500);
    CHECK(q.accepted == 500);
    CHECK(q.peak == 1);
    queue_destroy(&q);
    return 0;
}

static int test_engine_rules_exact_boundaries(void) {
    FakeClock fc = { .now = 0 };
    Engine e;
    CHECK(engine_init(&e, fake_clock_fn, &fc) == 0);

    /* 1) Rule 0 (ERROR, threshold 5): exact 10s window boundary on server 1 */
    Record err1 = make_rec(1, "db", "ERROR", "boom");
    fc.now = 0 * NS; engine_process(&e, &err1);
    fc.now = 2 * NS; engine_process(&e, &err1);
    fc.now = 4 * NS; engine_process(&e, &err1);
    fc.now = 6 * NS; engine_process(&e, &err1);
    CHECK(e.server[0].rules[0].alerts == 0);

    /* At t=10s, event at t=0s is exactly 10s old -> NOT in (t-10s, t], so count=4 -> no alert */
    fc.now = 10 * NS; engine_process(&e, &err1);
    CHECK(e.server[0].rules[0].alerts == 0);
    CHECK(e.server[0].rules[0].suppressed == 0);

    /* One more ERROR at t=10s -> [2,4,6,10,10] => count=5 -> first alert at t=10s! */
    fc.now = 10 * NS; engine_process(&e, &err1);
    CHECK(e.server[0].rules[0].alerts == 1);
    CHECK(e.server[0].rules[0].suppressed == 0);

    /* At t=11s -> still 5 in window, but 11s - 10s = 1s < 60s -> suppressed */
    fc.now = 11 * NS; engine_process(&e, &err1);
    CHECK(e.server[0].rules[0].alerts == 1);
    CHECK(e.server[0].rules[0].suppressed == 1);

    /* At t=69s (59s after last_alert=10s): build 5 errors at 65,66,67,68,69 -> suppressed! */
    fc.now = 65 * NS; engine_process(&e, &err1);
    fc.now = 66 * NS; engine_process(&e, &err1);
    fc.now = 67 * NS; engine_process(&e, &err1);
    fc.now = 68 * NS; engine_process(&e, &err1);
    fc.now = 69 * NS; engine_process(&e, &err1);
    CHECK(e.server[0].rules[0].alerts == 1);
    CHECK(e.server[0].rules[0].suppressed == 2);

    /* At t=70s (exact 60s after last_alert=10s): new alert allowed! */
    fc.now = 70 * NS; engine_process(&e, &err1);
    CHECK(e.server[0].rules[0].alerts == 2);
    CHECK(e.server[0].rules[0].suppressed == 2);

    /* 2) Rule 1 (WARN, auth, Login failed, threshold 3) on server 2 */
    Record login_bad = make_rec(2, "auth", "WARN", "Login failed");
    Record warn_other_svc = make_rec(2, "web", "WARN", "Login failed");
    Record warn_other_msg = make_rec(2, "auth", "WARN", "Timeout");

    fc.now = 0 * NS; engine_process(&e, &login_bad);
    fc.now = 5 * NS; engine_process(&e, &warn_other_svc); /* must NOT count toward rule 1 */
    fc.now = 6 * NS; engine_process(&e, &warn_other_msg); /* must NOT count toward rule 1 */
    fc.now = 9 * NS; engine_process(&e, &login_bad);
    fc.now = 10 * NS - 1; engine_process(&e, &login_bad); /* 10s - 1ns - 0 < 10s -> triggers! */
    CHECK(e.server[1].warns == 5);
    CHECK(e.server[1].rules[1].alerts == 1);
    CHECK(e.server[1].rules[1].suppressed == 0);

    /* Server 1 and server 2 counters are completely independent */
    CHECK(e.server[0].total == 13);
    CHECK(e.server[0].errors == 13);
    CHECK(e.server[1].total == 5);
    CHECK(e.server[1].errors == 0);

    engine_destroy(&e);
    return 0;
}

static int test_concurrent_workers_and_stats(void) {
    Queue q;
    Engine e;
    CHECK(queue_init(&q, 64) == 0);
    CHECK(engine_init(&e, NULL, NULL) == 0);

    const int n_prod = 4;
    const int per_prod = 2000;
    const int n_workers = 4;

    pthread_t prods[4], workers[4];
    ProdArg pargs[4];
    WorkerArgs wargs = { .queue = &q, .engine = &e, .delay_us = 0 };

    for (int i = 0; i < n_workers; i++) {
        CHECK(pthread_create(&workers[i], NULL, worker, &wargs) == 0);
    }
    for (int i = 0; i < n_prod; i++) {
        pargs[i].q = &q;
        pargs[i].count = per_prod;
        pargs[i].id = i;
        CHECK(pthread_create(&prods[i], NULL, cap1_producer, &pargs[i]) == 0);
    }

    for (int i = 0; i < n_prod; i++) {
        pthread_join(prods[i], NULL);
    }
    queue_close(&q);
    for (int i = 0; i < n_workers; i++) {
        pthread_join(workers[i], NULL);
    }

    uint64_t sum_total = 0, sum_err = 0, sum_warn = 0;
    for (int i = 0; i < MAX_SERVERS; i++) {
        sum_total += e.server[i].total;
        sum_err += e.server[i].errors;
        sum_warn += e.server[i].warns;
        CHECK(e.server[i].total == (uint64_t)(n_prod * (per_prod / MAX_SERVERS)));
    }
    CHECK(q.accepted == (uint64_t)(n_prod * per_prod));
    CHECK(sum_total == q.accepted);
    CHECK(q.peak <= 64);
    CHECK(sum_err > 0 && sum_warn > 0);

    engine_destroy(&e);
    queue_destroy(&q);
    return 0;
}

int main(void) {
    if (test_queue_invalid_and_streak_reset()) return 1;
    if (test_queue_capacity_one_blocking()) return 1;
    if (test_engine_rules_exact_boundaries()) return 1;
    if (test_concurrent_workers_and_stats()) return 1;
    puts("All Part 1 unit tests passed.");
    return 0;
}
