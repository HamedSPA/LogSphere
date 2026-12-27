#define _POSIX_C_SOURCE 200809L
#include "lab.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { \
    if (!(x)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); \
        return 1; \
    } \
} while (0)

typedef struct {
    int fd;
    char *buf;
    size_t len;
    size_t cap;
    int overflow;
} CaptureReader;

static void *capture_thread(void *arg) {
    CaptureReader *cr = arg;
    char tmp[1024];
    for (;;) {
        ssize_t n = read(cr->fd, tmp, sizeof tmp);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        if (cr->len + (size_t)n + 1 > cr->cap) {
            size_t new_cap = cr->cap ? cr->cap * 2 : 4096;
            while (new_cap < cr->len + (size_t)n + 1) {
                new_cap *= 2;
            }
            char *nb = realloc(cr->buf, new_cap);
            if (!nb) {
                cr->overflow = 1;
                break;
            }
            cr->buf = nb;
            cr->cap = new_cap;
        }
        memcpy(cr->buf + cr->len, tmp, (size_t)n);
        cr->len += (size_t)n;
        cr->buf[cr->len] = '\0';
    }
    return NULL;
}

static int start_audit_captured(Audit *a, int *pipe_read_fd, pthread_t *reader_tid, CaptureReader *cr) {
    int pfd[2];
    if (pipe(pfd) < 0) {
        return -1;
    }
    fflush(stdout);
    int saved_stdout = dup(STDOUT_FILENO);
    if (saved_stdout < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (dup2(pfd[1], STDOUT_FILENO) < 0) {
        close(saved_stdout);
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    close(pfd[1]);

    memset(cr, 0, sizeof *cr);
    cr->fd = pfd[0];
    cr->cap = 4096;
    cr->buf = calloc(1, cr->cap);
    if (!cr->buf) {
        dup2(saved_stdout, STDOUT_FILENO);
        close(saved_stdout);
        close(pfd[0]);
        return -1;
    }
    if (pthread_create(reader_tid, NULL, capture_thread, cr) != 0) {
        free(cr->buf);
        dup2(saved_stdout, STDOUT_FILENO);
        close(saved_stdout);
        close(pfd[0]);
        return -1;
    }

    int rc = audit_start(a);

    /* Restore parent stdout immediately; only the audit child keeps the capture pipe write end. */
    dup2(saved_stdout, STDOUT_FILENO);
    close(saved_stdout);

    if (rc != 0) {
        close(pfd[0]);
        pthread_join(*reader_tid, NULL);
        free(cr->buf);
        cr->buf = NULL;
        return -1;
    }
    *pipe_read_fd = pfd[0];
    return 0;
}

static void stop_capture(int pipe_read_fd, pthread_t reader_tid, CaptureReader *cr) {
    pthread_join(reader_tid, NULL);
    close(pipe_read_fd);
    (void)cr;
}

typedef struct {
    Audit *audit;
    int tid;
    int count;
    int errors;
} SendArgs;

static void *audit_sender_thread(void *arg) {
    SendArgs *sa = arg;
    for (int i = 0; i < sa->count; i++) {
        Alert ev;
        ev.server = ((sa->tid * sa->count + i) % MAX_SERVERS) + 1;
        ev.rule = (i % 2);
        ev.time_ns = (int64_t)(sa->tid + 1) * 1000000LL + i;
        if (audit_send(sa->audit, &ev) != 0) {
            sa->errors++;
        }
    }
    return NULL;
}

static int test_audit_concurrent_sends(void) {
    Audit a;
    int rfd = -1;
    pthread_t rtid;
    CaptureReader cr;
    CHECK(start_audit_captured(&a, &rfd, &rtid, &cr) == 0);

    const int nthreads = 4;
    const int per_thread = 500;
    pthread_t tids[4];
    SendArgs args[4];
    for (int i = 0; i < nthreads; i++) {
        args[i].audit = &a;
        args[i].tid = i;
        args[i].count = per_thread;
        args[i].errors = 0;
        CHECK(pthread_create(&tids[i], NULL, audit_sender_thread, &args[i]) == 0);
    }
    for (int i = 0; i < nthreads; i++) {
        pthread_join(tids[i], NULL);
        CHECK(args[i].errors == 0);
    }
    CHECK(audit_finish(&a) == 0);
    CHECK(atomic_load(&a.failed) == 0);
    stop_capture(rfd, rtid, &cr);
    CHECK(cr.overflow == 0);

    int lines = 0;
    int seen[4][500];
    memset(seen, 0, sizeof seen);

    char *save = NULL;
    for (char *line = strtok_r(cr.buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        int srv = 0;
        char rule[16] = {0};
        long long t = -1;
        int matched = sscanf(line, "ALERT server=%d rule=%15s time_ns=%lld", &srv, rule, &t);
        CHECK(matched == 3);
        CHECK(srv >= 1 && srv <= MAX_SERVERS);
        int rule_id = (strcmp(rule, "ERROR") == 0) ? 0 : (strcmp(rule, "LOGIN") == 0 ? 1 : -1);
        CHECK(rule_id == 0 || rule_id == 1);
        int tid = (int)(t / 1000000LL) - 1;
        int idx = (int)(t % 1000000LL);
        CHECK(tid >= 0 && tid < nthreads);
        CHECK(idx >= 0 && idx < per_thread);
        CHECK(srv == ((tid * per_thread + idx) % MAX_SERVERS) + 1);
        CHECK(rule_id == (idx % 2));
        CHECK(seen[tid][idx] == 0);
        seen[tid][idx] = 1;
        lines++;
    }
    CHECK(lines == nthreads * per_thread);
    free(cr.buf);
    return 0;
}

static int test_audit_fragmented_and_invalid(void) {
    /* 1. Short/fragmented byte-by-byte writes */
    Audit a;
    int rfd = -1;
    pthread_t rtid;
    CaptureReader cr;
    CHECK(start_audit_captured(&a, &rfd, &rtid, &cr) == 0);

    Alert evs[3] = {
        {.server = 1, .rule = 0, .time_ns = 10 * NS},
        {.server = 7, .rule = 1, .time_ns = 25 * NS + 123},
        {.server = 10, .rule = 0, .time_ns = 0}
    };
    const uint8_t *raw = (const uint8_t *)evs;
    size_t total = sizeof evs;
    size_t off = 0;
    while (off < total) {
        size_t chunk = (off % 3) + 1;
        if (off + chunk > total) {
            chunk = total - off;
        }
        ssize_t w = write(a.fd, raw + off, chunk);
        CHECK(w == (ssize_t)chunk);
        off += chunk;
        sleep_us(200);
    }
    CHECK(audit_finish(&a) == 0);
    stop_capture(rfd, rtid, &cr);

    const char *expected =
        "ALERT server=1 rule=ERROR time_ns=10000000000\n"
        "ALERT server=7 rule=LOGIN time_ns=25000000123\n"
        "ALERT server=10 rule=ERROR time_ns=0\n";
    CHECK(strcmp(cr.buf, expected) == 0);
    free(cr.buf);

    /* 2. Truncated event at EOF must cause audit_finish to fail */
    CHECK(start_audit_captured(&a, &rfd, &rtid, &cr) == 0);
    Alert valid = {.server = 2, .rule = 1, .time_ns = 555};
    size_t half = sizeof(Alert) / 2;
    CHECK(write(a.fd, &valid, half) == (ssize_t)half);
    CHECK(audit_finish(&a) != 0);
    stop_capture(rfd, rtid, &cr);
    CHECK(cr.len == 0);
    free(cr.buf);

    /* 3. Invalid Alert field must be rejected and cause audit_finish to fail */
    CHECK(start_audit_captured(&a, &rfd, &rtid, &cr) == 0);
    Alert invalid = {.server = 99, .rule = 0, .time_ns = 123};
    (void)audit_send(&a, &invalid);
    CHECK(audit_finish(&a) != 0);
    stop_capture(rfd, rtid, &cr);
    CHECK(cr.len == 0);
    free(cr.buf);

    return 0;
}

static int test_audit_epipe_and_signal_resilience(void) {
    /* 1. Audit child ignores SIGINT and SIGTERM and still drains alerts */
    Audit a;
    int rfd = -1;
    pthread_t rtid;
    CaptureReader cr;
    CHECK(start_audit_captured(&a, &rfd, &rtid, &cr) == 0);
    int fd_flags = fcntl(a.fd, F_GETFD);
    CHECK(fd_flags >= 0 && (fd_flags & FD_CLOEXEC) != 0);

    CHECK(kill(a.pid, SIGINT) == 0);
    CHECK(kill(a.pid, SIGTERM) == 0);
    sleep_us(20000);

    Alert ev = {.server = 3, .rule = 1, .time_ns = 42};
    CHECK(audit_send(&a, &ev) == 0);
    CHECK(audit_finish(&a) == 0);
    stop_capture(rfd, rtid, &cr);
    CHECK(strcmp(cr.buf, "ALERT server=3 rule=LOGIN time_ns=42\n") == 0);
    free(cr.buf);

    /* 2. Reader crash -> EPIPE sets audit.failed atomically and returns nonzero without crashing */
    CHECK(start_audit_captured(&a, &rfd, &rtid, &cr) == 0);
    CHECK(kill(a.pid, SIGKILL) == 0);
    /* Wait briefly for kernel to close child's read fd (without reaping child yet) */
    int send_rc = 0;
    for (int i = 0; i < 100; i++) {
        send_rc = audit_send(&a, &ev);
        if (send_rc != 0) {
            break;
        }
        sleep_us(2000);
    }
    CHECK(send_rc != 0);
    CHECK(atomic_load(&a.failed) != 0);
    CHECK(audit_finish(&a) != 0);
    stop_capture(rfd, rtid, &cr);
    free(cr.buf);

    return 0;
}

static int dummy_cb(void *arg, const Record *r) {
    atomic_int *cnt = arg;
    (void)r;
    atomic_fetch_add(cnt, 1);
    return 1;
}

static int test_children_lifecycle(void) {
    Children c;
    CHECK(children_spawn(&c, 0, 1234, 1, 0, 1) != 0);
    CHECK(children_spawn(&c, MAX_SERVERS + 1, 1234, 1, 0, 1) != 0);
    CHECK(children_spawn(&c, 1, 0, 1, 0, 1) != 0);
    CHECK(children_spawn(&c, 1, 1234, -1, 0, 1) != 0);

    /* Normal child spawn + input drain + join */
    int port = 0;
    Input *in = input_open(2, &port);
    CHECK(in != NULL);
    atomic_int rec_cnt;
    atomic_init(&rec_cnt, 0);
    CHECK(input_start(in, dummy_cb, &rec_cnt) == 0);
    CHECK(children_spawn(&c, 2, port, 10, 0, 123) == 0);
    CHECK(c.pid[0] > 0 && c.pid[1] > 0);

    children_join(&c);
    CHECK(c.failed == 0);
    CHECK(c.pid[0] == -1 && c.pid[1] == -1);
    for (int i = 0; i < 200 && !input_done(in); i++) {
        sleep_us(5000);
    }
    CHECK(input_done(in) == 1);
    CHECK(input_failed(in) == 0);
    CHECK(atomic_load(&rec_cnt) == 20);
    join_input(in);
    input_free(in);

    /* Abnormal exit detected via nonblocking children_poll; preserves failed flag */
    port = 0;
    in = input_open(1, &port);
    CHECK(in != NULL);
    atomic_init(&rec_cnt, 0);
    CHECK(input_start(in, dummy_cb, &rec_cnt) == 0);
    CHECK(children_spawn(&c, 1, port, 100000, 10000, 123) == 0);
    CHECK(c.pid[0] > 0);
    CHECK(kill(c.pid[0], SIGKILL) == 0);
    for (int i = 0; i < 200 && c.pid[0] > 0; i++) {
        children_poll(&c);
        if (c.pid[0] > 0) {
            sleep_us(5000);
        }
    }
    CHECK(c.pid[0] == -1);
    CHECK(c.failed == 1);
    children_stop(&c);
    children_join(&c);
    CHECK(c.failed == 1);
    stop_input(in);
    join_input(in);
    input_free(in);

    return 0;
}

static int run_collector_with_signal(int sig_to_send) {
    int out_p[2], err_p[2];
    CHECK(pipe(out_p) == 0);
    CHECK(pipe(err_p) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(out_p[0]);
        close(err_p[0]);
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[1]);
        close(err_p[1]);
        int rc = run_project(4, 1, 2, 100000, 0, 123, 20000);
        _exit(rc);
    }

    close(out_p[1]);
    close(err_p[1]);

    CaptureReader out_cr = {.fd = out_p[0], .cap = 4096, .buf = calloc(1, 4096)};
    CHECK(out_cr.buf != NULL);
    pthread_t out_tid;
    CHECK(pthread_create(&out_tid, NULL, capture_thread, &out_cr) == 0);

    /* Wait for READY on stderr */
    char err_buf[256] = {0};
    size_t err_len = 0;
    int got_ready = 0;
    while (err_len + 1 < sizeof err_buf) {
        ssize_t n = read(err_p[0], err_buf + err_len, sizeof err_buf - 1 - err_len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        err_len += (size_t)n;
        err_buf[err_len] = '\0';
        if (strstr(err_buf, "READY\n") != NULL) {
            got_ready = 1;
            break;
        }
    }
    CHECK(got_ready == 1);

    sleep_us(250000);
    CHECK(kill(pid, sig_to_send) == 0);

    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    CHECK(w == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    pthread_join(out_tid, NULL);
    close(out_p[0]);
    close(err_p[0]);

    char *summary = strstr(out_cr.buf, "SUMMARY ");
    CHECK(summary != NULL);
    unsigned long long accepted = 0, processed = 0;
    size_t peak = 9999;
    int interrupted = -1, failed = -1;
    double seconds = 0.0, cpu_seconds = 0.0;
    long rss_kb = -1;
    int parsed = sscanf(summary,
                        "SUMMARY accepted=%llu processed=%llu peak=%zu interrupted=%d failed=%d seconds=%lf cpu_seconds=%lf rss_kb=%ld",
                        &accepted, &processed, &peak, &interrupted, &failed, &seconds, &cpu_seconds, &rss_kb);
    CHECK(parsed == 8);
    CHECK(accepted > 0);
    CHECK(accepted == processed);
    CHECK(peak <= 2);
    CHECK(interrupted == 1);
    CHECK(failed == 0);
    CHECK(seconds > 0.0);
    CHECK(rss_kb >= 0);

    free(out_cr.buf);
    return 0;
}

static int test_run_project_zero_and_signals(void) {
    /* Zero records per server should succeed cleanly */
    int out_p[2], err_p[2];
    CHECK(pipe(out_p) == 0);
    CHECK(pipe(err_p) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(out_p[0]);
        close(err_p[0]);
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[1]);
        close(err_p[1]);
        int rc = run_project(3, 2, 8, 0, 0, 123, 0);
        _exit(rc);
    }
    close(out_p[1]);
    close(err_p[1]);
    CaptureReader out_cr = {.fd = out_p[0], .cap = 4096, .buf = calloc(1, 4096)};
    CaptureReader err_cr = {.fd = err_p[0], .cap = 1024, .buf = calloc(1, 1024)};
    CHECK(out_cr.buf != NULL && err_cr.buf != NULL);
    pthread_t t1, t2;
    CHECK(pthread_create(&t1, NULL, capture_thread, &out_cr) == 0);
    CHECK(pthread_create(&t2, NULL, capture_thread, &err_cr) == 0);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    close(out_p[0]);
    close(err_p[0]);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(strstr(err_cr.buf, "READY\n") != NULL);
    CHECK(strstr(out_cr.buf, "SUMMARY accepted=0 processed=0 peak=0 interrupted=0 failed=0") != NULL);
    free(out_cr.buf);
    free(err_cr.buf);

    /* Graceful SIGTERM and SIGINT under heavy load */
    CHECK(run_collector_with_signal(SIGTERM) == 0);
    CHECK(run_collector_with_signal(SIGINT) == 0);

    return 0;
}

typedef struct {
    int64_t now;
} FakeClock;

static int64_t fake_clock(void *arg) {
    return ((FakeClock *)arg)->now;
}

static int test_engine_with_audit_pipe(void) {
    Audit a;
    int rfd = -1;
    pthread_t rtid;
    CaptureReader cr;
    CHECK(start_audit_captured(&a, &rfd, &rtid, &cr) == 0);

    FakeClock fc = {.now = 100 * NS};
    Engine e;
    CHECK(engine_init(&e, fake_clock, &fc) == 0);
    e.audit = &a;

    Record err = {.server = 4};
    snprintf(err.timestamp, sizeof err.timestamp, "2026-10-01T00:00:00Z");
    snprintf(err.service, sizeof err.service, "db");
    snprintf(err.severity, sizeof err.severity, "ERROR");
    snprintf(err.message, sizeof err.message, "disk fail");

    for (int i = 0; i < 6; i++) {
        fc.now = (100 + i) * NS;
        engine_process(&e, &err);
    }

    Record login = {.server = 4};
    snprintf(login.timestamp, sizeof login.timestamp, "2026-10-01T00:00:00Z");
    snprintf(login.service, sizeof login.service, "auth");
    snprintf(login.severity, sizeof login.severity, "WARN");
    snprintf(login.message, sizeof login.message, "Login failed");

    for (int i = 0; i < 3; i++) {
        fc.now = (110 + i) * NS;
        engine_process(&e, &login);
    }

    CHECK(audit_finish(&a) == 0);
    stop_capture(rfd, rtid, &cr);

    const char *expected =
        "ALERT server=4 rule=ERROR time_ns=104000000000\n"
        "ALERT server=4 rule=LOGIN time_ns=112000000000\n";
    CHECK(strcmp(cr.buf, expected) == 0);
    CHECK(e.server[3].rules[0].alerts == 1);
    CHECK(e.server[3].rules[0].suppressed == 1);
    CHECK(e.server[3].rules[1].alerts == 1);

    free(cr.buf);
    engine_destroy(&e);
    return 0;
}

int main(void) {
    if (test_audit_concurrent_sends()) return 1;
    if (test_audit_fragmented_and_invalid()) return 1;
    if (test_audit_epipe_and_signal_resilience()) return 1;
    if (test_children_lifecycle()) return 1;
    if (test_engine_with_audit_pipe()) return 1;
    if (test_run_project_zero_and_signals()) return 1;
    puts("All Part 2 unit and integration tests passed.");
    return 0;
}
