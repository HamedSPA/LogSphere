#define _POSIX_C_SOURCE 200809L
#include "lab.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Implement all marked TODO regions. Provided functions and signatures are fixed. */
int queue_init(Queue *q,size_t capacity){
/* STUDENT_BEGIN queue_init */
    if (!q || capacity == 0) {
        return -1;
    }
    memset(q, 0, sizeof *q);
    q->capacity = capacity;
    q->items[0] = calloc(capacity, sizeof(Record));
    q->items[1] = calloc(capacity, sizeof(Record));
    if (!q->items[0] || !q->items[1]) {
        free(q->items[0]);
        free(q->items[1]);
        q->items[0] = NULL;
        q->items[1] = NULL;
        return -1;
    }
    if (pthread_mutex_init(&q->lock, NULL) != 0) {
        free(q->items[0]);
        free(q->items[1]);
        q->items[0] = NULL;
        q->items[1] = NULL;
        return -1;
    }
    if (pthread_cond_init(&q->not_empty, NULL) != 0) {
        pthread_mutex_destroy(&q->lock);
        free(q->items[0]);
        free(q->items[1]);
        q->items[0] = NULL;
        q->items[1] = NULL;
        return -1;
    }
    if (pthread_cond_init(&q->not_full, NULL) != 0) {
        pthread_cond_destroy(&q->not_empty);
        pthread_mutex_destroy(&q->lock);
        free(q->items[0]);
        free(q->items[1]);
        q->items[0] = NULL;
        q->items[1] = NULL;
        return -1;
    }
    return 0;
/* STUDENT_END queue_init */
}
int queue_push(Queue *q,const Record *r){
/* STUDENT_BEGIN queue_push */
    if (!q || !r) {
        return 0;
    }
    pthread_mutex_lock(&q->lock);
    while (!q->closed && q->count == q->capacity) {
        pthread_cond_wait(&q->not_full, &q->lock);
    }
    if (q->closed) {
        pthread_mutex_unlock(&q->lock);
        return 0;
    }
    int lane = (strcmp(r->severity, "ERROR") == 0 || strcmp(r->severity, "WARN") == 0) ? 1 : 0;
    size_t tail = (q->head[lane] + q->lane_count[lane]) % q->capacity;
    q->items[lane][tail] = *r;
    q->lane_count[lane]++;
    q->count++;
    q->accepted++;
    if (q->count > q->peak) {
        q->peak = q->count;
    }
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->lock);
    return 1;
/* STUDENT_END queue_push */
}
int queue_pop(Queue *q,Record *r){
/* STUDENT_BEGIN queue_pop */
    if (!q || !r) {
        return 0;
    }
    pthread_mutex_lock(&q->lock);
    while (!q->closed && q->count == 0) {
        pthread_cond_wait(&q->not_empty, &q->lock);
    }
    if (q->count == 0) {
        pthread_mutex_unlock(&q->lock);
        return 0;
    }
    int lane;
    if (q->lane_count[1] > 0 && q->lane_count[0] > 0) {
        if (q->high_streak < HIGH_BURST) {
            lane = 1;
            q->high_streak++;
        } else {
            lane = 0;
            q->high_streak = 0;
        }
    } else if (q->lane_count[1] > 0) {
        lane = 1;
        q->high_streak = 0;
    } else {
        lane = 0;
        q->high_streak = 0;
    }
    *r = q->items[lane][q->head[lane]];
    q->head[lane] = (q->head[lane] + 1) % q->capacity;
    q->lane_count[lane]--;
    q->count--;
    pthread_cond_signal(&q->not_full);
    pthread_mutex_unlock(&q->lock);
    return 1;
/* STUDENT_END queue_pop */
}
void queue_close(Queue *q){
/* STUDENT_BEGIN queue_close */
    if (!q) {
        return;
    }
    pthread_mutex_lock(&q->lock);
    q->closed = 1;
    pthread_cond_broadcast(&q->not_empty);
    pthread_cond_broadcast(&q->not_full);
    pthread_mutex_unlock(&q->lock);
/* STUDENT_END queue_close */
}
void queue_destroy(Queue *q){
/* STUDENT_BEGIN queue_destroy */
    if (!q) {
        return;
    }
    free(q->items[0]);
    free(q->items[1]);
    q->items[0] = NULL;
    q->items[1] = NULL;
    pthread_cond_destroy(&q->not_full);
    pthread_cond_destroy(&q->not_empty);
    pthread_mutex_destroy(&q->lock);
/* STUDENT_END queue_destroy */
}
int engine_init(Engine *e,Clock clock,void *arg){
/* STUDENT_BEGIN engine_init */
    if (!e) {
        return -1;
    }
    memset(e, 0, sizeof *e);
    e->clock = (clock != NULL) ? clock : monotonic_ns;
    e->clock_arg = arg;
    e->audit = NULL;
    for (int i = 0; i < MAX_SERVERS; i++) {
        if (pthread_mutex_init(&e->lock[i], NULL) != 0) {
            for (int j = 0; j < i; j++) {
                pthread_mutex_destroy(&e->lock[j]);
            }
            return -1;
        }
    }
    return 0;
/* STUDENT_END engine_init */
}
/* Caller holds the corresponding server lock. */
static int rule_update(Rule *r,unsigned k,int64_t t){
/* STUDENT_BEGIN rule_update */
    if (!r || k == 0 || k > 5) {
        return 0;
    }
    unsigned keep = 0;
    for (unsigned i = 0; i < r->count; i++) {
        if (t - r->recent[i] < 10 * NS) {
            r->recent[keep++] = r->recent[i];
        }
    }
    if (keep == k) {
        for (unsigned i = 1; i < keep; i++) {
            r->recent[i - 1] = r->recent[i];
        }
        keep = k - 1;
    }
    r->recent[keep++] = t;
    r->count = keep;
    if (r->count < k) {
        return 0;
    }
    if (!r->has_alert || (t - r->last_alert >= 60 * NS)) {
        r->has_alert = 1;
        r->last_alert = t;
        r->alerts++;
        return 1;
    }
    r->suppressed++;
    return 0;
/* STUDENT_END rule_update */
}
void engine_process(Engine *e,const Record *r){
/* STUDENT_BEGIN engine_process */
    if (!e || !r || r->server < 1 || r->server > MAX_SERVERS) {
        return;
    }
    int idx = r->server - 1;
    int is_error = (strcmp(r->severity, "ERROR") == 0);
    int is_warn = (strcmp(r->severity, "WARN") == 0);
    int is_login_fail = (is_warn &&
                         strcmp(r->service, "auth") == 0 &&
                         strcmp(r->message, "Login failed") == 0);

    int fire_alert = 0;
    Alert alert = {0};

    pthread_mutex_lock(&e->lock[idx]);
    e->server[idx].total++;
    if (is_error) {
        e->server[idx].errors++;
        int64_t t = e->clock(e->clock_arg);
        if (rule_update(&e->server[idx].rules[0], 5, t)) {
            fire_alert = 1;
            alert.server = r->server;
            alert.rule = 0;
            alert.time_ns = t;
        }
    } else if (is_warn) {
        e->server[idx].warns++;
        if (is_login_fail) {
            int64_t t = e->clock(e->clock_arg);
            if (rule_update(&e->server[idx].rules[1], 3, t)) {
                fire_alert = 1;
                alert.server = r->server;
                alert.rule = 1;
                alert.time_ns = t;
            }
        }
    }
    Audit *audit = e->audit;
    pthread_mutex_unlock(&e->lock[idx]);

    if (fire_alert) {
        if (audit != NULL) {
            (void)audit_send(audit, &alert);
        } else {
            printf("ALERT server=%d rule=%s time_ns=%lld\n",
                   alert.server,
                   alert.rule == 0 ? "ERROR" : "LOGIN",
                   (long long)alert.time_ns);
            fflush(stdout);
        }
    }
/* STUDENT_END engine_process */
}
void engine_destroy(Engine *e){
/* STUDENT_BEGIN engine_destroy */
    if (!e) {
        return;
    }
    for (int i = 0; i < MAX_SERVERS; i++) {
        pthread_mutex_destroy(&e->lock[i]);
    }
/* STUDENT_END engine_destroy */
}
/* Fixed-size events are small enough for an atomic blocking pipe write.
 * The reader must still tolerate arbitrary short reads and EINTR. */
_Static_assert(sizeof(Alert) <= PIPE_BUF, "Alert must fit in PIPE_BUF");
static int audit_read_loop(int fd) {
/* STUDENT_BEGIN audit_read_loop */
    if (fd < 0) {
        return 1;
    }
    uint8_t buf[sizeof(Alert)];
    size_t have = 0;
    for (;;) {
        ssize_t n = read(fd, buf + have, sizeof(Alert) - have);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 1;
        }
        if (n == 0) {
            return (have != 0) ? 1 : 0;
        }
        have += (size_t)n;
        if (have == sizeof(Alert)) {
            Alert ev;
            memcpy(&ev, buf, sizeof ev);
            have = 0;
            if (ev.server < 1 || ev.server > MAX_SERVERS ||
                (ev.rule != 0 && ev.rule != 1) || ev.time_ns < 0) {
                return 1;
            }
            if (printf("ALERT server=%d rule=%s time_ns=%lld\n",
                       ev.server,
                       ev.rule == 0 ? "ERROR" : "LOGIN",
                       (long long)ev.time_ns) < 0 ||
                fflush(stdout) == EOF) {
                return 1;
            }
        }
    }
/* STUDENT_END audit_read_loop */
}
int audit_start(Audit *a) {
/* STUDENT_BEGIN audit_start */
    if (!a) {
        return -1;
    }
    a->fd = -1;
    a->pid = -1;
    atomic_init(&a->failed, 0);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGPIPE, &sa, NULL) < 0) {
        return -1;
    }

    int pfd[2];
    if (pipe(pfd) < 0) {
        return -1;
    }
    if (fcntl(pfd[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(pfd[1], F_SETFD, FD_CLOEXEC) < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    fflush(stdout);
    fflush(stderr);

    sigset_t block, old_mask;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &block, &old_mask) != 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[1]);
        int rc = audit_read_loop(pfd[0]);
        close(pfd[0]);
        fflush(stdout);
        fflush(stderr);
        _exit(rc ? 1 : 0);
    }

    pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
    close(pfd[0]);
    a->fd = pfd[1];
    a->pid = pid;
    atomic_store(&a->failed, 0);
    return 0;
/* STUDENT_END audit_start */
}
int audit_send(Audit *a, const Alert *event) {
/* STUDENT_BEGIN audit_send */
    if (!a || !event || a->fd < 0) {
        if (a) {
            atomic_store(&a->failed, 1);
        }
        return -1;
    }
    for (;;) {
        ssize_t n = write(a->fd, event, sizeof *event);
        if (n == (ssize_t)sizeof *event) {
            return 0;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        atomic_store(&a->failed, 1);
        return -1;
    }
/* STUDENT_END audit_send */
}
int audit_finish(Audit *a) {
/* STUDENT_BEGIN audit_finish */
    if (!a) {
        return -1;
    }
    int failed = atomic_load(&a->failed) != 0;
    if (a->fd >= 0) {
        if (close(a->fd) < 0 && errno != EINTR) {
            failed = 1;
        }
        a->fd = -1;
    }
    if (a->pid > 0) {
        int status = 0;
        pid_t w;
        do {
            w = waitpid(a->pid, &status, 0);
        } while (w < 0 && errno == EINTR);
        a->pid = -1;
        if (w < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            failed = 1;
        }
    }
    if (failed) {
        atomic_store(&a->failed, 1);
        return -1;
    }
    return 0;
/* STUDENT_END audit_finish */
}
void *worker(void *p){
/* STUDENT_BEGIN worker */
    WorkerArgs *wa = p;
    if (!wa || !wa->queue || !wa->engine) {
        return NULL;
    }
    Record r;
    while (queue_pop(wa->queue, &r)) {
        if (wa->delay_us > 0) {
            sleep_us(wa->delay_us);
        }
        engine_process(wa->engine, &r);
    }
    return NULL;
/* STUDENT_END worker */
}
int children_spawn(Children *c,int n,int port,int records,unsigned delay,unsigned seed){
/* STUDENT_BEGIN children_spawn */
    if (!c || n < 1 || n > MAX_SERVERS || port < 1 || port > 65535 || records < 0) {
        return -1;
    }
    memset(c, 0, sizeof *c);
    for (int i = 0; i < MAX_SERVERS; i++) {
        c->pid[i] = -1;
    }
    c->n = n;
    c->failed = 0;

    char port_str[16], rec_str[32], delay_str[32], seed_str[32];
    snprintf(port_str, sizeof port_str, "%d", port);
    snprintf(rec_str, sizeof rec_str, "%d", records);
    snprintf(delay_str, sizeof delay_str, "%u", delay);
    snprintf(seed_str, sizeof seed_str, "%u", seed);

    fflush(stdout);
    fflush(stderr);

    for (int i = 0; i < n; i++) {
        char id_str[16];
        snprintf(id_str, sizeof id_str, "%d", i + 1);
        pid_t pid = fork();
        if (pid < 0) {
            c->n = i;
            children_stop(c);
            children_join(c);
            c->failed = 1;
            return -1;
        }
        if (pid == 0) {
            struct sigaction sa;
            memset(&sa, 0, sizeof sa);
            sa.sa_handler = SIG_DFL;
            sigemptyset(&sa.sa_mask);
            sigaction(SIGINT, &sa, NULL);
            sigaction(SIGTERM, &sa, NULL);
            sigaction(SIGPIPE, &sa, NULL);

            sigset_t empty;
            sigemptyset(&empty);
            sigprocmask(SIG_SETMASK, &empty, NULL);

            char *argv[] = {"./bin/loggen", port_str, id_str, rec_str, delay_str, seed_str, NULL};
            execv("./bin/loggen", argv);
            _exit(127);
        }
        c->pid[i] = pid;
    }
    return 0;
/* STUDENT_END children_spawn */
}
void children_poll(Children *c){
/* STUDENT_BEGIN children_poll */
    if (!c) {
        return;
    }
    int n = c->n;
    if (n < 0) n = 0;
    if (n > MAX_SERVERS) n = MAX_SERVERS;
    for (int i = 0; i < n; i++) {
        if (c->pid[i] <= 0) {
            continue;
        }
        int status = 0;
        pid_t w;
        do {
            w = waitpid(c->pid[i], &status, WNOHANG);
        } while (w < 0 && errno == EINTR);
        if (w == c->pid[i]) {
            c->pid[i] = -1;
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                c->failed = 1;
            }
        } else if (w < 0) {
            c->pid[i] = -1;
            c->failed = 1;
        }
    }
/* STUDENT_END children_poll */
}
void children_stop(Children *c){
/* STUDENT_BEGIN children_stop */
    if (!c) {
        return;
    }
    int n = c->n;
    if (n < 0) n = 0;
    if (n > MAX_SERVERS) n = MAX_SERVERS;
    for (int i = 0; i < n; i++) {
        if (c->pid[i] > 0) {
            if (kill(c->pid[i], SIGTERM) < 0 && errno != ESRCH) {
                c->failed = 1;
            }
        }
    }
/* STUDENT_END children_stop */
}
void children_join(Children *c){
/* STUDENT_BEGIN children_join */
    if (!c) {
        return;
    }
    int n = c->n;
    if (n < 0) n = 0;
    if (n > MAX_SERVERS) n = MAX_SERVERS;
    for (int i = 0; i < n; i++) {
        if (c->pid[i] <= 0) {
            continue;
        }
        int status = 0;
        pid_t w;
        do {
            w = waitpid(c->pid[i], &status, 0);
        } while (w < 0 && errno == EINTR);
        c->pid[i] = -1;
        if (w < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            c->failed = 1;
        }
    }
/* STUDENT_END children_join */
}
/* Provided callback adapter; queue_push copies the temporary input record. */
static int on_record(void *p,const Record *r){return queue_push(p,r);}
int run_project(int n,int workers,size_t capacity,int records,unsigned delay,unsigned seed,unsigned work_us){
/* STUDENT_BEGIN run_project */
    if (n < 1 || n > MAX_SERVERS || workers < 1 || capacity == 0 || records < 0) {
        return 1;
    }

    Queue queue;
    Engine engine;
    Audit audit = {.fd = -1, .pid = -1, .failed = 0};
    Children children;
    memset(&children, 0, sizeof children);
    for (int i = 0; i < MAX_SERVERS; i++) {
        children.pid[i] = -1;
    }
    Input *in = NULL;
    pthread_t *tids = NULL;
    int queue_ok = 0, engine_ok = 0, audit_ok = 0;
    int children_ok = 0, input_started = 0;
    int workers_started = 0;
    int interrupted = 0, failed = 0;
    int started_loop = 0;
    int sigmask_saved = 0, sigpipe_saved = 0;
    sigset_t sigset, old_sigset;
    struct sigaction sigpipe_act, old_sigpipe;
    struct rusage ru_start;
    memset(&ru_start, 0, sizeof ru_start);
    int64_t start_ns = 0;

    sigemptyset(&sigset);
    sigaddset(&sigset, SIGINT);
    sigaddset(&sigset, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &sigset, &old_sigset) != 0) {
        return 1;
    }
    sigmask_saved = 1;

    memset(&sigpipe_act, 0, sizeof sigpipe_act);
    sigpipe_act.sa_handler = SIG_IGN;
    sigemptyset(&sigpipe_act.sa_mask);
    if (sigaction(SIGPIPE, &sigpipe_act, &old_sigpipe) != 0) {
        failed = 1;
        goto cleanup;
    }
    sigpipe_saved = 1;

    if (queue_init(&queue, capacity) != 0) {
        failed = 1;
        goto cleanup;
    }
    queue_ok = 1;

    if (engine_init(&engine, NULL, NULL) != 0) {
        failed = 1;
        goto cleanup;
    }
    engine_ok = 1;

    if (audit_start(&audit) != 0) {
        failed = 1;
        goto cleanup;
    }
    audit_ok = 1;
    engine.audit = &audit;

    int port = 0;
    in = input_open(n, &port);
    if (!in) {
        failed = 1;
        goto cleanup;
    }

    tids = calloc((size_t)workers, sizeof *tids);
    if (!tids) {
        failed = 1;
        goto cleanup;
    }

    getrusage(RUSAGE_SELF, &ru_start);
    start_ns = monotonic_ns(NULL);

    if (children_spawn(&children, n, port, records, delay, seed) != 0) {
        failed = 1;
        goto cleanup;
    }
    children_ok = 1;

    WorkerArgs wa = { .queue = &queue, .engine = &engine, .delay_us = work_us };
    for (int i = 0; i < workers; i++) {
        if (pthread_create(&tids[i], NULL, worker, &wa) != 0) {
            failed = 1;
            goto cleanup;
        }
        workers_started++;
    }

    if (input_start(in, on_record, &queue) != 0) {
        failed = 1;
        goto cleanup;
    }
    input_started = 1;

    fprintf(stderr, "READY\n");
    fflush(stderr);
    started_loop = 1;

    for (;;) {
        struct timespec zero = {0, 0};
        int sig = sigtimedwait(&sigset, NULL, &zero);
        if (sig == SIGINT || sig == SIGTERM) {
            interrupted = 1;
            break;
        }
        if (sig < 0 && errno != EAGAIN && errno != EINTR) {
            failed = 1;
            break;
        }

        children_poll(&children);
        if (input_failed(in) || children.failed || atomic_load(&audit.failed) != 0) {
            failed = 1;
            break;
        }
        if (input_done(in)) {
            break;
        }

        struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000L };
        sig = sigtimedwait(&sigset, NULL, &ts);
        if (sig == SIGINT || sig == SIGTERM) {
            interrupted = 1;
            break;
        }
        if (sig < 0 && errno != EAGAIN && errno != EINTR) {
            failed = 1;
            break;
        }
    }

cleanup:
    if (in && (interrupted || failed || !input_started)) {
        stop_input(in);
    }
    if (children_ok && (interrupted || failed)) {
        children_stop(&children);
    }
    if (in && input_started) {
        join_input(in);
        if (input_failed(in)) {
            failed = 1;
        }
    }
    if (queue_ok) {
        queue_close(&queue);
    }
    for (int i = 0; i < workers_started; i++) {
        pthread_join(tids[i], NULL);
    }
    if (children_ok) {
        children_join(&children);
        if (!interrupted && children.failed) {
            failed = 1;
        }
    }
    if (audit_ok) {
        if (audit_finish(&audit) != 0) {
            failed = 1;
        }
    }
    if (started_loop) {
        int64_t end_ns = monotonic_ns(NULL);
        struct rusage ru_end;
        memset(&ru_end, 0, sizeof ru_end);
        getrusage(RUSAGE_SELF, &ru_end);
        double seconds = (double)(end_ns - start_ns) / (double)NS;
        if (seconds <= 0.0) {
            seconds = 1e-9;
        }
        double cpu_start = (double)ru_start.ru_utime.tv_sec +
                           (double)ru_start.ru_utime.tv_usec / 1e6 +
                           (double)ru_start.ru_stime.tv_sec +
                           (double)ru_start.ru_stime.tv_usec / 1e6;
        double cpu_end = (double)ru_end.ru_utime.tv_sec +
                         (double)ru_end.ru_utime.tv_usec / 1e6 +
                         (double)ru_end.ru_stime.tv_sec +
                         (double)ru_end.ru_stime.tv_usec / 1e6;
        double cpu_seconds = cpu_end - cpu_start;
        if (cpu_seconds < 0.0) {
            cpu_seconds = 0.0;
        }
        long rss_kb = ru_end.ru_maxrss;
        print_summary(&queue, &engine, interrupted, failed, seconds, cpu_seconds, rss_kb);
    }
    if (in) {
        input_free(in);
    }
    free(tids);
    if (engine_ok) {
        engine_destroy(&engine);
    }
    if (queue_ok) {
        queue_destroy(&queue);
    }
    if (sigpipe_saved) {
        sigaction(SIGPIPE, &old_sigpipe, NULL);
    }
    if (sigmask_saved) {
        pthread_sigmask(SIG_SETMASK, &old_sigset, NULL);
    }
    return failed ? 1 : 0;
/* STUDENT_END run_project */
}
