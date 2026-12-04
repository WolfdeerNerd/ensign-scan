/*
 * probe.c -- EXPERIMENT for Ensign's engine host, Phase 0. Not part of Ensign.
 *
 * Measures how libclamav behaves when a program loads it itself, before any
 * engine host is designed around those answers. It only reads: the signature
 * folders and the files it is given. It writes nothing but its own output.
 *
 * Every engine it builds is set up the way Ensign runs clamscan: the clean
 * cache off, every limit lifted or raised to Ensign's values, all-match on,
 * limit alerts on, every parser on.
 *
 * Modes (DB is one or more signature folders or files, joined by ':'):
 *
 *   probe mem    DB WORKERS TOTAL EVERY LIST   E1, E2: memory of workers
 *                forked after the engine is compiled. Each worker scans the
 *                files in LIST over and over until it has done TOTAL scans,
 *                and reports its memory every EVERY scans.
 *   probe fork   DB COUNT                      E3: what one fork() costs,
 *                with and without a compiled engine in memory.
 *   probe layers DB LIST [--debug]             E4, E5, E6, E8: one line of
 *                JSON per file: verdict, bytes scanned, size, every layer
 *                ClamAV opened (from the 1.5 scan callbacks) and whether each
 *                one finished. With --debug, ClamAV's debug log goes to
 *                stderr, with a marker line before and after each file.
 *   probe pool   DB WORKERS LIST prefork|perfile   E9: wall time to scan
 *                LIST with WORKERS processes at once, either long-lived
 *                (prefork) or a fresh process per file (perfile).
 *
 * Options for every mode, before the mode name:
 *   --limit NAME=VALUE   override one engine limit (for the canary test)
 *
 * LIST is a file with one path per line. Paths are only opened, never shown:
 * output names a file by its line number in LIST.
 */
#define _GNU_SOURCE
#include <clamav.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Ensign's clamscan limits (ensign_scan/clamd.py, CLAMSCAN_LIMITS). */
struct limit {
    const char *name;
    enum cl_engine_field field;
    long long value;
};
static struct limit limits[] = {
    {"max-filesize", CL_ENGINE_MAX_FILESIZE, 0},
    {"max-scansize", CL_ENGINE_MAX_SCANSIZE, 0},
    {"max-files", CL_ENGINE_MAX_FILES, 0},
    {"max-recursion", CL_ENGINE_MAX_RECURSION, 100},
    {"max-embeddedpe", CL_ENGINE_MAX_EMBEDDEDPE, 0},
    {"max-htmlnormalize", CL_ENGINE_MAX_HTMLNORMALIZE, 0},
    {"max-htmlnotags", CL_ENGINE_MAX_HTMLNOTAGS, 0},
    {"max-scriptnormalize", CL_ENGINE_MAX_SCRIPTNORMALIZE, 0},
    {"max-ziptypercg", CL_ENGINE_MAX_ZIPTYPERCG, 0},
    {"pcre-max-filesize", CL_ENGINE_PCRE_MAX_FILESIZE, 0},
    {"max-partitions", CL_ENGINE_MAX_PARTITIONS, 2147483647LL},
    {"max-iconspe", CL_ENGINE_MAX_ICONSPE, 2147483647LL},
    {"max-rechwp3", CL_ENGINE_MAX_RECHWP3, 256},
    {"pcre-match-limit", CL_ENGINE_PCRE_MATCH_LIMIT, 100000000LL},
    {"pcre-recmatch-limit", CL_ENGINE_PCRE_RECMATCH_LIMIT, 1000000LL},
    {"max-scantime", CL_ENGINE_MAX_SCANTIME, 0},
};
#define NLIMITS (sizeof limits / sizeof *limits)

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void die(const char *what)
{
    fprintf(stderr, "probe: %s\n", what);
    exit(2);
}

/* ---------------------------------------------------------------- engine */

static struct cl_engine *load(const char *dbs, unsigned *sigs_out, double *secs_out)
{
    double t0 = now();
    unsigned sigs = 0;
    struct cl_engine *e = cl_engine_new();
    if (!e) die("cl_engine_new failed");
    cl_engine_set_num(e, CL_ENGINE_DISABLE_CACHE, 1);
    for (size_t i = 0; i < NLIMITS; i++)
        if (cl_engine_set_num(e, limits[i].field, limits[i].value) != CL_SUCCESS) {
            fprintf(stderr, "probe: couldn't set %s\n", limits[i].name);
            exit(2);
        }
    char *copy = strdup(dbs), *save = NULL;
    for (char *db = strtok_r(copy, ":", &save); db; db = strtok_r(NULL, ":", &save)) {
        cl_error_t ret = cl_load(db, e, &sigs, CL_DB_STDOPT);
        if (ret != CL_SUCCESS) {
            fprintf(stderr, "probe: cl_load failed: %s\n", cl_strerror(ret));
            exit(2);
        }
    }
    free(copy);
    cl_error_t ret = cl_engine_compile(e);
    if (ret != CL_SUCCESS) {
        fprintf(stderr, "probe: cl_engine_compile failed: %s\n", cl_strerror(ret));
        exit(2);
    }
    /* Read every limit back: an engine that didn't take a value is a failed run. */
    for (size_t i = 0; i < NLIMITS; i++) {
        int err = 0;
        long long got = cl_engine_get_num(e, limits[i].field, &err);
        if (err || got != limits[i].value) {
            fprintf(stderr, "probe: %s reads back as %lld, not %lld\n", limits[i].name, got,
                    limits[i].value);
            exit(2);
        }
    }
    if (sigs_out) *sigs_out = sigs;
    if (secs_out) *secs_out = now() - t0;
    return e;
}

static struct cl_scan_options options(void)
{
    struct cl_scan_options o;
    memset(&o, 0, sizeof o);
    o.general   = CL_SCAN_GENERAL_ALLMATCHES | CL_SCAN_GENERAL_HEURISTICS;
    o.parse     = ~0u;
    o.heuristic = CL_SCAN_HEURISTIC_EXCEEDS_MAX;
    return o;
}

static char **read_list(const char *path, size_t *n_out)
{
    FILE *f = fopen(path, "r");
    if (!f) die("can't open the list");
    size_t n = 0, cap = 64;
    char **paths = malloc(cap * sizeof *paths);
    char *line = NULL;
    size_t len = 0;
    ssize_t got;
    while ((got = getline(&line, &len, f)) > 0) {
        if (line[got - 1] == '\n') line[--got] = '\0';
        if (!got) continue;
        if (n == cap) paths = realloc(paths, (cap *= 2) * sizeof *paths);
        paths[n++] = strdup(line);
    }
    free(line);
    fclose(f);
    *n_out = n;
    return paths;
}

static void rollup(const char *who, long scans)
{
    char line[256];
    long rss = -1, pss = -1, priv = -1, shared = -1;
    FILE *f = fopen("/proc/self/smaps_rollup", "r");
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        long kb;
        if (sscanf(line, "Rss: %ld", &kb) == 1) rss = kb;
        else if (sscanf(line, "Pss: %ld", &kb) == 1) pss = kb;
        else if (sscanf(line, "Private_Dirty: %ld", &kb) == 1) priv = kb;
        else if (sscanf(line, "Shared_Dirty: %ld", &kb) == 1) shared = kb;
    }
    fclose(f);
    printf("{\"who\":\"%s\",\"scans\":%ld,\"rss_mib\":%.1f,\"pss_mib\":%.1f,"
           "\"private_dirty_mib\":%.1f,\"shared_dirty_mib\":%.1f}\n",
           who, scans, rss / 1024.0, pss / 1024.0, priv / 1024.0, shared / 1024.0);
    fflush(stdout);
}

static cl_error_t scan_one(struct cl_engine *e, const char *path, cl_verdict_t *v, const char **alert,
                           uint64_t *scanned, void *ctx)
{
    struct cl_scan_options o = options();
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return CL_EOPEN;
    cl_error_t ret = cl_scandesc_ex(fd, NULL, v, alert, scanned, e, &o, ctx, NULL, NULL, NULL, NULL, NULL);
    close(fd);
    return ret;
}

/* ---------------------------------------------------------------- mem (E1, E2) */

static int mode_mem(const char *db, int workers, long total, long every, const char *list)
{
    size_t n;
    char **paths = read_list(list, &n);
    if (!n) die("empty list");
    unsigned sigs;
    double secs;
    struct cl_engine *e = load(db, &sigs, &secs);
    printf("{\"signatures\":%u,\"load_seconds\":%.2f}\n", sigs, secs);
    rollup("parent", 0);
    for (int w = 0; w < workers; w++) {
        if (fork() == 0) {
            char who[32];
            snprintf(who, sizeof who, "worker%d", w);
            rollup(who, 0);
            for (long s = 1; s <= total; s++) {
                cl_verdict_t v;
                const char *a = NULL;
                uint64_t sc = 0;
                scan_one(e, paths[(s - 1) % n], &v, &a, &sc, NULL);
                if (s % every == 0 || s == total) rollup(who, s);
            }
            _exit(0);
        }
    }
    while (wait(NULL) > 0) {}
    rollup("parent-after", 0);
    return 0;
}

/* ---------------------------------------------------------------- fork (E3) */

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

static void time_forks(const char *label, int count)
{
    double *t = malloc(count * sizeof *t);
    for (int i = 0; i < count; i++) {
        double t0 = now();
        pid_t p = fork();
        if (p == 0) _exit(0);
        waitpid(p, NULL, 0);
        t[i] = (now() - t0) * 1e6;
    }
    qsort(t, count, sizeof *t, cmp_double);
    printf("{\"case\":\"%s\",\"forks\":%d,\"median_us\":%.0f,\"p95_us\":%.0f,\"max_us\":%.0f}\n",
           label, count, t[count / 2], t[(int)(count * 0.95)], t[count - 1]);
    fflush(stdout);
    free(t);
}

static int mode_fork(const char *db, int count)
{
    time_forks("no engine", count);
    unsigned sigs;
    double secs;
    struct cl_engine *e = load(db, &sigs, &secs);
    printf("{\"signatures\":%u,\"load_seconds\":%.2f}\n", sigs, secs);
    rollup("parent", 0);
    time_forks("engine compiled", count);
    cl_engine_free(e);
    return 0;
}

/* ---------------------------------------------------------------- layers (E4-E6, E8) */

#define MAX_LAYERS 4096
struct layer {
    uint64_t id;
    uint64_t parent;      /* UINT64_MAX: none */
    uint32_t level;
    uint32_t attrs;
    char type[40];
    int post;             /* POST_SCAN seen */
};
struct record {
    struct layer layers[MAX_LAYERS];
    int n, dropped;
    char alerts[2048];
    int nalerts;
};

static struct layer *find_layer(struct record *r, uint64_t id)
{
    for (int i = 0; i < r->n; i++)
        if (r->layers[i].id == id) return &r->layers[i];
    return NULL;
}

static cl_error_t on_pre_scan(cl_scan_layer_t *layer, void *context)
{
    struct record *r = context;
    uint64_t id = 0;
    cl_scan_layer_get_object_id(layer, &id);
    if (find_layer(r, id)) return CL_SUCCESS;
    if (r->n == MAX_LAYERS) {
        r->dropped++;
        return CL_SUCCESS;
    }
    struct layer *l = &r->layers[r->n++];
    memset(l, 0, sizeof *l);
    l->id = id;
    l->parent = UINT64_MAX;
    cl_scan_layer_t *parent = NULL;
    if (cl_scan_layer_get_parent_layer(layer, &parent) == CL_SUCCESS && parent)
        cl_scan_layer_get_object_id(parent, &l->parent);
    cl_scan_layer_get_recursion_level(layer, &l->level);
    cl_scan_layer_get_attributes(layer, &l->attrs);
    const char *type = NULL;
    if (cl_scan_layer_get_type(layer, &type) == CL_SUCCESS && type)
        snprintf(l->type, sizeof l->type, "%s", type);
    return CL_SUCCESS;
}

static cl_error_t on_post_scan(cl_scan_layer_t *layer, void *context)
{
    struct record *r = context;
    uint64_t id = 0;
    cl_scan_layer_get_object_id(layer, &id);
    struct layer *l = find_layer(r, id);
    if (l) l->post = 1;
    return CL_SUCCESS;
}

/* CL_VIRUS keeps the alert. CL_SUCCESS here would IGNORE it (clamav.h). */
static cl_error_t on_alert(cl_scan_layer_t *layer, void *context)
{
    struct record *r = context;
    const char *name = NULL;
    cl_scan_layer_get_last_alert(layer, &name);
    if (name) {
        size_t used = strlen(r->alerts);
        snprintf(r->alerts + used, sizeof r->alerts - used, "%s%s", r->nalerts ? "," : "", name);
        r->nalerts++;
    }
    return CL_VIRUS;
}

static void json_string(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        unsigned char c = *s;
        if (c == '"' || c == '\\') printf("\\%c", c);
        else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

static int mode_layers(const char *db, const char *list, int debug)
{
    size_t n;
    char **paths = read_list(list, &n);
    unsigned sigs;
    double secs;
    struct cl_engine *e = load(db, &sigs, &secs);
    cl_engine_set_scan_callback(e, on_pre_scan, CL_SCAN_CALLBACK_PRE_SCAN);
    cl_engine_set_scan_callback(e, on_post_scan, CL_SCAN_CALLBACK_POST_SCAN);
    cl_engine_set_scan_callback(e, on_alert, CL_SCAN_CALLBACK_ALERT);
    if (debug) cl_debug();
    printf("{\"signatures\":%u,\"load_seconds\":%.2f}\n", sigs, secs);
    struct record *r = malloc(sizeof *r);
    for (size_t i = 0; i < n; i++) {
        memset(r, 0, sizeof *r);
        struct stat st;
        long long size = stat(paths[i], &st) == 0 ? (long long)st.st_size : -1;
        fprintf(stderr, "@@ensign-probe begin %zu\n", i + 1);
        fflush(stderr);
        cl_verdict_t v = CL_VERDICT_NOTHING_FOUND;
        const char *alert = NULL;
        uint64_t scanned = 0;
        double t0 = now();
        cl_error_t ret = scan_one(e, paths[i], &v, &alert, &scanned, r);
        double took = now() - t0;
        fflush(stderr);
        fprintf(stderr, "@@ensign-probe end %zu\n", i + 1);
        fflush(stderr);
        int missing_post = 0;
        for (int k = 0; k < r->n; k++) missing_post += !r->layers[k].post;
        printf("{\"file\":%zu,\"size\":%lld,\"ret\":", i + 1, size);
        json_string(cl_strerror(ret));
        printf(",\"verdict\":%d,\"scanned\":%" PRIu64 ",\"seconds\":%.3f,\"alerts\":", (int)v, scanned, took);
        json_string(r->alerts);
        printf(",\"layers_dropped\":%d,\"missing_post\":%d,\"layers\":[", r->dropped, missing_post);
        for (int k = 0; k < r->n; k++) {
            struct layer *l = &r->layers[k];
            printf("%s{\"id\":%" PRIu64 ",\"parent\":%lld,\"level\":%u,\"attrs\":%u,\"post\":%d,\"type\":",
                   k ? "," : "", l->id, l->parent == UINT64_MAX ? -1LL : (long long)l->parent, l->level,
                   l->attrs, l->post);
            json_string(l->type);
            putchar('}');
        }
        printf("]}\n");
        fflush(stdout);
    }
    return 0;
}

/* ---------------------------------------------------------------- pool (E9) */

static int mode_pool(const char *db, int workers, const char *list, const char *how)
{
    size_t n;
    char **paths = read_list(list, &n);
    int perfile = !strcmp(how, "perfile");
    if (!perfile && strcmp(how, "prefork")) die("pool: prefork or perfile");
    unsigned sigs;
    double secs;
    struct cl_engine *e = load(db, &sigs, &secs);
    printf("{\"signatures\":%u,\"load_seconds\":%.2f}\n", sigs, secs);
    fflush(stdout);
    double t0 = now();
    long found = 0, failed = 0;
    if (perfile) {
        /* A fresh process per file, at most `workers` at once. Exit code:
           0 nothing found, 1 found, 2 error. */
        size_t next = 0;
        int running = 0, status;
        while (next < n || running) {
            while (running < workers && next < n) {
                const char *p = paths[next++];
                pid_t pid = fork();
                if (pid == 0) {
                    cl_verdict_t v;
                    const char *a = NULL;
                    uint64_t sc = 0;
                    cl_error_t ret = scan_one(e, p, &v, &a, &sc, NULL);
                    _exit(v != CL_VERDICT_NOTHING_FOUND ? 1 : ret != CL_SUCCESS ? 2 : 0);
                }
                running++;
            }
            if (wait(&status) > 0) {
                running--;
                if (!WIFEXITED(status) || WEXITSTATUS(status) == 2) failed++;
                else if (WEXITSTATUS(status) == 1) found++;
            }
        }
    } else {
        /* Long-lived workers take file numbers from a pipe (4-byte writes are atomic). */
        int jobs[2], results[2];
        if (pipe(jobs) || pipe(results)) die("pipe");
        for (int w = 0; w < workers; w++) {
            if (fork() == 0) {
                close(jobs[1]);
                close(results[0]);
                uint32_t idx;
                while (read(jobs[0], &idx, sizeof idx) == sizeof idx) {
                    cl_verdict_t v;
                    const char *a = NULL;
                    uint64_t sc = 0;
                    cl_error_t ret = scan_one(e, paths[idx], &v, &a, &sc, NULL);
                    char out = v != CL_VERDICT_NOTHING_FOUND ? 1 : ret != CL_SUCCESS ? 2 : 0;
                    if (write(results[1], &out, 1) != 1) _exit(3);
                }
                _exit(0);
            }
        }
        close(jobs[0]);
        close(results[1]);
        for (uint32_t i = 0; i < n; i++)
            if (write(jobs[1], &i, sizeof i) != sizeof i) die("job pipe");
        close(jobs[1]);
        char out;
        size_t got = 0;
        while (read(results[0], &out, 1) == 1) {
            got++;
            if (out == 1) found++;
            else if (out == 2) failed++;
        }
        failed += (long)(n - got);   /* a worker that died took its files with it */
        while (wait(NULL) > 0) {}
    }
    double wall = now() - t0;
    long long bytes = 0;
    for (size_t i = 0; i < n; i++) {
        struct stat st;
        if (stat(paths[i], &st) == 0) bytes += st.st_size;
    }
    printf("{\"how\":\"%s\",\"workers\":%d,\"files\":%zu,\"mib\":%.1f,\"wall_seconds\":%.2f,"
           "\"mib_per_second\":%.2f,\"files_per_second\":%.1f,\"found\":%ld,\"failed\":%ld}\n",
           how, workers, n, bytes / 1048576.0, wall, bytes / 1048576.0 / wall, n / wall, found, failed);
    return 0;
}

/* ---------------------------------------------------------------- main */

int main(int argc, char **argv)
{
    int i = 1;
    while (i + 1 < argc && !strcmp(argv[i], "--limit")) {
        char *eq = strchr(argv[i + 1], '=');
        if (!eq) die("--limit NAME=VALUE");
        *eq = '\0';
        size_t k;
        for (k = 0; k < NLIMITS; k++)
            if (!strcmp(limits[k].name, argv[i + 1])) break;
        if (k == NLIMITS) die("--limit: no such limit");
        limits[k].value = atoll(eq + 1);
        i += 2;
    }
    if (i >= argc) die("usage: see the comment at the top of probe.c");
    if (cl_init(CL_INIT_DEFAULT) != CL_SUCCESS) die("cl_init failed");
    const char *mode = argv[i];
    char **a = argv + i + 1;
    int left = argc - i - 1;
    if (!strcmp(mode, "mem") && left == 5) return mode_mem(a[0], atoi(a[1]), atol(a[2]), atol(a[3]), a[4]);
    if (!strcmp(mode, "fork") && left == 2) return mode_fork(a[0], atoi(a[1]));
    if (!strcmp(mode, "layers") && (left == 2 || left == 3))
        return mode_layers(a[0], a[1], left == 3 && !strcmp(a[2], "--debug"));
    if (!strcmp(mode, "pool") && left == 4) return mode_pool(a[0], atoi(a[1]), a[2], a[3]);
    die("usage: see the comment at the top of probe.c");
    return 2;
}
