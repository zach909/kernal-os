/* kos-boot: the booting binary. The first KOS program that runs after the pre-boot environment.
 *
 * It does one job: check that the core (every file under kos/ and bin/) AND the Python interpreter
 * are exactly what the sealed manifest says, and only then start it. It is a compiled binary, so
 * nothing here can be edited like a script.
 *
 * It links against nothing but the C library: no OpenSSL. SHA-256 is written out below from FIPS
 * 180-4 and is checked against the NIST test vectors and against Python's hashlib on every length
 * from 0 to 1,100 bytes (tests/test_core_boot.py). A hash of public files needs no secret and no
 * constant-time code, which is why writing it here is safe where writing a cipher would not be.
 *
 * No trusted proof (2026-12-15): the core is not let through because it was checked elsewhere (on
 * GitHub or by whoever built the image). After the hashes match, kos-boot runs the proof checker on
 * this device over the core it is about to start, and refuses if it fails (prove_core below).
 *
 * Hardening (2026-12-12): the interpreter is pinned by hash (manifest line "<sha256>  @interpreter")
 * and started with fexecve() on the very descriptor that was hashed, so the program that runs is the
 * program that was checked; every core file, core folder, the root, the manifest and the interpreter
 * must be owned by root or by the user running kos-boot and writable by nobody else.
 *
 *   kos-boot [--root DIR] [--manifest FILE] [--python PATH] [--check] [--no-splash] [--] [ARGS...]
 *
 * On a terminal it draws the boot animation (splash.c) while it checks: write-only, and it changes
 * nothing about what is checked or decided. --check and --no-splash turn it off.
 *
 * Fails closed with ONE message and exit status 1 for every cause (missing or changed file, a file
 * not in the manifest, a link, a bad manifest line), so the refusal does not say which check failed.
 * --check is for the person building the system: it says what it found and starts nothing.
 *
 * Not covered (see the README gaps table): the manifest is only as trustworthy as where it lives
 * (it must sit in the signed pre-boot image); there is a gap between hashing a core file and Python
 * opening it (narrowed, not closed, by the owner and permission checks); the interpreter's standard
 * library and site-packages are not hashed; the folders above the root are not checked.
 */
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <stdint.h>

#include "splash.h"

#define MAX_ENTRIES 4096
#define MAX_REL 255
#define MAX_MANIFEST (1024 * 1024)
#define MAX_DEPTH 16
#define MAX_ENV 256

extern char **environ;

struct entry {
    char hex[65];
    char path[MAX_REL + 1];
};

static struct entry ents[MAX_ENTRIES];
static int nents;
static char interp_hex[65];       /* from the "@interpreter" line; required */
static int check_mode;
static int rootfd = -1;

/* ---- SHA-256, FIPS 180-4 ------------------------------------------------------------------- */

struct sha256 {
    uint32_t h[8];
    uint64_t len;           /* bytes so far */
    unsigned char buf[64];
    size_t used;
};

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(struct sha256 *c, const unsigned char *p)
{
    uint32_t w[64], a, b, d, e, f, g, h, cc, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 |
               (uint32_t)p[4 * i + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g, g = f, f = e, e = d + t1, d = cc, cc = b, b = a, a = t1 + t2;
    }
    c->h[0] += a, c->h[1] += b, c->h[2] += cc, c->h[3] += d;
    c->h[4] += e, c->h[5] += f, c->h[6] += g, c->h[7] += h;
}

static void sha256_init(struct sha256 *c)
{
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->len = 0;
    c->used = 0;
}

static void sha256_update(struct sha256 *c, const unsigned char *p, size_t n)
{
    c->len += n;
    while (n > 0) {
        size_t take = 64 - c->used;
        if (take > n)
            take = n;
        memcpy(c->buf + c->used, p, take);
        c->used += take, p += take, n -= take;
        if (c->used == 64) {
            sha256_block(c, c->buf);
            c->used = 0;
        }
    }
}

static void sha256_final(struct sha256 *c, unsigned char out[32])
{
    uint64_t bits = c->len * 8;
    unsigned char pad = 0x80, zero = 0, lenbe[8];
    int i;
    sha256_update(c, &pad, 1);
    while (c->used != 56)
        sha256_update(c, &zero, 1);
    for (i = 0; i < 8; i++)
        lenbe[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha256_update(c, lenbe, 8);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (unsigned char)(c->h[i] >> 24);
        out[4 * i + 1] = (unsigned char)(c->h[i] >> 16);
        out[4 * i + 2] = (unsigned char)(c->h[i] >> 8);
        out[4 * i + 3] = (unsigned char)c->h[i];
    }
}

/* Owned by root or by us, and writable by nobody else: otherwise someone else could change it. */
static int owner_ok(const struct stat *st)
{
    if (st->st_uid != 0 && st->st_uid != geteuid())
        return 0;
    return (st->st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

static void refuse(const char *detail)
{
    splash_fail();              /* clear the animation first: the refusal stays one message */
    fputs("kos-boot: refusing to start\n", stderr);
    if (check_mode && detail)
        fprintf(stderr, "kos-boot: check: %s\n", detail);
    _exit(1);
}

/* A relative path made only of safe characters, no empty part, no "." or ".." part. */
static int safe_rel(const char *p)
{
    size_t n = strlen(p), i, start = 0;
    if (n == 0 || n > MAX_REL || p[0] == '/')
        return 0;
    for (i = 0; i <= n; i++) {
        if (i < n) {
            char c = p[i];
            int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                     c == '.' || c == '_' || c == '-' || c == '/';
            if (!ok)
                return 0;
        }
        if (i == n || p[i] == '/') {
            size_t len = i - start;
            if (len == 0)
                return 0;
            if ((len == 1 && p[start] == '.') || (len == 2 && p[start] == '.' && p[start + 1] == '.'))
                return 0;
            start = i + 1;
        }
    }
    return 1;
}

/* Open root/rel one part at a time, refusing a link at any step. Returns an fd or -1. */
static int open_nofollow(const char *rel, int want_dir)
{
    char buf[MAX_REL + 1];
    char *part, *next;
    int fd = dup(rootfd);
    if (fd < 0 || strlen(rel) > MAX_REL)
        return -1;
    strcpy(buf, rel);
    for (part = buf; part && *part; part = next) {
        int last, nfd;
        next = strchr(part, '/');
        last = (next == NULL);
        if (next)
            *next++ = '\0';
        nfd = openat(fd, part,
                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC | ((last && !want_dir) ? 0 : O_DIRECTORY));
        close(fd);
        if (nfd < 0)
            return -1;
        fd = nfd;
    }
    return fd;
}

static int hash_fd(int fd, char hex[65])
{
    unsigned char md[32], buf[65536];
    struct sha256 ctx;
    struct stat st;
    ssize_t n;
    int i;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || !owner_ok(&st))
        return -1;
    sha256_init(&ctx);
    while ((n = read(fd, buf, sizeof buf)) > 0)
        sha256_update(&ctx, buf, (size_t)n);
    if (n < 0)
        return -1;
    sha256_final(&ctx, md);
    for (i = 0; i < 32; i++)
        sprintf(hex + 2 * i, "%02x", md[i]);
    return 0;
}

static int is_hex64(const char *s)
{
    int i;
    for (i = 0; i < 64; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return 0;
    return 1;
}

static int find_entry(const char *rel)
{
    int i;
    for (i = 0; i < nents; i++)
        if (strcmp(ents[i].path, rel) == 0)
            return i;
    return -1;
}

/* Every line is exactly: 64 lowercase hex, two spaces, a safe relative path. */
static void load_manifest(const char *path)
{
    static char text[MAX_MANIFEST + 1];
    struct stat st;
    ssize_t got = 0, n;
    char *line, *nl;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        refuse("manifest cannot be opened");
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > MAX_MANIFEST)
        refuse("manifest is not a plain file of a sane size");
    if (!owner_ok(&st))
        refuse("manifest is owned by someone else or writable by others");
    while (got < st.st_size && (n = read(fd, text + got, (size_t)(st.st_size - got))) > 0)
        got += n;
    close(fd);
    if (got != st.st_size)
        refuse("manifest read short");
    text[got] = '\0';
    if (strlen(text) != (size_t)got)
        refuse("manifest holds a NUL byte");
    for (line = text; *line;) {
        nl = strchr(line, '\n');
        if (!nl)
            refuse("manifest does not end in a newline");
        *nl = '\0';
        if (strlen(line) < 67 || line[64] != ' ' || line[65] != ' ' || !is_hex64(line))
            refuse("manifest line is not '<sha256>  <path>'");
        if (strcmp(line + 66, "@interpreter") == 0) {
            if (interp_hex[0])
                refuse("manifest names the interpreter twice");
            memcpy(interp_hex, line, 64);
            interp_hex[64] = '\0';
            line = nl + 1;
            continue;
        }
        if (!safe_rel(line + 66))
            refuse("manifest path is not a safe relative path");
        if (nents >= MAX_ENTRIES)
            refuse("manifest is too long");
        if (find_entry(line + 66) >= 0)
            refuse("manifest lists a path twice");
        memcpy(ents[nents].hex, line, 64);
        ents[nents].hex[64] = '\0';
        strcpy(ents[nents].path, line + 66);
        nents++;
        line = nl + 1;
    }
    if (nents == 0)
        refuse("manifest is empty");
    if (!interp_hex[0])
        refuse("manifest does not pin the interpreter ('<sha256>  @interpreter')");
}

static void walk(const char *rel, int depth)
{
    DIR *d;
    struct dirent *e;
    int fd = open_nofollow(rel, 1);
    if (fd < 0 || depth > MAX_DEPTH)
        refuse("a core folder is missing, is a link, or is too deep");
    {
        struct stat dst;
        if (fstat(fd, &dst) != 0 || !owner_ok(&dst))
            refuse("a core folder is owned by someone else or writable by others");
    }
    d = fdopendir(fd);
    if (!d)
        refuse("a core folder cannot be read");
    while ((e = readdir(d)) != NULL) {
        char child[MAX_REL + 1];
        struct stat st;
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if (strcmp(e->d_name, "__pycache__") == 0)
            continue;
        if (strlen(rel) + 1 + strlen(e->d_name) > MAX_REL ||
            snprintf(child, sizeof child, "%s/%s", rel, e->d_name) < 0 || !safe_rel(child))
            refuse("a core file has an unsafe name");
        if (fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            refuse("a core file cannot be examined");
        if (S_ISDIR(st.st_mode))
            walk(child, depth + 1);
        else if (S_ISREG(st.st_mode)) {
            if (find_entry(child) < 0)
                refuse("a file in the core is not in the manifest");
        } else
            refuse("a core file is a link or a special file");
    }
    closedir(d);
}

/* The device proves its own core. Nothing is let through because it was checked somewhere else:
 * after every hash matched, the pinned interpreter runs the proof checker (kos/coreproof.py, itself
 * one of the hashed files) over the core, here, at every boot, and the core starts only if it passes. */
static const char PROVE[] =
    "import sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "from kos import coreproof\n"
    "sys.exit(coreproof.main(['check', '--core', '--root', sys.argv[1]]))\n";

static void prove_core(int pyfd, const char *python, const char *root, char **envp)
{
    char *pargs[7];
    int status;
    pid_t pid = fork();
    if (pid < 0)
        refuse("cannot start the proof checker");
    if (pid == 0) {
        if (!check_mode) {
            int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
            if (nul < 0 || dup2(nul, 1) < 0 || dup2(nul, 2) < 0)
                _exit(126);
        }
        pargs[0] = (char *)python;
        pargs[1] = "-I";
        pargs[2] = "-B";
        pargs[3] = "-c";
        pargs[4] = (char *)PROVE;
        pargs[5] = (char *)root;
        pargs[6] = NULL;
        fexecve(pyfd, pargs, envp);
        _exit(127);
    }
    if (splash_on()) {
        /* Same wait, polled so the animation can move. Only the drawing changes; the result is
         * judged exactly as in the blocking wait below. */
        pid_t got;
        struct timespec frame = {0, 33 * 1000000L};
        while ((got = waitpid(pid, &status, WNOHANG)) == 0 || (got < 0 && errno == EINTR)) {
            splash_prove();
            nanosleep(&frame, NULL);
        }
        if (got != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
            refuse("the core does not pass its own proof on this device");
        return;
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        refuse("the core does not pass its own proof on this device");
}

static int keep_env(const char *kv)
{
    static const char *const ok[] = {"PATH=", "HOME=", "TERM=", "LANG=", "LC_ALL=", "USER=", "KOS_", NULL};
    int i;
    for (i = 0; ok[i]; i++)
        if (strncmp(kv, ok[i], strlen(ok[i])) == 0)
            return 1;
    return 0;
}

int main(int argc, char **argv)
{
    const char *root = ".", *manifest = NULL, *python = "/usr/bin/python3";
    char manpath[4096], script[MAX_REL + 4096], *envp[MAX_ENV + 1], **args;
    char hex[65];
    int i, ne = 0, a = 1, pyfd = -1, splash = 1;

    for (; a < argc; a++) {
        if (strcmp(argv[a], "--") == 0) {
            a++;
            break;
        } else if (strcmp(argv[a], "--check") == 0)
            check_mode = 1;
        else if (strcmp(argv[a], "--no-splash") == 0)
            splash = 0;
        else if (strcmp(argv[a], "--root") == 0 && a + 1 < argc)
            root = argv[++a];
        else if (strcmp(argv[a], "--manifest") == 0 && a + 1 < argc)
            manifest = argv[++a];
        else if (strcmp(argv[a], "--python") == 0 && a + 1 < argc)
            python = argv[++a];
        else
            break;
    }
    if (splash && !check_mode)
        splash_begin(2);
    if (python[0] != '/')
        refuse("the interpreter path must be absolute");
    rootfd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (rootfd < 0)
        refuse("the root folder cannot be opened");
    {
        struct stat rst;
        if (fstat(rootfd, &rst) != 0 || !owner_ok(&rst))
            refuse("the root folder is owned by someone else or writable by others");
    }
    if (manifest == NULL) {
        if (snprintf(manpath, sizeof manpath, "%s/CORE.sha256", root) >= (int)sizeof manpath)
            refuse("the root path is too long");
        manifest = manpath;
    }

    load_manifest(manifest);

    /* The interpreter: hash it through one descriptor and later start THAT descriptor. */
    pyfd = open(python, O_RDONLY | O_CLOEXEC);
    if (pyfd < 0 || hash_fd(pyfd, hex) != 0 || strcmp(hex, interp_hex) != 0)
        refuse("the interpreter is missing, not owned safely, or not the one the manifest pins");
    splash_hash(1, nents + 1);

    for (i = 0; i < nents; i++) {
        int fd = open_nofollow(ents[i].path, 0);
        int bad = (fd < 0) || hash_fd(fd, hex) != 0 || strcmp(hex, ents[i].hex) != 0;
        if (fd >= 0)
            close(fd);
        if (bad)
            refuse("a core file is missing, is a link, or does not match the manifest");
        splash_hash(i + 2, nents + 1);
    }
    walk("kos", 0);
    walk("bin", 0);
    if (find_entry("bin/kos") < 0)
        refuse("bin/kos is not in the manifest");

    for (i = 0; environ && environ[i] && ne < MAX_ENV; i++)
        if (keep_env(environ[i]))
            envp[ne++] = environ[i];
    envp[ne] = NULL;

    prove_core(pyfd, python, root, envp);

    if (check_mode) {
        printf("kos-boot: core verified (%d files) and proved on this device\n", nents);
        return 0;
    }

    if (snprintf(script, sizeof script, "%s/bin/kos", root) >= (int)sizeof script)
        refuse("the root path is too long");
    args = calloc((size_t)(argc - a) + 5, sizeof *args);
    if (!args)
        refuse("out of memory");
    splash_done();
    args[0] = (char *)python;          /* absolute: Python finds its library from it */
    args[1] = "-I";
    args[2] = "-B";
    args[3] = script;
    for (i = a; i < argc; i++)
        args[4 + i - a] = argv[i];
    fexecve(pyfd, args, envp);          /* the very file that was hashed above */
    refuse("the interpreter cannot be started");
    return 1;
}
