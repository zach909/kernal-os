/* The helper routines a translated program carries with it: text, lists, maps, printing, errors.
 *
 * Written in C, shipped as x86-64 assembly: suite/translators/build.sh turns this into tr_runtime.py with
 * `gcc -S`, and a translated program takes only the routines it uses. No C library: it talks to the kernel with
 * `syscall` and nothing else.
 *
 * Every value is 8 bytes: a whole number, the bits of a double, 0 or 1, or an address. What an address points at is
 * told by a description: i whole, f double, b bool, s text, o object, L list of, S set of, D map from, to.
 * Memory is handed out and never taken back. */

typedef unsigned long u64;
typedef long i64;
typedef unsigned char u8;
typedef u64 V;

typedef struct { i64 len; u8 *p; } Text;
typedef struct { i64 len, cap; V *at; } List;
typedef struct { i64 len, used, cap; V *key, *val; u8 *live; int *table; i64 size; } Map;
typedef struct { V (*text)(V); } Class;                  /* then its methods */
typedef struct Frame { struct Frame *up; u64 rsp, rbp, go; } Frame;

enum { PYTHON, JS, JAVA, CPP, CSHARP, GO };
extern const i64 rt_style __attribute__((visibility("hidden")));                                /* which language the program came from */

Frame *rt_frame;
Text *rt_message;
u64 rt_limit;
static u8 out_buf[8192];
static i64 out_n;
static u8 *small_at, *small_end, *text_at, *text_end;
static struct { u8 *at, *end; } growing[4];               /* the texts last added to, each with room for more */
static i64 turn;

#define TEXT(name, s) static Text name = {sizeof(s) - 1, (u8 *) s}

static inline double num(V v) { union { V v; double d; } u = {v}; return u.d; }
static inline V bits(double d) { union { double d; V v; } u = {d}; return u.v; }

static inline i64 sys(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "+a"(n) : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return n;
}

/* ---- the edges of the program ---- */

void rt_flush(void) {
    for (i64 i = 0; i < out_n;) {
        i64 n = sys(1, 1, (i64) out_buf + i, out_n - i, 0, 0, 0);
        if (n <= 0) break;
        i += n;
    }
    out_n = 0;
}

__attribute__((noreturn)) void rt_exit(i64 code) {
    rt_flush();
    for (;;) sys(231, code, 0, 0, 0, 0, 0);
}

static void put(const u8 *p, i64 n) {
    for (i64 i = 0; i < n; i++) {
        if (out_n == sizeof out_buf) rt_flush();
        out_buf[out_n++] = p[i];
    }
}

__attribute__((noreturn)) void rt_raise(Text *why) {
    rt_message = why;
    Frame *f = rt_frame;
    if (!f) {
        rt_flush();
        sys(1, 2, (i64) "Error: ", 7, 0, 0, 0);
        if (why) sys(1, 2, (i64) why->p, why->len, 0, 0, 0);
        sys(1, 2, (i64) "\n", 1, 0, 0, 0);
        rt_exit(1);
    }
    rt_frame = f->up;
    __asm__ volatile("mov rsp, [%0 + 8]\n\tmov rbp, [%0 + 16]\n\tjmp [%0 + 24]" : : "a"(f));
    __builtin_unreachable();
}

#define FAIL(s) do { TEXT(why, s); rt_raise(&why); } while (0)

__attribute__((noreturn)) void rt_deep(void) { FAIL("too many calls inside each other"); }
__attribute__((noreturn)) void rt_overflow(void) { FAIL("a whole number grew past 64 bits"); }
__attribute__((noreturn)) void rt_nostep(void) { FAIL("a loop that counts by zero"); }
__attribute__((noreturn)) void rt_nothing(void) { FAIL("this is empty (None or null)"); }

/* Runs first. The program may be loaded anywhere, so the addresses written in its data are put right here. */
extern const u8 __ehdr_start[] __attribute__((visibility("hidden")));
void rt_start(u64 *d) {                                  /* d: what the linker says about the file, or 0 */
    u64 table = 0, size = 0, base = (u64) __ehdr_start, room[2];
    if (d) for (; *d; d += 2) { if (*d == 7) table = d[1]; if (*d == 8) size = d[1]; }
    for (u64 i = 0; i < size; i += 24) {
        u64 *r = (u64 *) (base + table + i);
        if ((r[1] & 0xFFFFFFFF) == 8) *(u64 *) (base + r[0]) = base + r[2];
    }
    if (sys(97, 3, (i64) room, 0, 0, 0, 0) || room[0] > 1UL << 26) room[0] = 1UL << 23;
    rt_limit = (u64) room - room[0] + (1 << 17);          /* below this the stack is as good as full */
}

static u8 *more(i64 n) {
    i64 p = sys(9, 0, n, 3, 0x22, -1, 0);
    if (p < 0 && p > -4096) { rt_frame = 0; FAIL("out of memory"); }
    return (u8 *) p;
}

void *rt_alloc(i64 n) {
    n = (n + 7) & -8;
    if (small_end - small_at < n) {
        i64 size = n > (1 << 20) ? (n + 4095) & -4096 : 1 << 20;
        small_at = more(size);
        small_end = small_at + size;
    }
    u8 *p = small_at;
    small_at += n;
    return p;
}

static u8 *letters(i64 n) {
    if (text_end - text_at < n) {
        i64 size = n > (1 << 19) ? (2 * n + 4095) & -4096 : 1 << 20;
        text_at = more(size);
        text_end = text_at + size;
    }
    u8 *p = text_at;
    text_at += n;
    return p;
}

static void copy(u8 *to, const u8 *from, i64 n) {
    __asm__ volatile("rep movsb" : "+D"(to), "+S"(from), "+c"(n) : : "memory");
}

/* ---- text ---- */

static Text *text(const u8 *p, i64 n) {
    Text *t = rt_alloc(sizeof *t);
    t->len = n;
    t->p = (u8 *) p;
    return t;
}

static Text *fresh(const u8 *p, i64 n) {
    u8 *to = letters(n);
    copy(to, p, n);
    return text(to, n);
}

Text *rt_join2(Text *a, Text *b) {                       /* a + b; a text that keeps growing is not copied each time */
    if (!a || !b) rt_nothing();
    if (!b->len) return a;
    if (!a->len) return text(b->p, b->len);              /* b itself may be on the stack */
    i64 n = a->len + b->len;
    for (i64 i = 0; i < 4; i++)
        if (a->p + a->len == growing[i].at && growing[i].end - growing[i].at >= b->len) {
            copy(growing[i].at, b->p, b->len);
            growing[i].at += b->len;
            return text(a->p, n);
        }
    u8 *to = letters(2 * n + 16);
    copy(to, a->p, a->len);
    copy(to + a->len, b->p, b->len);
    turn = (turn + 1) & 3;
    growing[turn].at = to + n;
    growing[turn].end = to + 2 * n + 16;
    return text(to, n);
}

i64 rt_text_order(Text *a, Text *b) {                    /* below, at or above zero */
    if (!a || !b) return (a != 0) - (b != 0);
    for (i64 i = 0; i < a->len && i < b->len; i++)
        if (a->p[i] != b->p[i]) return a->p[i] - b->p[i];
    return a->len - b->len;
}

i64 rt_text_same(Text *a, Text *b) { return a == b || (a && b && a->len == b->len && !rt_text_order(a, b)); }

static Text *letter(u8 c) {
    static u8 all[256];
    static Text one[256];
    all[c] = c;
    one[c].len = 1;
    one[c].p = &all[c];
    return &one[c];
}

Text *rt_show(V v, const u8 *d);
static __attribute__((noreturn)) void wrong(const char *a, Text *what, const char *b);

static __attribute__((noreturn)) void outside(i64 i, i64 n) {        /* in the words of each language */
    if (rt_style == JAVA || rt_style == GO) {
        Text *t = rt_join2(rt_show(i, (const u8 *) "i"), &(Text){rt_style == GO ? 14 : 26, (u8 *)
            (rt_style == GO ? "] with length " : " out of bounds for length ")});
        t = rt_join2(t, rt_show(n, (const u8 *) "i"));
        wrong(rt_style == GO ? "runtime error: index out of range [" : "Index ", t, "");
    }
    if (rt_style == CSHARP)
        FAIL("Index was out of range. Must be non-negative and less than the size of the collection. (Parameter 'index')");
    if (rt_style == PYTHON) FAIL("list index out of range");
    FAIL("a position outside the list or text");
}

static i64 place(i64 i, i64 n) {                         /* only Python counts back from the end */
    i64 at = i < 0 && rt_style == PYTHON ? i + n : i;
    if (at < 0 || at >= n) outside(i, n);
    return at;
}

Text *rt_letter(Text *t, i64 i) {
    if (!t) rt_nothing();
    if (rt_style == JS && (i < 0 || i >= t->len)) return text(t->p, 0);
    if (rt_style == PYTHON && (i >= t->len || i < -t->len)) FAIL("string index out of range");
    return letter(t->p[place(i, t->len)]);
}

Text *rt_next(Text *t, i64 *at) {                        /* the letter at *at, all its bytes, and on to the next */
    u8 *p = t->p + *at;
    i64 n = *p < 0xC0 ? 1 : *p < 0xE0 ? 2 : *p < 0xF0 ? 3 : 4;
    if (n > t->len - *at) n = 1;
    *at += n;
    return n == 1 ? letter(*p) : text(p, n);
}

i64 rt_ord(Text *t) {
    if (!t) rt_nothing();
    if (!t->len) FAIL("the code of a letter that is not there");
    u8 *p = t->p;
    if (p[0] < 0x80 || t->len < 2) return p[0];
    if (p[0] < 0xE0) return (p[0] & 31) << 6 | (p[1] & 63);
    if (p[0] < 0xF0 && t->len > 2) return (p[0] & 15) << 12 | (p[1] & 63) << 6 | (p[2] & 63);
    return t->len > 3 ? (p[0] & 7) << 18 | (p[1] & 63) << 12 | (p[2] & 63) << 6 | (p[3] & 63) : p[0];
}

Text *rt_chr(i64 c) {
    u8 b[4];
    if (c < 0 || c > 0x10FFFF) FAIL("no letter has that code");
    if (c < 0x80) return letter(c);
    if (c < 0x800) { b[0] = 0xC0 | c >> 6; b[1] = 0x80 | (c & 63); return fresh(b, 2); }
    if (c < 0x10000) { b[0] = 0xE0 | c >> 12; b[1] = 0x80 | (c >> 6 & 63); b[2] = 0x80 | (c & 63); return fresh(b, 3); }
    b[0] = 0xF0 | c >> 18; b[1] = 0x80 | (c >> 12 & 63); b[2] = 0x80 | (c >> 6 & 63); b[3] = 0x80 | (c & 63);
    return fresh(b, 4);
}

static void ends(i64 *lo, i64 *hi, i64 n) {              /* the two ends of a slice */
    if (rt_style == PYTHON || rt_style == JS) {
        if (*lo < 0) *lo = *lo + n < 0 ? 0 : *lo + n;
        if (*hi < 0) *hi += n;
        if (*hi > n) *hi = n;
        if (*lo > *hi) *lo = *hi < 0 ? *hi = 0 : *hi;
    } else {
        if (rt_style == CPP && *hi > n) *hi = n;
        if (*lo < 0 || *hi > n || *lo > *hi) FAIL("a part outside the list or text");
    }
}

Text *rt_text_part(Text *t, i64 lo, i64 hi) {
    if (!t) rt_nothing();
    if (hi == (i64) (~0UL >> 1)) hi = t->len;
    ends(&lo, &hi, t->len);
    return text(t->p + lo, hi - lo);
}

static i64 spot(Text *t, Text *w, i64 from) {
    if (!t || !w) rt_nothing();
    for (i64 i = from; i + w->len <= t->len; i++) {
        i64 j = 0;
        while (j < w->len && t->p[i + j] == w->p[j]) j++;
        if (j == w->len) return i;
    }
    return -1;
}

i64 rt_find(Text *t, Text *w) { return spot(t, w, 0); }
i64 rt_text_has(Text *t, Text *w) { return spot(t, w, 0) >= 0; }
i64 rt_starts(Text *t, Text *w) {
    if (!t || !w) rt_nothing();
    Text a = {w->len, t->p};
    return t->len >= w->len && rt_text_same(&a, w);
}
i64 rt_ends(Text *t, Text *w) {
    if (!t || !w) rt_nothing();
    Text a = {w->len, t->p + t->len - w->len};
    return t->len >= w->len && rt_text_same(&a, w);
}

i64 rt_text_count(Text *t, Text *w) {
    i64 n = 0;
    if (w && !w->len) return t->len + 1;
    for (i64 i = spot(t, w, 0); i >= 0; i = spot(t, w, i + w->len)) n++;
    return n;
}

static Text *change(Text *t, u8 low, i64 by) {
    if (!t) rt_nothing();
    Text *r = fresh(t->p, t->len);
    for (i64 i = 0; i < r->len; i++)
        if (r->p[i] >= low && r->p[i] < low + 26) r->p[i] += by;
    return r;
}
Text *rt_upper(Text *t) { return change(t, 'a', -32); }
Text *rt_lower(Text *t) { return change(t, 'A', 32); }

static i64 blank(u8 c) { return c == ' ' || (c >= 9 && c <= 13); }

Text *rt_strip(Text *t) {
    if (!t) rt_nothing();
    i64 a = 0, b = t->len;
    while (a < b && blank(t->p[a])) a++;
    while (b > a && blank(t->p[b - 1])) b--;
    return text(t->p + a, b - a);
}

Text *rt_repeat(Text *t, i64 n) {
    if (!t) rt_nothing();
    if (n < 0) n = 0;
    if (t->len && n > (1L << 40) / t->len) FAIL("out of memory");
    u8 *to = letters(t->len * n);
    for (i64 i = 0; i < n; i++) copy(to + i * t->len, t->p, t->len);
    return text(to, t->len * n);
}

Text *rt_text_back(Text *t) {
    if (!t) rt_nothing();
    Text *r = fresh(t->p, t->len);
    for (i64 i = 0; i < t->len; i++) r->p[i] = t->p[t->len - 1 - i];
    return r;
}

Text *rt_replace(Text *t, Text *a, Text *b) {
    if (!b) rt_nothing();
    Text *r = text(0, 0);
    i64 from = 0, i;
    if (a && !a->len) FAIL("replacing nothing");
    while ((i = spot(t, a, from)) >= 0) {
        Text part = {i - from, t->p + from};
        r = rt_join2(rt_join2(r, &part), b);
        from = i + a->len;
    }
    Text part = {t->len - from, t->p + from};
    return rt_join2(r, &part);
}

i64 rt_digits(Text *t) {
    if (!t) rt_nothing();
    for (i64 i = 0; i < t->len; i++) if (t->p[i] < '0' || t->p[i] > '9') return 0;
    return t->len > 0;
}
i64 rt_alphas(Text *t) {
    if (!t) rt_nothing();
    for (i64 i = 0; i < t->len; i++) if ((u8) ((t->p[i] | 32) - 'a') > 25) return 0;
    return t->len > 0;
}

/* ---- numbers ---- */

static __attribute__((noreturn)) void zero(void) {
    if (rt_style == JAVA) FAIL("/ by zero");
    if (rt_style == CSHARP) FAIL("Attempted to divide by zero.");
    if (rt_style == GO) FAIL("runtime error: integer divide by zero");
    FAIL("division by zero");
}

static Text *cat(Text *t, const char *s);
static Text *quoted(Text *v);
static void wrong(const char *a, Text *what, const char *b) {
    rt_raise(cat(rt_join2(cat(text(0, 0), a), what), b));
}

i64 rt_floordiv(i64 a, i64 b) {
    if (!b) zero();
    if (b == -1) return -a;
    i64 q = a / b;
    return a % b && (a < 0) != (b < 0) ? q - 1 : q;
}
i64 rt_floormod(i64 a, i64 b) {
    if (!b) zero();
    if (b == -1) return 0;
    i64 r = a % b;
    return r && (r < 0) != (b < 0) ? r + b : r;
}
i64 rt_quo(i64 a, i64 b) {
    if (!b) zero();
    return b == -1 ? -a : a / b;
}
i64 rt_rem(i64 a, i64 b) {
    if (!b) zero();
    return b == -1 ? 0 : a % b;
}
i64 rt_power(i64 a, i64 n) {
    i64 r = 1;
    if (n < 0) FAIL("a whole number to a power below zero");
    while (n) {
        if (n & 1 && __builtin_mul_overflow(r, a, &r)) rt_overflow();
        n >>= 1;
        if (n && __builtin_mul_overflow(a, a, &a)) rt_overflow();
    }
    return r;
}
i64 rt_left(i64 a, i64 n) {                              /* a << n */
    if (rt_style == JS) return (int) ((unsigned) a << (n & 31));
    if (rt_style == JAVA || rt_style == CSHARP || rt_style == CPP) return a << (n & 63);
    if (n < 0) FAIL("moving bits by less than zero");
    if (rt_style == GO) return n > 63 ? 0 : a << n;
    if (a && (n > 62 || (a << n) >> n != a)) rt_overflow();
    return a ? a << n : 0;
}
i64 rt_right(i64 a, i64 n) {
    if (rt_style == JS) return (int) a >> (n & 31);
    if (n < 0) FAIL("moving bits by less than zero");
    return a >> (n > 63 ? 63 : n);
}
V rt_divide(V a, V b) {
    if (rt_style == PYTHON && num(b) == 0) zero();
    return bits(num(a) / num(b));
}

static double down(double x) {
    if (!(x < 4503599627370496.0 && x > -4503599627370496.0)) return x;
    double r = (double) (i64) x;
    return r > x ? r - 1 : r == 0 && x < 0 ? -0.0 : r;
}
V rt_floor(V v) { return bits(down(num(v))); }
V rt_ceil(V v) { return bits(-down(-num(v))); }
V rt_fmod(V a, V b) {                                    /* the sign of a, like C */
    long double x = num(a), y = num(b);
    if (rt_style == PYTHON && y == 0) zero();
    __asm__("1: fprem\n\tfnstsw ax\n\ttest ah, 4\n\tjnz 1b" : "+t"(x) : "u"(y) : "ax", "cc");
    return bits((double) x);
}
V rt_floormod_f(V a, V b) {                              /* the sign of b, like Python */
    double r = num(rt_fmod(a, b));
    return bits(r != 0 && (r < 0) != (num(b) < 0) ? r + num(b) : r);
}
V rt_cut(V v) { return num(v) < 0 ? rt_ceil(v) : rt_floor(v); }
i64 rt_whole(V v) {                                      /* towards zero */
    double x = num(v);
    if (!(x < 9223372036854775808.0 && x >= -9223372036854775808.0)) FAIL("a number too large to be whole");
    return (i64) x;
}
i64 rt_round(V v) {                                      /* a half goes to the even one */
    double x = num(v), r = down(x + 0.5);
    if (r - x == 0.5 && ((i64) r & 1)) r -= 1;
    return rt_whole(bits(r));
}
i64 rt_round_up(V v) {
    double x = num(v), r = down(x), left = x - r;
    if ((rt_style == CPP || rt_style == GO) && x < 0) return -rt_round_up(bits(-x));
    if (rt_style == CSHARP && left == 0.5) return rt_round(v);
    return rt_whole(bits(left >= 0.5 ? r + 1 : r));
}
V rt_sqrt(V v) {
    double x = num(v);
    if (x < 0 && rt_style == PYTHON) FAIL("the square root of a number below zero");
    __asm__("sqrtsd %0, %0" : "+x"(x));
    return bits(x);
}
V rt_pow(V a, V b) {
    double x = num(a), y = num(b);
    if (y == down(y) && y < 1024 && y > -1024) {
        long double r = 1, f = x;
        for (i64 n = y < 0 ? (i64) -y : (i64) y; n; n >>= 1, f *= f) if (n & 1) r *= f;
        return bits((double) (y < 0 ? 1 / r : r));
    }
    if (x == 0) return bits(y > 0 ? 0 : 1 / 0.0);
    if (x < 0) {
        if (rt_style == PYTHON) FAIL("a number below zero to a power that is not whole");
        return bits(0 / 0.0);
    }
    long double l = x, e = y, r;                         /* 2 ** (y * log2 x) */
    __asm__("fyl2x" : "=t"(l) : "0"(l), "u"(e) : "st(1)");
    if (l > 1100) return bits(1 / 0.0);
    if (l < -1100) return bits(0);
    __asm__("fld st(0)\n\tfrndint\n\tfsub st(1), st\n\tfxch\n\tf2xm1\n\tfld1\n\tfaddp\n\tfscale\n\tfstp st(1)" : "=t"(r) : "0"(l));
    return bits((double) r);
}

/* A double as its exact decimal digits, in groups of nine: enough room for the smallest and the largest. */
typedef struct { unsigned d[130]; int n, point; } Big;   /* point: how many groups come after the decimal point */

static void times(Big *b, unsigned by) {
    u64 carry = 0;
    for (int i = 0; i < b->n; i++) { carry += (u64) b->d[i] * by; b->d[i] = carry % 1000000000; carry /= 1000000000; }
    if (carry) b->d[b->n++] = carry;
}

/* -> how many digits, the digits in s, and where the point is: 0.s * 10 ^ *exp */
static int exact(double x, u8 *s, int *exp) {
    Big b;
    u64 v = bits(x) & (~0UL >> 1);
    int e = v >> 52;
    u64 m = v & ((1UL << 52) - 1);
    if (e) m |= 1UL << 52; else e = 1;
    e -= 1075;
    b.n = 0;
    while (m) { b.d[b.n++] = m % 1000000000; m /= 1000000000; }
    int point = 0;
    if (e > 0) for (; e > 0; e -= e > 29 ? 29 : e) times(&b, 1U << (e > 29 ? 29 : e));
    else for (; e < 0; e++) { times(&b, 5); point++; }   /* m / 2^k is m * 5^k / 10^k */
    int n = 0;
    for (int i = b.n - 1; i >= 0; i--)
        for (unsigned p = 100000000; p; p /= 10) {
            u8 c = '0' + b.d[i] / p % 10;
            if (n || c != '0') s[n++] = c;
        }
    *exp = n - point;
    return n;
}

/* Cut to n digits; an exact half goes to the even one. -> the digits left */
static int cut(u8 *s, int have, int want, int *exp) {
    if (want < 0) return 0;
    if (have <= want) return have;
    int up = s[want] > '5';
    if (s[want] == '5') {
        for (int i = want + 1; i < have && !up; i++) up = s[i] != '0';
        if (!up) up = want ? (s[want - 1] & 1) : 0;
    }
    int n = want;
    if (up) {
        while (n && s[n - 1] == '9') n--;
        if (n) s[n - 1]++;
        else { s[0] = '1'; n = 1; ++*exp; }
    }
    return n;
}

static double parse(const u8 *p, i64 n, i64 *used) {     /* digits . digits e digits */
    i64 i = 0, dig = 0, e = 0, seen = 0;
    int neg = 0;
    u64 m = 0;
    if (i < n && (p[i] == '-' || p[i] == '+')) neg = p[i++] == '-';
    for (int part = 0; part < 2; part++) {
        for (; i < n && p[i] >= '0' && p[i] <= '9'; i++) {
            seen = 1;
            if (dig < 19) { m = m * 10 + p[i] - '0'; dig += m != 0; e -= part; } else e += !part;
        }
        if (part || i >= n || p[i] != '.') break;
        i++;
    }
    *used = seen ? i : 0;
    if (seen && i + 1 < n && (p[i] | 32) == 'e') {
        i64 j = i + 1, x = 0, s = 1;
        if (p[j] == '-' || p[j] == '+') s = p[j++] == '-' ? -1 : 1;
        if (j < n && p[j] >= '0' && p[j] <= '9') {
            for (; j < n && p[j] >= '0' && p[j] <= '9'; j++) if (x < 9999) x = x * 10 + p[j] - '0';
            e += s * x;
            *used = j;
        }
    }
    long double r = m, f = 10, t = 1;
    for (i64 k = e < 0 ? -e : e; k; k >>= 1, f *= f) if (k & 1) t *= f;
    if (m) r = e < 0 ? r / t : r * t;
    return (double) (neg ? -r : r);
}

typedef struct { u8 s[400]; int n; } Line;
static void add(Line *l, u8 c) { if (l->n < (int) sizeof l->s) l->s[l->n++] = c; }
static void adds(Line *l, const char *s) { while (*s) add(l, *s++); }

static void whole(Line *l, i64 v) {
    u8 b[20];
    int n = 0;
    u64 u = v < 0 ? -(u64) v : (u64) v;
    do b[n++] = '0' + u % 10; while (u /= 10);
    if (v < 0) add(l, '-');
    while (n) add(l, b[--n]);
}

static void plain(Line *l, const u8 *s, int n, int exp, int after) {   /* digits after the point: after, or as many as there are */
    if (exp <= 0) add(l, '0');
    for (int i = 0; i < exp; i++) add(l, i < n ? s[i] : '0');
    if (after < 0) after = n > exp ? n - exp : 0;
    if (after) add(l, '.');
    for (int i = 0; i < after; i++) add(l, exp + i >= 0 && exp + i < n ? s[exp + i] : '0');
}

/* The fewest digits that read back as the same number. -> how many; x is above zero. */
static int shortest(double x, u8 *s, int *exp) {
    u8 all[800], b[800];
    int at, have = exact(x, all, &at);
    for (int want = rt_style == JAVA ? 2 : 1;; want++) {
        int e = at;
        for (int i = 0; i < have && i < 800; i++) b[i] = all[i];
        int n = cut(b, have, want > have ? have : want, &e);
        Line r = {.n = 0};
        i64 used;
        for (int i = 0; i < n; i++) add(&r, b[i]);
        add(&r, 'e');
        whole(&r, e - n);
        if (want >= 17 || want >= have || parse(r.s, r.n, &used) == x) {
            while (n && b[n - 1] == '0') n--;
            for (int i = 0; i < n; i++) s[i] = b[i];
            *exp = n ? e : 1;
            return n;
        }
    }
}

static void real(Line *l, double x) {
    static const signed char LOW[] = {-4, -6, -3, -4, -4, -4}, HIGH[] = {16, 21, 7, 6, 17, 6};
    u8 all[800];
    int exp, n;
    if (x != x) return adds(l, rt_style == PYTHON || rt_style == CPP ? "nan" : "NaN");
    if (bits(x) >> 63 && !(rt_style == JS && x == 0)) add(l, '-');
    if (x < 0) x = -x;
    if (x > 1.7976931348623157e308)
        return adds(l, rt_style == PYTHON || rt_style == CPP ? "inf" : rt_style == GO ? "+Inf" : "Infinity");
    if (rt_style == CPP) {
        n = cut(all, exact(x, all, &exp), 6, &exp);
        while (n && all[n - 1] == '0') n--;
        if (!n) exp = 1;
    } else n = shortest(x, all, &exp);
    int dot = rt_style == PYTHON || rt_style == JAVA;
    if (n && (exp - 1 < LOW[rt_style] || exp - 1 >= HIGH[rt_style])) {
        int e = exp - 1;
        add(l, all[0]);
        if (n > 1 || rt_style == JAVA) add(l, '.');
        for (int i = 1; i < n; i++) add(l, all[i]);
        if (n == 1 && rt_style == JAVA) add(l, '0');
        add(l, rt_style == JAVA || rt_style == CSHARP ? 'E' : 'e');
        if (e < 0) add(l, '-'); else if (rt_style != JAVA) add(l, '+');
        if (e < 0) e = -e;
        if (e < 10 && rt_style != JS && rt_style != JAVA) add(l, '0');
        whole(l, e);
    } else plain(l, all, n, exp, dot && n <= exp ? 1 : -1);
}

Text *rt_fixed(V v, i64 digits) {
    Line l = {.n = 0};
    u8 all[800];
    int exp, have;
    double x = num(v);
    if (x != x || x - x != 0) { real(&l, x); return fresh(l.s, l.n); }
    have = rt_style == JAVA ? shortest(x < 0 ? -x : x, all, &exp) : exact(x, all, &exp);     /* Java rounds what it would print */
    i64 half = rt_style == JAVA || rt_style == JS;
    int want = exp + digits;
    if (half && want >= 0 && want < have && all[want] == '5') all[want] = '6';      /* these round a half away from zero */
    int n = want < 0 ? 0 : cut(all, have, want, &exp);
    if (!n) exp = 0;
    if (bits(x) >> 63 && (n || rt_style != JS)) add(&l, '-');
    plain(&l, all, n, exp, digits);
    return fresh(l.s, l.n);
}

i64 rt_read_whole(Text *t) {
    if (!t) rt_nothing();
    i64 a = 0, b = t->len, neg = 0, v = 0, from;
    if (rt_style != JAVA) {
        while (a < b && blank(t->p[a])) a++;
        while (b > a && blank(t->p[b - 1])) b--;
    }
    if (a < b && (t->p[a] == '-' || t->p[a] == '+')) neg = t->p[a++] == '-';
    for (from = a; a < b && t->p[a] >= '0' && t->p[a] <= '9'; a++)
        if (__builtin_mul_overflow(v, 10, &v) || __builtin_sub_overflow(v, t->p[a] - '0', &v)) rt_overflow();
    if (a == from || (a < b && rt_style != JS && rt_style != CPP)) {
        if (rt_style == PYTHON) wrong("invalid literal for int() with base 10: ", quoted(t), "");
        if (rt_style == JAVA) wrong("For input string: \"", t, "\"");
        if (rt_style == CSHARP) wrong("The input string '", t, "' was not in a correct format.");
        wrong("not a whole number: ", t, "");
    }
    return neg ? v : -v;
}

V rt_read_real(Text *t) {
    if (!t) rt_nothing();
    Text *s = rt_strip(t);
    i64 used;
    double x = parse(s->p, s->len, &used);
    if (!used || (used < s->len && rt_style != JS && rt_style != CPP)) {
        if (rt_style == PYTHON) wrong("could not convert string to float: ", quoted(t), "");
        if (rt_style == JAVA) wrong("For input string: \"", t, "\"");
        if (rt_style == CSHARP) wrong("The input string '", t, "' was not in a correct format.");
        wrong("not a number: ", t, "");
    }
    return bits(x);
}

/* ---- lists ---- */

List *rt_list(i64 n) {
    List *l = rt_alloc(sizeof *l);
    l->len = 0;
    l->cap = n;
    l->at = n ? rt_alloc(n * 8) : 0;
    return l;
}
void rt_push(List *l, V v) {
    if (!l) rt_nothing();
    if (l->len >= l->cap) {
        i64 cap = l->cap ? l->cap * 2 : 4;
        V *at = rt_alloc(cap * 8);
        copy((u8 *) at, (u8 *) l->at, l->len * 8);
        l->at = at;
        l->cap = cap;
    }
    l->at[l->len++] = v;
}
List *rt_fill(V v, i64 n) {
    if (n < 0) n = 0;
    if (n > 1L << 36) FAIL("out of memory");
    List *l = rt_list(n);
    for (; l->len < n; l->len++) l->at[l->len] = v;
    return l;
}
i64 rt_length(i64 *x) { if (!x) rt_nothing(); return *x; }           /* a list, a text or a map: its first number */
V rt_item(List *l, i64 i) { if (!l) rt_nothing(); return l->at[place(i, l->len)]; }
void rt_set_item(List *l, i64 i, V v) {
    if (!l) rt_nothing();
    if (rt_style == JS && i == l->len) return rt_push(l, v);
    l->at[place(i, l->len)] = v;
}
V rt_take(List *l, i64 i) {
    if (!l) rt_nothing();
    if (!l->len) { if (rt_style == PYTHON) FAIL("pop from empty list"); FAIL("taking something out of an empty list"); }
    i = place(i, l->len);
    V v = l->at[i];
    for (l->len--; i < l->len; i++) l->at[i] = l->at[i + 1];
    return v;
}
V rt_take_last(List *l) { if (!l) rt_nothing(); return rt_take(l, l->len - 1); }
void rt_insert(List *l, i64 i, V v) {
    if (!l) rt_nothing();
    i64 n = l->len;
    if (i < 0 && rt_style == PYTHON) i = i + n < 0 ? 0 : i + n;
    if (i > n && (rt_style == PYTHON || rt_style == JS)) i = n;
    if (i < 0 || i > n) FAIL("a position outside the list or text");
    rt_push(l, v);
    for (; n > i; n--) l->at[n] = l->at[n - 1];
    l->at[i] = v;
}
void rt_extend(List *l, List *m) {
    if (!l || !m) rt_nothing();
    i64 n = m->len;
    for (i64 i = 0; i < n; i++) rt_push(l, m->at[i]);
}
List *rt_list_part(List *l, i64 lo, i64 hi) {
    if (!l) rt_nothing();
    if (hi == (i64) (~0UL >> 1)) hi = l->len;
    ends(&lo, &hi, l->len);
    List *r = rt_list(hi - lo);
    copy((u8 *) r->at, (u8 *) (l->at + lo), (hi - lo) * 8);
    r->len = hi - lo;
    return r;
}
List *rt_list_copy(List *l) { return rt_list_part(l, 0, ~0UL >> 1); }
List *rt_list_add(List *a, List *b) { List *r = rt_list_copy(a); rt_extend(r, b); return r; }
void rt_list_turn(List *l) {
    if (!l) rt_nothing();
    for (i64 i = 0, j = l->len - 1; i < j; i++, j--) { V v = l->at[i]; l->at[i] = l->at[j]; l->at[j] = v; }
}
void rt_list_clear(List *l) { if (!l) rt_nothing(); l->len = 0; }

i64 rt_order(V a, V b, const u8 *d);
static i64 same(V a, V b, const u8 *d);
i64 rt_index(List *l, V v, const u8 *d) {
    if (!l) rt_nothing();
    for (i64 i = 0; i < l->len; i++) if (same(l->at[i], v, d)) return i;
    return -1;
}
i64 rt_index_must(List *l, V v, const u8 *d) {
    i64 i = rt_index(l, v, d);
    if (i < 0 && rt_style == PYTHON) FAIL("that is not in the list");
    return i;
}
i64 rt_list_has(List *l, V v, const u8 *d) { return rt_index(l, v, d) >= 0; }
i64 rt_list_count(List *l, V v, const u8 *d) {
    i64 n = 0;
    if (!l) rt_nothing();
    for (i64 i = 0; i < l->len; i++) n += same(l->at[i], v, d);
    return n;
}
void rt_remove(List *l, V v, const u8 *d) {
    i64 i = rt_index_must(l, v, d);
    if (i >= 0) rt_take(l, i);
}
V rt_best(List *l, const u8 *d, i64 way) {               /* way 1: the largest, -1: the smallest */
    if (!l) rt_nothing();
    if (!l->len) FAIL("the largest or smallest of an empty list");
    V v = l->at[0];
    for (i64 i = 1; i < l->len; i++) if (rt_order(l->at[i], v, d) * way > 0) v = l->at[i];
    return v;
}
i64 rt_sum(List *l) {
    i64 n = 0;
    if (!l) rt_nothing();
    for (i64 i = 0; i < l->len; i++) if (__builtin_add_overflow(n, l->at[i], &n)) rt_overflow();
    return n;
}
V rt_sum_real(List *l) {
    double n = 0, lost = 0;
    if (!l) rt_nothing();
    for (i64 i = 0; i < l->len; i++) {
        double x = num(l->at[i]), t = n + x;
        if (rt_style == PYTHON)                          /* Python keeps what each step rounds away */
            lost += (n < 0 ? -n : n) >= (x < 0 ? -x : x) ? (n - t) + x : (x - t) + n;
        n = t;
    }
    return bits(lost == lost && lost - lost == 0 ? n + lost : n);
}
/* Sorts l by the keys beside it (or by itself), keeping equal ones in order. */
void rt_sort(List *l, List *by, const u8 *d, i64 back) {
    if (!l) rt_nothing();
    if (by == l) by = rt_list_copy(l);
    i64 n = l->len;
    V *k = by->at, *v = l->at, *k2 = rt_alloc(n * 8), *v2 = rt_alloc(n * 8);
    for (i64 w = 1; w < n; w *= 2) {
        for (i64 a = 0; a < n; a += 2 * w) {
            i64 m = a + w < n ? a + w : n, e = a + 2 * w < n ? a + 2 * w : n, i = a, j = m;
            for (i64 o = a; o < e; o++) {
                i64 right = i >= m;
                if (!right && j < e) { i64 c = rt_order(k[j], k[i], d); right = back ? c > 0 : c < 0; }
                i64 f = right ? j++ : i++;
                k2[o] = k[f];
                v2[o] = v[f];
            }
        }
        V *x = k; k = k2; k2 = x;
        x = v; v = v2; v2 = x;
    }
    l->at = v;
    l->cap = n;
}

List *rt_split(Text *t, Text *by) {
    if (!t || !by) rt_nothing();
    if (!by->len) FAIL("splitting at nothing");
    List *l = rt_list(4);
    i64 from = 0, i;
    while ((i = spot(t, by, from)) >= 0) { rt_push(l, (V) text(t->p + from, i - from)); from = i + by->len; }
    rt_push(l, (V) text(t->p + from, t->len - from));
    if (rt_style == JAVA) while (l->len > 1 && !((Text *) l->at[l->len - 1])->len) l->len--;
    return l;
}
List *rt_words(Text *t) {
    if (!t) rt_nothing();
    List *l = rt_list(4);
    for (i64 i = 0; i < t->len;) {
        while (i < t->len && blank(t->p[i])) i++;
        i64 from = i;
        while (i < t->len && !blank(t->p[i])) i++;
        if (i > from) rt_push(l, (V) text(t->p + from, i - from));
    }
    return l;
}
Text *rt_join(Text *by, List *l) {
    if (!by || !l) rt_nothing();
    i64 n = 0;
    for (i64 i = 0; i < l->len; i++) { if (!l->at[i]) rt_nothing(); n += ((Text *) l->at[i])->len + (i ? by->len : 0); }
    u8 *to = letters(n), *p = to;
    for (i64 i = 0; i < l->len; i++) {
        Text *t = (Text *) l->at[i];
        if (i) { copy(p, by->p, by->len); p += by->len; }
        copy(p, t->p, t->len);
        p += t->len;
    }
    return text(to, n);
}

/* ---- maps and sets: in the order things were added ---- */

static u64 hash(V v, u8 d) {
    if (d == 's' && v) {
        Text *t = (Text *) v;
        u64 h = 14695981039346656037UL;
        for (i64 i = 0; i < t->len; i++) h = (h ^ t->p[i]) * 1099511628211UL;
        return h ^ h >> 29;
    }
    if (d == 'f' && num(v) == 0) v = 0;
    v *= 0x9E3779B97F4A7C15UL;
    return v ^ v >> 32;
}

Map *rt_map(void) {
    Map *m = rt_alloc(sizeof *m);
    m->len = m->used = m->cap = m->size = 0;
    return m;
}

static i64 seek(Map *m, V k, const u8 *d) {              /* -> where it is, or -1 */
    if (!m) rt_nothing();
    if (!m->size) return -1;
    for (u64 h = hash(k, *d);; h++) {
        int i = m->table[h & (m->size - 1)];
        if (!i) return -1;
        if (m->live[i - 1] && same(m->key[i - 1], k, d)) return i - 1;
    }
}

static void grow(Map *m, const u8 *d) {                  /* a new, larger table without what was removed */
    i64 cap = m->len < 4 ? 8 : m->len * 2, size = 16, n = 0;
    while (size < cap * 2) size *= 2;
    V *key = rt_alloc(cap * 8), *val = rt_alloc(cap * 8);
    u8 *live = rt_alloc(cap);
    int *table = rt_alloc(size * 4);
    for (i64 i = 0; i < size; i++) table[i] = 0;
    for (i64 i = 0; i < m->used; i++) if (m->live[i]) {
        u64 h = hash(m->key[i], *d);
        while (table[h & (size - 1)]) h++;
        key[n] = m->key[i];
        val[n] = m->val[i];
        live[n++] = 1;
        table[h & (size - 1)] = n;
    }
    m->key = key; m->val = val; m->live = live; m->table = table;
    m->cap = cap; m->size = size; m->used = n;
}

void rt_put(Map *m, V k, V v, const u8 *d) {
    i64 i = seek(m, k, d);
    if (i >= 0) { m->val[i] = v; return; }
    if (m->used == m->cap) grow(m, d);
    u64 h = hash(k, *d);
    while (m->table[h & (m->size - 1)]) h++;
    m->key[m->used] = k;
    m->val[m->used] = v;
    m->live[m->used++] = 1;
    m->table[h & (m->size - 1)] = m->used;
    m->len++;
}
i64 rt_map_has(Map *m, V k, const u8 *d) { return seek(m, k, d) >= 0; }
V rt_at_or(Map *m, V k, const u8 *d, V other) { i64 i = seek(m, k, d); return i < 0 ? other : m->val[i]; }
static __attribute__((noreturn)) void nokey(V k, const u8 *d) {
    Text *t = rt_show(k, d);
    if (rt_style == PYTHON) wrong("", *d == 's' ? quoted(t) : t, "");
    if (rt_style == CSHARP) wrong("The given key '", t, "' was not present in the dictionary.");
    wrong("there is no key ", t, "");
}
V rt_at(Map *m, V k, const u8 *d) {
    i64 i = seek(m, k, d);
    if (i < 0) nokey(k, d);
    return m->val[i];
}
void rt_drop(Map *m, V k, const u8 *d) {
    i64 i = seek(m, k, d);
    if (i >= 0) { m->live[i] = 0; m->len--; }
}
void rt_drop_must(Map *m, V k, const u8 *d) {
    if (seek(m, k, d) < 0) nokey(k, d);
    rt_drop(m, k, d);
}
void rt_map_clear(Map *m) { if (!m) rt_nothing(); m->len = m->used = m->cap = m->size = 0; }
static List *live(Map *m, V *at) {
    List *l = rt_list(m->len);
    for (i64 i = 0; i < m->used; i++) if (m->live[i]) l->at[l->len++] = at[i];
    return l;
}
List *rt_keys(Map *m, const u8 *d) {                     /* C++ and Go show them in order of the key */
    if (!m) rt_nothing();
    List *l = live(m, m->key);
    if (rt_style == CPP) rt_sort(l, l, d, 0);
    return l;
}
List *rt_values(Map *m, const u8 *d) {
    if (!m) rt_nothing();
    List *l = live(m, m->val);
    if (rt_style == CPP) rt_sort(l, live(m, m->key), d, 0);
    return l;
}
Map *rt_map_copy(Map *m, const u8 *d) {
    if (!m) rt_nothing();
    Map *r = rt_map();
    for (i64 i = 0; i < m->used; i++) if (m->live[i]) rt_put(r, m->key[i], m->val[i], d);
    return r;
}
Map *rt_set_of(List *l, const u8 *d) {
    if (!l) rt_nothing();
    Map *m = rt_map();
    for (i64 i = 0; i < l->len; i++) rt_put(m, l->at[i], 0, d);
    return m;
}

/* ---- comparing and showing anything ---- */

static const u8 *after(const u8 *d) {                    /* past one description */
    while (*d == 'L' || *d == 'S') d++;
    return *d == 'D' ? after(after(d + 1)) : d + 1;
}

i64 rt_order(V a, V b, const u8 *d) {
    if (*d == 's') return rt_text_order((Text *) a, (Text *) b);
    if (*d == 'f') return (num(a) > num(b)) - (num(a) < num(b));
    if (*d == 'L' && a && b) {
        List *x = (List *) a, *y = (List *) b;
        for (i64 i = 0; i < x->len && i < y->len; i++) {
            i64 c = rt_order(x->at[i], y->at[i], d + 1);
            if (c) return c;
        }
        return x->len - y->len;
    }
    return ((i64) a > (i64) b) - ((i64) a < (i64) b);
}

static i64 same(V a, V b, const u8 *d) {
    if (*d == 's') return rt_text_same((Text *) a, (Text *) b);
    if (*d == 'f') return num(a) == num(b);
    if (a == b || !a || !b || (*d != 'L' && *d != 'S' && *d != 'D')) return a == b;
    if (*(i64 *) a != *(i64 *) b) return 0;
    if (*d == 'L') {
        List *x = (List *) a, *y = (List *) b;
        for (i64 i = 0; i < x->len; i++) if (!same(x->at[i], y->at[i], d + 1)) return 0;
        return 1;
    }
    Map *x = (Map *) a, *y = (Map *) b;
    for (i64 i = 0; i < x->used; i++) if (x->live[i]) {
        i64 j = seek(y, x->key[i], d + 1);
        if (j < 0 || (*d == 'D' && !same(x->val[i], y->val[j], after(d + 1)))) return 0;
    }
    return 1;
}
i64 rt_same(V a, V b, const u8 *d) { return same(a, b, d); }

static Text *cat(Text *t, const char *s) {
    i64 n = 0;
    while (s[n]) n++;
    Text b = {n, (u8 *) s};
    return rt_join2(t, &b);
}

static Text *quoted(Text *v) {                           /* as Python and JavaScript write text inside a list */
    u8 q = '\'';
    i64 one = 0, two = 0;
    for (i64 i = 0; i < v->len; i++) { one |= v->p[i] == '\''; two |= v->p[i] == '"'; }
    if (one && !two) q = '"';
    Text *t = rt_join2(text(0, 0), letter(q));
    for (i64 i = 0; i < v->len; i++) {
        u8 c = v->p[i];
        if (c == q || c == '\\') t = cat(t, "\\");
        t = c == '\n' ? cat(t, "\\n") : c == '\t' ? cat(t, "\\t") : c == '\r' ? cat(t, "\\r") : rt_join2(t, letter(c));
    }
    return rt_join2(t, letter(q));
}

static Text *show(V v, const u8 *d, i64 inside) {
    Line l = {.n = 0};
    if (*d == 'i') { whole(&l, v); return fresh(l.s, l.n); }
    if (*d == 'f') { real(&l, num(v)); return fresh(l.s, l.n); }
    Text *t = text(0, 0);
    if (*d == 'b') {
        if (rt_style == CPP) return cat(t, v ? "1" : "0");
        return cat(t, rt_style == PYTHON || rt_style == CSHARP ? v ? "True" : "False" : v ? "true" : "false");
    }
    if (!v) return cat(t, rt_style == PYTHON ? "None" : rt_style == GO ? "<nil>" : rt_style == CSHARP ? "" : "null");
    if (*d == 's') return inside && (rt_style == PYTHON || rt_style == JS) ? quoted((Text *) v) : (Text *) v;
    if (*d == 'o') {
        Class *c = *(Class **) v;
        return c->text ? (Text *) c->text(v) : cat(t, "(object)");
    }
    i64 n = 0, js = rt_style == JS, go = rt_style == GO;
    const char *gap = go ? " " : ", ";
    if (*d == 'L') {
        List *x = (List *) v;
        if (js && !x->len) return cat(t, "[]");
        t = cat(t, js ? "[ " : "[");
        for (i64 i = 0; i < x->len; i++) t = rt_join2(i ? cat(t, gap) : t, show(x->at[i], d + 1, 1));
        return cat(t, js ? " ]" : "]");
    }
    Map *m = (Map *) v;
    i64 map = *d == 'D';
    const u8 *k = d + 1, *w = map ? after(k) : k;
    if (!m->len && rt_style == PYTHON) return cat(t, map ? "{}" : "set()");
    if (js) {
        whole(&l, m->len);
        Text len = {l.n, l.s};
        t = cat(rt_join2(cat(t, map ? "Map(" : "Set("), &len), m->len ? ") { " : ") {");
    } else t = cat(t, go ? "map[" : rt_style == JAVA && !map ? "[" : "{");
    List *keys = live(m, m->key), *vals = live(m, m->val);
    if (go) { rt_sort(vals, keys, k, 0); rt_sort(keys, keys, k, 0); }
    for (; n < keys->len; n++) {
        t = rt_join2(n ? cat(t, gap) : t, show(keys->at[n], k, 1));
        if (map) t = rt_join2(cat(t, js ? " => " : go ? ":" : rt_style == JAVA ? "=" : ": "), show(vals->at[n], w, 1));
        else if (go) t = cat(t, ":true");
    }
    return cat(t, js ? m->len ? " }" : "}" : go || (rt_style == JAVA && !map) ? "]" : "}");
}

Text *rt_show(V v, const u8 *d) { return show(v, d, 0); }
Text *rt_js_list(List *l, const u8 *d) {                 /* a JavaScript list inside a text: 1,2,3 */
    TEXT(comma, ",");
    if (!l) rt_nothing();
    List *r = rt_list(l->len);
    for (i64 i = 0; i < l->len; i++)
        rt_push(r, *d == 'L' ? (V) rt_js_list((List *) l->at[i], d + 1) : (V) show(l->at[i], d, 0));
    return rt_join(&comma, r);
}

void rt_print_text(Text *t) {
    if (!t) t = show(0, (const u8 *) "s", 0);
    put(t->p, t->len);
}
void rt_print(V v, const u8 *d) { rt_print_text(show(v, d, 0)); }
void rt_print_whole(i64 v) { Line l = {.n = 0}; whole(&l, v); put(l.s, l.n); }

Text *rt_input(Text *ask) {
    static u8 in[4096];
    static i64 at, end;
    Text *t = text(0, 0);
    i64 any = 0;
    if (ask) rt_print_text(ask);
    rt_flush();
    for (;;) {
        if (at == end) {
            at = 0;
            end = sys(0, 0, (i64) in, sizeof in, 0, 0, 0);
            if (end <= 0) { end = 0; if (any) return t; FAIL("nothing more to read"); }
        }
        any = 1;
        u8 c = in[at++];
        if (c == '\n') return t;
        if (c != '\r') t = rt_join2(t, letter(c));
    }
}
