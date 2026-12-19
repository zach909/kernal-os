/* The KOS boot animation, drawn by kos-boot while it checks the core.
 *
 * What you see is what is happening, not a timer:
 *   1. The KOS mark is drawn in light shade and fills in solid, left to right, as each core file's
 *      SHA-256 is checked against the seal. The cyan edge is the file being checked now.
 *   2. While the proof checker runs over the core on this device, a cyan band sweeps the mark and
 *      the bar keeps easing forward (the checker reports nothing until it ends, so this part of the
 *      bar is an estimate and says so by never reaching the end on its own).
 *   3. When everything has passed, the bar fills, the screen is cleared and the core starts.
 * On a refusal the screen is cleared before kos-boot's one uniform message, so the animation
 * does not add a second message or leave behind how far the check got.
 *
 * Why this is safe to put in the booting binary:
 *   * Write-only. It reads no input, no files and no environment except TERM, and nothing it does
 *     feeds back into kos-boot's decision. Every function is a no-op when the animation is off.
 *   * Libc only, like the rest of kos-boot: write, isatty, ioctl(TIOCGWINSZ), clock_gettime. No
 *     curses, no terminfo files, no fonts, no images loaded at boot.
 *   * Fails quiet: the first write that fails turns the animation off for good.
 *   * Characters are limited to what the Linux text console's default font has (full and shaded
 *     blocks), and colours to the 16 every console supports.
 *   * Whoever sees it has already unlocked the disk (kos-boot runs after the pre-boot password), so
 *     live progress tells them nothing they could not learn by reading the files.
 */
#define _POSIX_C_SOURCE 200809L
#include "splash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>

#define FULL "\xe2\x96\x88"   /* U+2588 full block */
#define DARK "\xe2\x96\x93"   /* U+2593 dark shade */
#define LIGHT "\xe2\x96\x91"  /* U+2591 light shade */

#define C_RESET "\033[0m"
#define C_WHITE "\033[0;97m"
#define C_GRAY "\033[0;90m"
#define C_CYAN "\033[0;36m"
#define C_BCYAN "\033[0;96m"

#define LOGO_H 5
#define LOGO_W 22
static const char *const LOGO[LOGO_H] = {
    "##  ##   ####    #####",
    "## ##   ##  ##  ##    ",
    "####    ##  ##   #### ",
    "## ##   ##  ##      ##",
    "##  ##   ####   ##### ",
};
#define TAGLINE "proof before run"
#define BAR_W 36
#define FRAME_MS 33
#define HASH_SHARE 700        /* per mille of the bar for the hash check; the rest is the proof */
#define BLOCK_H 12            /* rows: logo 5, gap, tagline, gap 2, bar, gap, status */

enum phase { P_HASH, P_PROVE, P_DONE };

static int on, fd = -1, rows = 24, cols = 80;
static long long tprove, last;
static int done_n, total_n;
static enum phase phase;

static char out[16384];
static size_t used;

static long long now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void put(const char *s)
{
    size_t n = strlen(s);
    if (used + n < sizeof out) {
        memcpy(out + used, s, n);
        used += n;
    }
}

static void flush(void)
{
    size_t off = 0;
    while (on && off < used) {
        ssize_t w = write(fd, out + off, used - off);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            on = 0;             /* the console went away: stop drawing, never stop booting */
        else
            off += (size_t)w;
    }
    used = 0;
}

static void move(int row, int col)
{
    char b[32];
    snprintf(b, sizeof b, "\033[%d;%dH", row, col);
    put(b);
}

static int top(void) { return (rows - BLOCK_H) / 2 + 1; }

static void centred(int row, const char *colour, const char *text)
{
    int len = (int)strlen(text);
    move(row, 1);
    put("\033[2K");
    move(row, cols > len ? (cols - len) / 2 + 1 : 1);
    put(colour);
    put(text);
}

/* The bar's fill, in per mille. */
static int bar_fill(long long t)
{
    long long dt;
    if (phase == P_DONE)
        return 1000;
    if (phase == P_HASH)
        return total_n > 0 ? (int)((long long)HASH_SHARE * done_n / total_n) : 0;
    dt = t - tprove;            /* eases toward, and never reaches, the end: the proof's length is unknown */
    return HASH_SHARE + (int)((1000 - HASH_SHARE - 10) * dt / (dt + 2500));
}

static void draw(void)
{
    long long t = now_ms();
    int r, c, y = top(), x = (cols - LOGO_W) / 2 + 1, edge = -1, band = -100, fill, cells;
    char status[96];

    if (phase == P_HASH)
        edge = total_n > 0 ? (int)((long long)(LOGO_W + 1) * done_n / total_n) : 0;
    else if (phase == P_PROVE)
        band = (int)(((t - tprove) / 45) % (LOGO_W + 12)) - 6;

    for (r = 0; r < LOGO_H; r++) {
        const char *last_colour = NULL;
        move(y + r, x);
        for (c = 0; c < LOGO_W; c++) {
            const char *colour, *glyph;
            if (LOGO[r][c] != '#') {
                put(" ");
                continue;
            }
            if (phase == P_HASH) {
                if (c < edge)
                    colour = C_WHITE, glyph = FULL;
                else if (c == edge)
                    colour = C_BCYAN, glyph = DARK;
                else
                    colour = C_GRAY, glyph = LIGHT;
            } else if (phase == P_PROVE && abs(c - band) <= 1) {
                colour = abs(c - band) == 0 ? C_BCYAN : C_CYAN, glyph = FULL;
            } else {
                colour = C_WHITE, glyph = FULL;
            }
            if (colour != last_colour)
                put(colour);
            last_colour = colour;
            put(glyph);
        }
    }
    centred(y + LOGO_H + 1, C_GRAY, TAGLINE);

    fill = bar_fill(t);
    cells = fill * BAR_W / 1000;
    move(y + LOGO_H + 4, (cols - BAR_W) / 2 + 1);
    put(C_CYAN);
    for (c = 0; c < BAR_W; c++) {
        if (c == cells)
            put(C_GRAY);
        put(c < cells ? FULL : LIGHT);
    }

    if (phase == P_HASH)
        snprintf(status, sizeof status, "Checking the core against its seal  %d/%d", done_n, total_n);
    else if (phase == P_PROVE)
        snprintf(status, sizeof status, "Proving the core on this device%-3.*s", /* fixed width: no jitter */
                 (int)((t - tprove) / 350 % 4), "...");
    else
        snprintf(status, sizeof status, "Core proved. Starting KOS");
    centred(y + LOGO_H + 6, phase == P_DONE ? C_WHITE : C_GRAY, status);
    put(C_RESET);
    flush();
    last = t;
}

void splash_begin(int f)
{
    struct winsize ws;
    const char *term = getenv("TERM");
    if (!isatty(f) || (term && strcmp(term, "dumb") == 0))
        return;
    if (ioctl(f, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0)
        rows = ws.ws_row, cols = ws.ws_col;
    if (rows < BLOCK_H + 2 || cols < BAR_W + 4)
        return;                 /* too small to draw cleanly: boot without it */
    fd = f;
    on = 1;
    phase = P_HASH;
    put("\033[?25l" C_RESET "\033[2J");    /* hide the cursor, clear */
    draw();
}

int splash_on(void) { return on; }

void splash_hash(int done, int total)
{
    if (!on)
        return;
    done_n = done, total_n = total;
    if (done == total || now_ms() - last >= FRAME_MS)
        draw();
}

void splash_prove(void)
{
    if (!on)
        return;
    if (phase != P_PROVE) {
        phase = P_PROVE;
        tprove = now_ms();
    }
    draw();
}

void splash_done(void)
{
    struct timespec hold = {0, 250 * 1000000L};
    if (!on)
        return;
    phase = P_DONE;
    draw();
    while (nanosleep(&hold, &hold) != 0 && errno == EINTR)
        ;
    put(C_RESET "\033[2J\033[H\033[?25h");  /* hand the core a clean screen with the cursor back */
    flush();
    on = 0;
}

void splash_fail(void)
{
    if (!on)
        return;
    put(C_RESET "\033[2J\033[H\033[?25h");
    flush();
    on = 0;
}
