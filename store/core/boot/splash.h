/* The boot animation kos-boot draws while it checks the core. See splash.c.
 *
 * It only ever WRITES to the console. It reads nothing, decides nothing, and every call is a no-op
 * when the animation is off (not a terminal, --check, --no-splash, TERM=dumb) or after any write
 * fails, so it cannot change whether the core starts. */
#ifndef KOS_SPLASH_H
#define KOS_SPLASH_H

void splash_begin(int fd);                 /* start drawing on fd if it is a terminal */
int splash_on(void);                       /* 1 while it is drawing */
void splash_hash(int done, int total);     /* files checked against the seal so far */
void splash_prove(void);                   /* one frame while the proof checker runs */
void splash_done(void);                    /* everything passed: clear the screen for the core */
void splash_fail(void);                    /* refused: clear the screen, show nothing of how far it got */

#endif
