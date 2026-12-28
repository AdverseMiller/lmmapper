#ifndef LMM_LOG_H
#define LMM_LOG_H

/* Progress and success are reported on separate markers so a reader can tell
 * what is still to come from what has already happened. Both go to stderr,
 * leaving stdout for anything a script might parse.
 *
 * lmm_progress: [*] work in progress, or a condition worth naming without it
 *                being a failure.
 * lmm_note:      [+] something completed. */

void lmm_progress(const char *format, ...) __attribute__((format(printf, 1, 2)));
void lmm_note(const char *format, ...) __attribute__((format(printf, 1, 2)));

#endif /* LMM_LOG_H */
