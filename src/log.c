#include "lmm_log.h"

#include <stdarg.h>
#include <stdio.h>

static void emit(const char *marker, const char *format, va_list arguments) {
    fputs(marker, stderr);
    vfprintf(stderr, format, arguments);
    fputc('\n', stderr);
}

void lmm_progress(const char *format, ...) {
    va_list arguments;

    va_start(arguments, format);
    emit("[*] ", format, arguments);
    va_end(arguments);
}

void lmm_note(const char *format, ...) {
    va_list arguments;

    va_start(arguments, format);
    emit("[+] ", format, arguments);
    va_end(arguments);
}
