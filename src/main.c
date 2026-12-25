#include "lmm_live_command.h"

#include <stdio.h>

int main(int argc, char **argv) {
    int result;

    /* Report progress as it happens rather than when the buffer fills, so a
     * run that is interrupted still leaves a readable account behind. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    result = lmm_live_command(argc, argv);

    if (result == 2) fprintf(stderr, "Usage: %s <object> <entry> <arg1> <arg2> [--release|--loader]\n", argv[0]);
    return result;
}
