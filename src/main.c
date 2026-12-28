#include "lmm_live_command.h"

#include <stdio.h>

int main(int argc, char **argv) {
    int result;

    /* Report progress as it happens rather than when the buffer fills, so a
     * run that is interrupted still leaves a readable account behind. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    result = lmm_live_command(argc, argv);

    if (result == 2)
        fprintf(stderr,
                "Usage: %s <module.ko> [entry] [arg1] [arg2] [options]\n"
                "  entry defaults to init_module and both arguments to 0\n"
                "  --read=kcore|vduse        where reads come from (default kcore)\n"
                "  --write=vduse             vulnerable interface used for writes (vduse only)\n"
                "  --transfer=devmem|vduse   what carries the transfers (default devmem)\n"
                "  --object=PATH             object the vulnerable interface opens\n"
                "  --exit=SYMBOL             call this after the entry returns\n"
                "  --release                 free the mapped image afterwards\n"
                "  --loader                  insert through the kernel loader\n",
                argv[0]);
    return result;
}
