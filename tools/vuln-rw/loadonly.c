#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <bpf/libbpf.h>
int main(int argc, char **argv)
{
	struct bpf_object *o = bpf_object__open_file(argv[1], NULL);
	if (!o) { printf("open: %s\n", strerror(errno)); return 1; }
	if (bpf_object__load(o)) { printf("LOAD REJECTED\n"); return 1; }
	printf("LOADED AND VERIFIED\n");
	bpf_object__close(o);
	return 0;
}
