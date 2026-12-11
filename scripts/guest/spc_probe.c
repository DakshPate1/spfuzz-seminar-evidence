/* spc_probe.c - run ONE input through the real NoDrop channel and the (patched) SPC feedback code of
 * SPFuzz++/include/forkserver-sys.h, then dump the exact bitmap. Replaces the broken afl-showmap path.
 * Same sequence as the forkserver loop: handleInfoStrmInit(), fork+exec the target, waitpid, InfoStrm().
 * usage: spc_probe MAPFILE TARGET [ARGS...]   TARGET must be named toTest so NoDrop traces it.
 * Build with the same -D switches as the fuzzer variant it describes. Run with a ./logs directory in cwd. */
#include "forkserver-sys.h"

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: spc_probe MAPFILE TARGET [ARGS...]\n");
    return 2;
  }
  device_fd = open(NOD_IOCTL_PATH, O_RDWR);
  if (device_fd < 0) {
    perror("open " NOD_IOCTL_PATH);
    return 3;
  }
  size_t size = (size_t)MAP_SIZE + 4096;  /* slack so the released full-trace index MAP_SIZE (one past the map) is visible */
  afl_area_ptr = calloc(1, size);
  if (!afl_area_ptr) return 4;
  handleInfoStrmInit();
  pid_t pid = fork();
  if (pid < 0) return 5;
  if (pid == 0) {
    int fd = open("/dev/null", O_RDWR);
    if (fd >= 0) {
      dup2(fd, 1);
      dup2(fd, 2);
    }
    /* Same environment as the harness (scripts/experiments/run.py) plus what AFL sets in the forkserver child:
     * a different environment (e.g. a UTF-8 locale) adds syscalls and changes the trace. */
    char *envp[] = {"PATH=/usr/bin:/bin", "HOME=/tmp", "LANG=C", "AFL_SKIP_BIN_CHECK=1", "LD_BIND_NOW=1", NULL};
    execve(argv[2], argv + 2, envp);
    _exit(127);
  }
  int status = 0;
  if (waitpid(pid, &status, 0) < 0) return 6;
  InfoStrm();
  FILE *f = fopen(argv[1], "w");
  if (!f) return 7;
  for (size_t i = 0; i < size; ++i)
    if (afl_area_ptr[i]) fprintf(f, "%zu:%u\n", i, (unsigned)afl_area_ptr[i]);
  fprintf(f, "# status %d window=%d full=%d grams_n=%d\n", status, SPC_USE_WINDOW, SPC_USE_FULL, GRAMS_N);
  fprintf(f, "# events %d total_length %llu\n", current_index, total_length);
  fclose(f);
  return 0;
}
