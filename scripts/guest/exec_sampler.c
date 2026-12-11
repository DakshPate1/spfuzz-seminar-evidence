/* exec_sampler.c (2026-11-22): AFL++ 4.10c custom-mutator library that implements ONLY init, post_process and deinit.
   It never changes an input: post_process returns the same buffer and size. Every Nth input that AFL++ writes for
   execution (write_to_testcase, incl. calibration and trimming writes) is saved unchanged as SPFUZZ_SAMPLE_DIR/id-<index>,
   where index counts post_process calls from 0, so index 0, N, 2N, ... are saved. Once SPFUZZ_SAMPLE_MAX_MB would be
   exceeded, saving stops and an empty hidden marker .cap-<index> is written (replay skips dotfiles). Without afl_custom_fuzz AFL++ skips the custom
   stage and goes straight to havoc (afl-fuzz-one.c), so fuzzing itself is unchanged. Known edge: AFL++ skips running
   an input whose post-processed size is 0, so a 0-byte input is not executed while this library is loaded.
   Purpose: coverage over EXECUTED inputs (paper section 6.3) instead of the retained queue. Same library for every fuzzer.
   Build in the guest: cc -O2 -shared -fPIC -o exec_sampler.so exec_sampler.c */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
  unsigned long long calls, every, saved, bytes, cap;
  int capped;
  char dir[512];
} sampler_t;

void *afl_custom_init(void *afl, unsigned int seed) {
  const char *d = getenv("SPFUZZ_SAMPLE_DIR"), *e = getenv("SPFUZZ_SAMPLE_EVERY"), *m = getenv("SPFUZZ_SAMPLE_MAX_MB");
  sampler_t *s = calloc(1, sizeof(sampler_t));
  (void)afl;
  (void)seed;
  if (!s || !d || !e || !m || strlen(d) >= sizeof(s->dir) - 40) {
    fprintf(stderr, "exec_sampler: SPFUZZ_SAMPLE_DIR, SPFUZZ_SAMPLE_EVERY and SPFUZZ_SAMPLE_MAX_MB are required\n");
    exit(1);
  }
  strcpy(s->dir, d);
  s->every = strtoull(e, NULL, 10);
  s->cap = strtoull(m, NULL, 10) << 20;
  if (!s->every || !s->cap) {
    fprintf(stderr, "exec_sampler: EVERY and MAX_MB must be positive\n");
    exit(1);
  }
  return s;
}

static void save(sampler_t *s, const uint8_t *buf, size_t size, unsigned long long index) {
  char path[600];
  int fd;
  size_t done = 0;
  snprintf(path, sizeof(path), "%s/id-%012llu", s->dir, index);
  fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) return;
  while (done < size) {
    ssize_t n = write(fd, buf + done, size - done);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    done += (size_t)n;
  }
  close(fd);
  s->saved++;
  s->bytes += size;
}

size_t afl_custom_post_process(void *data, uint8_t *buf, size_t size, uint8_t **out_buf) {
  sampler_t *s = data;
  unsigned long long index = s->calls++;
  *out_buf = buf;
  if (!s->capped && index % s->every == 0) {
    if (s->bytes + size > s->cap) {
      char path[600];
      int fd;
      s->capped = 1;
      snprintf(path, sizeof(path), "%s/.cap-%012llu", s->dir, index);
      fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
      if (fd >= 0) close(fd);
    } else {
      save(s, buf, size, index);
    }
  }
  return size;
}

void afl_custom_deinit(void *data) { free(data); }
