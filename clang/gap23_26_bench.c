// Adversarial reproducer & profiler for SPEC.md Gap 23 (I-cache / far-code
// DoS) and Gap 26 (JIT code buffer expansion / OOM).
//
// Build: cc -O2 -o /tmp/gap23_26_bench clang/gap23_26_bench.c -lpthread
// Run:   /tmp/gap23_26_bench

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "nanobend.c"

static double now_sec(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

// High-expansion NanoBend file (~target_bytes) using nested pairs & sum
// matching to push emitted x86-64/arm64 bytes per source byte (Gap 26).
static char* make_high_expansion_file(u32 idx, u32 target_bytes) {
  size_t cap = target_bytes + 4096;
  char*  buf = malloc(cap);
  size_t len = (size_t)snprintf(buf, cap,
    "P=U64&U64;Q=P&P;R=Q&Q;S=R&R;\n");
  u32 f = 0;
  while (len + 120 < target_bytes) {
    len += (size_t)snprintf(buf + len, cap - len,
      "f%u_%u:U64→S=λ+x.((((x,x),(x,x)),((x,x),(x,x))),(((x,x),(x,x)),((x,x),(x,x))));\n",
      idx, f);
    f++;
  }
  return buf;
}

// Builds a Book file of ~pad_fns high-expansion dummy functions followed by
// `g<idx> : U64 → U64` calling `@next_entry`, pushing successive `g` entries
// far apart in CODE[] to thrash L1I/L2/L3 caches (Gap 23).
static char* make_far_hop_file(u32 idx, u32 pad_fns, u32 next_entry) {
  size_t cap = (size_t)pad_fns * 100 + 512;
  char*  buf = malloc(cap);
  size_t len = (size_t)snprintf(buf, cap,
    "P=U64&U64;Q=P&P;R=Q&Q;S=R&R;\n");
  for (u32 i = 0; i < pad_fns; i++) {
    len += (size_t)snprintf(buf + len, cap - len,
      "p%u_%u:U64→S=λ+x.((((x,x),(x,x)),((x,x),(x,x))),(((x,x),(x,x)),((x,x),(x,x))));\n",
      idx, i);
  }
  if (next_entry == 0) {
    len += (size_t)snprintf(buf + len, cap - len,
      "g%u:U64→U64=λx.[x+1];\n", idx);
  } else {
    len += (size_t)snprintf(buf + len, cap - len,
      "g%u:U64→U64=λx.@%u([x+1]);\n", idx, next_entry);
  }
  return buf;
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  book_init();

  // --- Test 1: Gap 26 — High-expansion 226 x 15.1KB file load ---
  printf("=== Gap 26: High-expansion JIT code ratio & 226 x 15.1KB load ===\n");
  u32    n_files = 226;
  u32    first_entries[256];
  size_t total_src = 0;
  for (u32 i = 0; i < n_files; i++) {
    char* src = make_high_expansion_file(i, 15164);
    total_src += strlen(src);
    first_entries[i] = BOOK_LEN + 4; // skip 4 type aliases P, Q, R, S
    if (!book_load(src)) {
      fprintf(stderr, "book_load failed at file %u: %s\n", i, WHY);
      return 1;
    }
  }
  size_t bcap = n_files * 32 + 512;
  char*  body = malloc(bcap);
  size_t blen = (size_t)snprintf(body, bcap, "main:U64→U64=λ+x.");
  for (u32 i = 0; i < n_files; i++) {
    blen += (size_t)snprintf(body + blen, bcap - blen,
      "(λ-_.%s)(@%u(x))", i + 1 == n_files ? "x" : "", first_entries[i]);
    break;
  }
  // Simpler: chain via helper taking first_entries' types (U64 -> S):
  // call each @first_entries[i](x) inside a tuple/sink.
  blen = (size_t)snprintf(body, bcap, "sink:U64&U64→U64=λ!λ-a.λb.b;\n");
  // Actually each file has its own S, so add a U64->U64 wrapper per file?
  // Better: call @first_entries[i](x) by matching it with λ-s.
  free(body);

  // Measure per-file expansion directly via def_code() across all 226 files.
  heap_back();
  FUEL = (u64)1 << 28;
  u32    here0 = HERE;
  double t0    = now_sec();
  u32    loaded = 0;
  for (u32 i = 0; i < n_files; i++) {
    if (!def_code(first_entries[i])) {
      break;
    }
    loaded++;
  }
  double dt        = now_sec() - t0;
  u32    emitted   = HERE - here0;
  u64    work_used = ((u64)1 << 28) - FUEL;
  printf("loaded %u / %u files (~15.1KB each): why='%s'\n",
         loaded, n_files, loaded == n_files ? "ok" : WHY);
  printf("  src_bytes=%zu  jit_bytes=%u (%.2f MB)  ratio=%.2f B/src_B  code_most_pct=%.2f%%\n",
         total_src, emitted, (double)emitted / (1024.0 * 1024.0),
         (double)emitted / (double)total_src,
         100.0 * (double)emitted / (double)CODE_MOST);
  printf("  load_time=%.3f s  load_work=%llu / %llu\n\n",
         dt, (unsigned long long)work_used, (unsigned long long)((u64)1 << 28));

  // --- Test 2: Gap 23 — Far-apart call chain (I-cache thrash at 2^28 work) ---
  printf("=== Gap 23: Far-apart call chain (I-cache thrash at 2^28 work) ===\n");
  // Test 2a (small, honest: 4 hops) vs Test 2b (far-call thrash: 220 hops)
  u32 chain_lens[2] = {4, 220};
  for (int t = 0; t < 2; t++) {
    u32 chain_len  = chain_lens[t];
    u32 prev_entry = 0;
    for (u32 i = 0; i < chain_len; i++) {
      char* src = make_far_hop_file((u32)(1000 + t * 500 + i), 150, prev_entry);
      if (!book_load(src)) {
        fprintf(stderr, "book_load pad failed at %u: %s\n", i, WHY);
        return 1;
      }
      prev_entry = BOOK_LEN - 1;
    }
    char driver[512];
    snprintf(driver, sizeof driver,
      "go:(⊤|⊤)&U64→U64=λ!λ{-:λ$λx.loop([x-1]);+:λ$λx.x;};\n"
      "loop:U64→U64=λ+x.go([x==0],@%u(x));\n"
      "main:U64→U64=λx.loop(x);\n",
      prev_entry);

    heap_back();
    FUEL          = (u64)1 << 28;
    t0            = now_sec();
    u8* entry     = NULL;
    Def last      = {0};
    int ok        = body_load(driver, &entry, &last);
    double t_load = now_sec() - t0;
    u32 jit_span  = HERE - FROM;
    u64 fuel_after_load = FUEL;
    Val out       = 0;
    double t1     = now_sec();
    int ran       = ok ? fun_call(entry, 10000000ULL, &out) : 0;
    double t_run  = now_sec() - t1;
    double ns_per_work = (fuel_after_load > FUEL)
      ? (t_run * 1e9) / (double)(fuel_after_load - FUEL) : 0.0;
    printf("chain (%3u hops, jit_span=%5.2f MB): load_ok=%d why='%s'\n",
           chain_len, (double)jit_span / (1024.0 * 1024.0), ok, ok ? (ran ? "ok" : WHY) : WHY);
    printf("  load=%.3fs  run=%.3fs  total=%.3fs  run_work=%llu  ns/work=%.2f\n",
           t_load, t_run, t_load + t_run,
           (unsigned long long)(fuel_after_load - FUEL), ns_per_work);
  }
  return 0;
}
