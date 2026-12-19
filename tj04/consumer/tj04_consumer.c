/*
 * tj04_consumer.c - TJ-04 minimal consumer (laboratory candidate, PASO 35B)
 *
 * Consumes products/turbojpeg-static.lib (libjpeg-turbo 3.2.1, run
 * 50132776464) as preserved in evidence 108. Windows x64, Release, /MD.
 * Laboratory validation only: not for production, not for integration.
 *
 * TurboJPEG functions used:
 *   required by the R4 controller (APIS): tjInitCompress, tjInitDecompress,
 *     tjDestroy, tjBufSize, tjCompress2, tjDecompress2, tjDecompressHeader3
 *   approved additions (D00-TJ04-PREP-ACT-01): tjGetErrorStr2,
 *     tjGetErrorCode, tj3Set
 *   tjFree: only in "compress ... tj" mode, to release a buffer that
 *     TurboJPEG itself allocated (no allocator mixing).
 *
 * Every invocation prints exactly one JSON object (one line) on stdout.
 * Exit codes: 0 OK, 10 TJ warning, 11 TJ fatal, 20 rejected by consumer
 * pre-check (library not called for that step), 30 canary violation,
 * 40 usage error, 50 internal consumer error.
 *
 * Usage:
 *   tj04_consumer info
 *   tj04_consumer decode <in.jpg> <out.raw|-> <PF> <FLAGS> <maxpixels>
 *                        <maxmemoryMB> <scanlimit> <repeat> <on|off>
 *   tj04_consumer compress <w> <h> <PF> <SAMP> <quality> <FLAGS> <out.jpg|->
 *                          <own|tj>
 *   tj04_consumer bufsize <w> <h> <samp-int>
 *   tj04_consumer handles
 *   tj04_consumer memprobe <MiB>     (harness probe, no TurboJPEG call)
 *   tj04_consumer spin <seconds>     (harness probe, no TurboJPEG call)
 * PF: RGB BGR RGBX BGRX XBGR XRGB GRAY RGBA BGRA ABGR ARGB CMYK
 * SAMP: 444 422 420 GRAY 440 411 441 410
 * FLAGS: NONE or '+'-joined subset of ACCURATEDCT FASTDCT FASTUPSAMPLE
 *        STOPONWARNING BOTTOMUP PROGRESSIVE. NOREALLOC is set internally in
 *        "own" mode only. LIMITSCANS and FORCE* flags are refused: in 3.2.1
 *        processFlags() would override TJPARAM_SCANLIMIT (500) or the SIMD
 *        environment (src/turbojpeg.c 568-595).
 *
 * R4 rectification (D00-TJ04-FUNCTIONAL-R3-PRESERVE-RECT-R4-ACT-01,
 * AUT-TJ04-PREP-RECT-R4-001; prepared without compiling or running it):
 *   - "handles": every misuse check runs on its own fresh instance, destroyed
 *     right after the check, so no instance is reused after one of its calls
 *     failed (turbojpeg.h 1948-1950, turbojpeg.c 2016-2019). The error code
 *     and string are printed only when the checked call returned -1, so no
 *     stale message of an earlier call is reported (turbojpeg.c 351-359,
 *     708-717).
 *   - H12/H12B keep the historical SOI+EOI input (tables-only datastream);
 *     H13/H13B use a real truncation inside SOF0; H14-H16 are deterministic
 *     header-only fixtures (4:2:0 control, 4:1:0, 2:4).
 *   - "compress ... own" also prints canaries_ok and buffer_owner_unchanged.
 *   No TurboJPEG function is added to the set listed above.
 */

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#define PSAPI_VERSION 2
#include <windows.h>
#include <psapi.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "turbojpeg.h"

#if defined(DLLDEFINE)
#error "DLLDEFINE must not be defined: static linkage only"
#endif
#if !defined(_M_X64)
#error "x64 only"
#endif
#if !defined(_DLL)
#error "/MD required"
#endif
#if defined(_DEBUG)
#error "Release only"
#endif
#if TURBOJPEG_VERSION_NUMBER != 3002000
#error "unexpected turbojpeg.h version"
#endif

#ifndef PF_AVX2_INSTRUCTIONS_AVAILABLE
#define PF_AVX2_INSTRUCTIONS_AVAILABLE 40
#endif

enum {
  EX_OK = 0, EX_TJ_WARNING = 10, EX_TJ_FATAL = 11, EX_REJECTED = 20,
  EX_CANARY = 30, EX_USAGE = 40, EX_INTERNAL = 50
};

#define MAX_INPUT_BYTES   (64ull * 1024ull * 1024ull)
#define MAX_OUTPUT_BYTES  (128ull * 1024ull * 1024ull)
#define MAX_COMPRESS_PIXELS 16777216ull
#define MAX_REPEAT        1000
#define CANARY_BYTES      64
#define CANARY_LOW        0xA5
#define CANARY_HIGH       0x5A

typedef struct { const char *name; int value; } NamedInt;

static const NamedInt PF_NAMES[] = {
  { "RGB", TJPF_RGB }, { "BGR", TJPF_BGR }, { "RGBX", TJPF_RGBX },
  { "BGRX", TJPF_BGRX }, { "XBGR", TJPF_XBGR }, { "XRGB", TJPF_XRGB },
  { "GRAY", TJPF_GRAY }, { "RGBA", TJPF_RGBA }, { "BGRA", TJPF_BGRA },
  { "ABGR", TJPF_ABGR }, { "ARGB", TJPF_ARGB }, { "CMYK", TJPF_CMYK }
};

static const NamedInt SAMP_NAMES[] = {
  { "444", TJSAMP_444 }, { "422", TJSAMP_422 }, { "420", TJSAMP_420 },
  { "GRAY", TJSAMP_GRAY }, { "440", TJSAMP_440 }, { "411", TJSAMP_411 },
  { "441", TJSAMP_441 }, { "410", TJSAMP_410 }
};

static const NamedInt FLAG_NAMES[] = {
  { "ACCURATEDCT", TJFLAG_ACCURATEDCT }, { "FASTDCT", TJFLAG_FASTDCT },
  { "FASTUPSAMPLE", TJFLAG_FASTUPSAMPLE },
  { "STOPONWARNING", TJFLAG_STOPONWARNING }, { "BOTTOMUP", TJFLAG_BOTTOMUP },
  { "PROGRESSIVE", TJFLAG_PROGRESSIVE }
};

typedef struct {
  unsigned char *base;
  unsigned char *data;
  size_t size;
} Guarded;

/* ------------------------------------------------------------------ */
/* JSON output                                                         */

static void put_escaped(const char *s)
{
  putchar('"');
  if (s != NULL) {
    for (; *s != '\0'; s++) {
      unsigned char ch = (unsigned char)*s;
      if (ch == '"' || ch == '\\') {
        putchar('\\');
        putchar(ch);
      } else if (ch < 0x20 || ch > 0x7e) {
        printf("\\u%04x", (unsigned int)ch);
      } else {
        putchar(ch);
      }
    }
  }
  putchar('"');
}

static void put_key_str(const char *key, const char *val)
{
  printf(",\"%s\":", key);
  put_escaped(val);
}

/* Reads and clears the instance error (tjGetErrorStr2 clears the instance
   flag, so it is read exactly once per failed call). */
static int put_tj_error(const char *prefix, tjhandle h)
{
  /* 3.2.1: code reads jerr.warning; the message clears isInstanceError. */
  const int code = tjGetErrorCode(h);
  printf(",\"%s_error_code\":%d", prefix, code);
  printf(",\"%s_error\":", prefix);
  put_escaped(tjGetErrorStr2(h));
  return code == TJERR_WARNING ? EX_TJ_WARNING : EX_TJ_FATAL;
}

static const char *status_name(int ex)
{
  switch (ex) {
  case EX_OK: return "OK";
  case EX_TJ_WARNING: return "TJ_WARNING";
  case EX_TJ_FATAL: return "TJ_FATAL";
  case EX_REJECTED: return "REJECTED";
  case EX_CANARY: return "CANARY_VIOLATION";
  case EX_USAGE: return "USAGE";
  default: return "INTERNAL";
  }
}

static int finish(int ex)
{
  put_key_str("status", status_name(ex));
  printf(",\"exit_code\":%d}\n", ex);
  fflush(stdout);
  return ex;
}

/* ------------------------------------------------------------------ */
/* Parsing                                                             */

static int parse_ll(const char *s, long long lo, long long hi, long long *out)
{
  char *end = NULL;
  long long v;

  if (s == NULL || *s == '\0') return 0;
  errno = 0;
  v = strtoll(s, &end, 10);
  if (errno != 0 || end == s || *end != '\0' || v < lo || v > hi) return 0;
  *out = v;
  return 1;
}

static int parse_int(const char *s, int lo, int hi, int *out)
{
  long long v;

  if (!parse_ll(s, (long long)lo, (long long)hi, &v)) return 0;
  *out = (int)v;
  return 1;
}

static int lookup(const NamedInt *table, size_t n, const char *name, int *out)
{
  size_t i;

  for (i = 0; i < n; i++) {
    if (strcmp(table[i].name, name) == 0) {
      *out = table[i].value;
      return 1;
    }
  }
  return 0;
}

static int parse_flags(const char *s, int *out)
{
  char buf[160];
  char *ctx = NULL;
  char *tok;
  int flags = 0;

  if (s == NULL) return 0;
  if (strcmp(s, "NONE") == 0) {
    *out = 0;
    return 1;
  }
  if (strncpy_s(buf, sizeof(buf), s, _TRUNCATE) != 0) return 0;
  if (strlen(s) >= sizeof(buf)) return 0;
  tok = strtok_s(buf, "+", &ctx);
  while (tok != NULL) {
    int f;
    if (!lookup(FLAG_NAMES, sizeof(FLAG_NAMES) / sizeof(FLAG_NAMES[0]), tok,
                &f))
      return 0;
    flags |= f;
    tok = strtok_s(NULL, "+", &ctx);
  }
  *out = flags;
  return 1;
}

/* ------------------------------------------------------------------ */
/* Files and guarded buffers                                           */

static int read_file(const char *path, unsigned char **buf, size_t *size)
{
  FILE *f = NULL;
  long long len;
  unsigned char *p;
  size_t alloc;

  *buf = NULL;
  *size = 0;
  if (fopen_s(&f, path, "rb") != 0 || f == NULL) return 0;
  if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
  len = _ftelli64(f);
  if (len < 0 || (unsigned long long)len > MAX_INPUT_BYTES) {
    fclose(f);
    return -1;
  }
  if (_fseeki64(f, 0, SEEK_SET) != 0) { fclose(f); return 0; }
  alloc = (len == 0) ? 1 : (size_t)len;
  p = (unsigned char *)malloc(alloc);
  if (p == NULL) { fclose(f); return 0; }
  if (len > 0 && fread(p, 1, (size_t)len, f) != (size_t)len) {
    free(p);
    fclose(f);
    return 0;
  }
  fclose(f);
  *buf = p;
  *size = (size_t)len;
  return 1;
}

static int write_file(const char *path, const unsigned char *buf, size_t size)
{
  FILE *f = NULL;
  int ok;

  if (strcmp(path, "-") == 0) return 1;
  if (fopen_s(&f, path, "wb") != 0 || f == NULL) return 0;
  ok = (size == 0) || (fwrite(buf, 1, size, f) == size);
  if (fclose(f) != 0) ok = 0;
  return ok;
}

static int guarded_alloc(Guarded *g, size_t size)
{
  size_t total;

  g->base = NULL;
  g->data = NULL;
  g->size = 0;
  if (size > SIZE_MAX - 2 * (size_t)CANARY_BYTES) return 0;
  total = size + 2 * (size_t)CANARY_BYTES;
  g->base = (unsigned char *)malloc(total);
  if (g->base == NULL) return 0;
  memset(g->base, CANARY_LOW, CANARY_BYTES);
  memset(g->base + CANARY_BYTES, 0, size);
  memset(g->base + CANARY_BYTES + size, CANARY_HIGH, CANARY_BYTES);
  g->data = g->base + CANARY_BYTES;
  g->size = size;
  return 1;
}

static int guarded_ok(const Guarded *g)
{
  size_t i;

  for (i = 0; i < (size_t)CANARY_BYTES; i++) {
    if (g->base[i] != CANARY_LOW) return 0;
    if (g->base[CANARY_BYTES + g->size + i] != CANARY_HIGH) return 0;
  }
  return 1;
}

static void guarded_free(Guarded *g)
{
  free(g->base);
  g->base = NULL;
  g->data = NULL;
  g->size = 0;
}

/* FNV-1a 64: in-process repeatability check only (not a security hash;
   the controller computes SHA-256 of written outputs). */
static unsigned long long fnv1a64(const unsigned char *p, size_t n)
{
  unsigned long long h = 14695981039346656037ull;
  size_t i;

  for (i = 0; i < n; i++) {
    h ^= (unsigned long long)p[i];
    h *= 1099511628211ull;
  }
  return h;
}

static void put_memory(const char *prefix)
{
  PROCESS_MEMORY_COUNTERS_EX pmc;

  memset(&pmc, 0, sizeof(pmc));
  pmc.cb = (DWORD)sizeof(pmc);
  if (GetProcessMemoryInfo(GetCurrentProcess(),
                           (PROCESS_MEMORY_COUNTERS *)&pmc,
                           (DWORD)sizeof(pmc))) {
    printf(",\"%s_private_bytes\":%llu,\"%s_working_set\":%llu"
           ",\"%s_peak_working_set\":%llu,\"%s_pagefile_usage\":%llu"
           ",\"%s_peak_pagefile_usage\":%llu",
           prefix, (unsigned long long)pmc.PrivateUsage,
           prefix, (unsigned long long)pmc.WorkingSetSize,
           prefix, (unsigned long long)pmc.PeakWorkingSetSize,
           prefix, (unsigned long long)pmc.PagefileUsage,
           prefix, (unsigned long long)pmc.PeakPagefileUsage);
  } else {
    printf(",\"%s_memory_query\":false", prefix);
  }
}

/* Loaded modules of this process: runtime evidence of effective and
   transitive dependencies (compared against tj04_control). */
static void put_modules(void)
{
  HMODULE mods[256];
  DWORD needed = 0, i, count = 0;
  char path[MAX_PATH];

  printf(",\"modules\":[");
  if (EnumProcessModules(GetCurrentProcess(), mods, (DWORD)sizeof(mods),
                         &needed)) {
    count = needed / (DWORD)sizeof(HMODULE);
    if (count > 256) count = 256;
    for (i = 0; i < count; i++) {
      DWORD n = GetModuleFileNameA(mods[i], path, (DWORD)sizeof(path));
      if (i > 0) putchar(',');
      if (n == 0 || n >= (DWORD)sizeof(path)) put_escaped("?");
      else put_escaped(path);
    }
  }
  printf("],\"modules_reported\":%lu,\"modules_total\":%lu",
         (unsigned long)count,
         (unsigned long)(needed / (DWORD)sizeof(HMODULE)));
}

/* ------------------------------------------------------------------ */
/* info                                                                */

static int cmd_info(void)
{
  PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY cfg;
  PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY ss;
  PROCESS_MITIGATION_ASLR_POLICY aslr;
  char env[8];
  size_t envlen = 0;
  BOOL ok;

  printf("{\"tool\":\"tj04_consumer\",\"mode\":\"info\"");
  printf(",\"turbojpeg_version_number\":%d", TURBOJPEG_VERSION_NUMBER);
  printf(",\"sizeof_tjhandle\":%u,\"sizeof_int\":%u"
         ",\"sizeof_unsigned_long\":%u,\"sizeof_size_t\":%u",
         (unsigned int)sizeof(tjhandle), (unsigned int)sizeof(int),
         (unsigned int)sizeof(unsigned long), (unsigned int)sizeof(size_t));
  printf(",\"tj_numpf\":%d,\"tj_numsamp\":%d", TJ_NUMPF, TJ_NUMSAMP);
  printf(",\"msc_ver\":%d,\"msc_full_ver\":%d", _MSC_VER, _MSC_FULL_VER);

  memset(&cfg, 0, sizeof(cfg));
  ok = GetProcessMitigationPolicy(GetCurrentProcess(),
                                  ProcessControlFlowGuardPolicy, &cfg,
                                  sizeof(cfg));
  printf(",\"cfg_query\":%s,\"cfg_enabled\":%u,\"cfg_strict\":%u",
         ok ? "true" : "false", (unsigned int)cfg.EnableControlFlowGuard,
         (unsigned int)cfg.StrictMode);

  memset(&ss, 0, sizeof(ss));
  ok = GetProcessMitigationPolicy(GetCurrentProcess(),
                                  ProcessUserShadowStackPolicy, &ss,
                                  sizeof(ss));
  printf(",\"shadow_stack_query\":%s,\"shadow_stack_enabled\":%u"
         ",\"shadow_stack_audit\":%u,\"shadow_stack_strict\":%u",
         ok ? "true" : "false", (unsigned int)ss.EnableUserShadowStack,
         (unsigned int)ss.AuditUserShadowStack,
         (unsigned int)ss.EnableUserShadowStackStrictMode);

  memset(&aslr, 0, sizeof(aslr));
  ok = GetProcessMitigationPolicy(GetCurrentProcess(), ProcessASLRPolicy,
                                  &aslr, sizeof(aslr));
  printf(",\"aslr_query\":%s,\"aslr_bottom_up\":%u,\"aslr_high_entropy\":%u"
         ",\"aslr_force_relocate\":%u",
         ok ? "true" : "false", (unsigned int)aslr.EnableBottomUpRandomization,
         (unsigned int)aslr.EnableHighEntropy,
         (unsigned int)aslr.EnableForceRelocateImages);

  printf(",\"cpu_sse2\":%s,\"cpu_avx2\":%s",
         IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE) ?
         "true" : "false",
         IsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE) ?
         "true" : "false");

  memset(env, 0, sizeof(env));
  if (getenv_s(&envlen, env, sizeof(env), "JSIMD_FORCENONE") == 0 &&
      envlen > 0)
    put_key_str("env_jsimd_forcenone", env);
  else
    put_key_str("env_jsimd_forcenone", "");
  put_modules();
  put_memory("mem");
  return finish(EX_OK);
}

/* ------------------------------------------------------------------ */
/* decode                                                              */

static int set_limit(tjhandle h, int param, int value, const char *name)
{
  if (tj3Set(h, param, value) != 0) {
    put_key_str("failed_step", name);
    return put_tj_error("tj", h);
  }
  return EX_OK;
}

static int cmd_decode(int argc, char **argv)
{
  unsigned char *in = NULL;
  size_t insize = 0;
  int pf = 0, flags = 0, maxmem = 0, scanlimit = 0, repeat = 0, iter, r;
  int precheck = 1;
  long long maxpixels = 0;
  int ex = EX_OK;
  unsigned long long first_hash = 0, timing_ticks = 0;
  int repeat_consistent = 1;
  LARGE_INTEGER freq;

  printf("{\"tool\":\"tj04_consumer\",\"mode\":\"decode\"");
  if (argc != 11 ||
      !lookup(PF_NAMES, sizeof(PF_NAMES) / sizeof(PF_NAMES[0]), argv[4],
              &pf) ||
      !parse_flags(argv[5], &flags) ||
      !parse_ll(argv[6], 0, INT_MAX, &maxpixels) ||
      !parse_int(argv[7], 0, 4096, &maxmem) ||
      !parse_int(argv[8], 0, 100000, &scanlimit) ||
      !parse_int(argv[9], 1, MAX_REPEAT, &repeat))
    return finish(EX_USAGE);
  /* "off" disables only the consumer-side pixel-count pre-check, so that the
     library's own TJPARAM_MAXPIXELS enforcement can be observed. The byte
     caps (pitch <= INT_MAX, output <= MAX_OUTPUT_BYTES) always apply. */
  if (strcmp(argv[10], "on") == 0) precheck = 1;
  else if (strcmp(argv[10], "off") == 0) precheck = 0;
  else return finish(EX_USAGE);
  printf(",\"consumer_pixel_precheck\":%s", precheck ? "true" : "false");

  r = read_file(argv[2], &in, &insize);
  if (r < 0) {
    put_key_str("reason", "input exceeds consumer input cap");
    return finish(EX_REJECTED);
  }
  if (r == 0) {
    put_key_str("reason", "cannot read input");
    return finish(EX_INTERNAL);
  }
  printf(",\"input_bytes\":%llu", (unsigned long long)insize);
  if (!QueryPerformanceFrequency(&freq)) freq.QuadPart = 0;

  for (iter = 0; iter < repeat && ex == EX_OK; iter++) {
    tjhandle h;
    int w = 0, hgt = 0, samp = 0, cs = 0, rc;
    unsigned long long pixels, pitch64, total64;
    Guarded g;
    LARGE_INTEGER t0, t1;

    h = tjInitDecompress();
    if (h == NULL) {
      put_key_str("failed_step", "tjInitDecompress");
      put_key_str("tj_error", tjGetErrorStr2(NULL));
      ex = EX_TJ_FATAL;
      break;
    }
    ex = set_limit(h, TJPARAM_MAXPIXELS, (int)maxpixels, "tj3Set_MAXPIXELS");
    if (ex == EX_OK) ex = set_limit(h, TJPARAM_MAXMEMORY, maxmem, "tj3Set_MAXMEMORY");
    if (ex == EX_OK) ex = set_limit(h, TJPARAM_SCANLIMIT, scanlimit, "tj3Set_SCANLIMIT");
    if (ex != EX_OK) {
      tjDestroy(h);
      break;
    }

    rc = tjDecompressHeader3(h, in, (unsigned long)insize, &w, &hgt, &samp,
                             &cs);
    if (iter == 0)
      printf(",\"header_rc\":%d,\"width\":%d,\"height\":%d,\"subsamp\":%d"
             ",\"colorspace\":%d", rc, w, hgt, samp, cs);
    if (rc != 0) {
      put_key_str("failed_step", "tjDecompressHeader3");
      ex = put_tj_error("tj", h);
      tjDestroy(h);
      break;
    }

    /* Consumer pre-checks: all before any output allocation. */
    if (w <= 0 || hgt <= 0) {
      put_key_str("reason", "non-positive dimensions");
      tjDestroy(h);
      ex = EX_REJECTED;
      break;
    }
    pixels = (unsigned long long)w * (unsigned long long)hgt;
    pitch64 = (unsigned long long)w * (unsigned long long)tjPixelSize[pf];
    total64 = pitch64 * (unsigned long long)hgt;
    if ((precheck && maxpixels > 0 &&
         pixels > (unsigned long long)maxpixels) ||
        pitch64 > (unsigned long long)INT_MAX || total64 > MAX_OUTPUT_BYTES) {
      put_key_str("reason", "dimensions exceed consumer limits");
      printf(",\"pixels\":%llu,\"output_bytes_required\":%llu", pixels,
             total64);
      tjDestroy(h);
      ex = EX_REJECTED;
      break;
    }
    if (!guarded_alloc(&g, (size_t)total64)) {
      put_key_str("reason", "output allocation failed");
      tjDestroy(h);
      ex = EX_INTERNAL;
      break;
    }

    QueryPerformanceCounter(&t0);
    rc = tjDecompress2(h, in, (unsigned long)insize, g.data, w, (int)pitch64,
                       hgt, pf, flags);
    QueryPerformanceCounter(&t1);
    timing_ticks += (unsigned long long)(t1.QuadPart - t0.QuadPart);

    if (!guarded_ok(&g)) {
      put_key_str("failed_step", "canary");
      guarded_free(&g);
      tjDestroy(h);
      ex = EX_CANARY;
      break;
    }
    if (rc != 0) {
      printf(",\"decompress_rc\":%d,\"canaries_ok\":true", rc);
      ex = put_tj_error("tj", h);
      if (flags & TJFLAG_STOPONWARNING) {
        printf(",\"decode_interrupted\":true,\"output_complete\":false");
        /* The decoder can stop before filling the image. Keep no pixels. */
      } else if (ex == EX_TJ_WARNING && iter == 0) {
        printf(",\"output_complete\":false,\"output_bytes\":%llu,"
               "\"output_fnv1a64\":\"%016llx\"", total64, fnv1a64(g.data, g.size));
        if (!write_file(argv[3], g.data, g.size)) ex = EX_INTERNAL;
      }
      guarded_free(&g);
      tjDestroy(h);
      break;
    }

    if (iter == 0) {
      first_hash = fnv1a64(g.data, g.size);
      printf(",\"decompress_rc\":0,\"output_bytes\":%llu"
             ",\"output_fnv1a64\":\"%016llx\"", total64, first_hash);
      if (!write_file(argv[3], g.data, g.size)) {
        put_key_str("reason", "cannot write output");
        ex = EX_INTERNAL;
      }
      put_memory("mem_first");
    } else if (fnv1a64(g.data, g.size) != first_hash) {
      repeat_consistent = 0;
    }
    guarded_free(&g);
    if (tjDestroy(h) != 0) {
      put_key_str("failed_step", "tjDestroy");
      put_key_str("tj_error", tjGetErrorStr2(NULL));
      ex = EX_TJ_FATAL;
    }
  }

  printf(",\"iterations_done\":%d,\"repeat_consistent\":%s", iter,
         repeat_consistent ? "true" : "false");
  if (freq.QuadPart > 0)
    printf(",\"decompress_microseconds_total\":%llu",
           timing_ticks * 1000000ull / (unsigned long long)freq.QuadPart);
  put_memory("mem_last");
  free(in);
  if (ex == EX_OK && !repeat_consistent) ex = EX_INTERNAL;
  return finish(ex);
}

/* ------------------------------------------------------------------ */
/* compress                                                            */

static void fill_pattern(unsigned char *p, int w, int h, int ps)
{
  int x, y, c;

  for (y = 0; y < h; y++)
    for (x = 0; x < w; x++)
      for (c = 0; c < ps; c++)
        p[((size_t)y * (size_t)w + (size_t)x) * (size_t)ps + (size_t)c] =
          (unsigned char)((x * 7 + y * 13 + c * 61 + ((x ^ y) & 31) * 3) &
                          0xFF);
}

static int cmd_compress(int argc, char **argv)
{
  int w = 0, hgt = 0, pf = 0, samp = 0, qual = 0, flags = 0, own = 0, rc;
  int ex = EX_OK;
  unsigned long long src64;
  unsigned char *src;
  tjhandle h;

  printf("{\"tool\":\"tj04_consumer\",\"mode\":\"compress\"");
  if (argc != 10 ||
      !parse_int(argv[2], 1, 65535, &w) || !parse_int(argv[3], 1, 65535, &hgt) ||
      !lookup(PF_NAMES, sizeof(PF_NAMES) / sizeof(PF_NAMES[0]), argv[4],
              &pf) ||
      !lookup(SAMP_NAMES, sizeof(SAMP_NAMES) / sizeof(SAMP_NAMES[0]), argv[5],
              &samp) ||
      !parse_int(argv[6], 1, 100, &qual) || !parse_flags(argv[7], &flags))
    return finish(EX_USAGE);
  if (strcmp(argv[9], "own") == 0) own = 1;
  else if (strcmp(argv[9], "tj") == 0) own = 0;
  else return finish(EX_USAGE);

  if ((unsigned long long)w * (unsigned long long)hgt > MAX_COMPRESS_PIXELS) {
    put_key_str("reason", "source exceeds consumer pixel limit");
    return finish(EX_REJECTED);
  }
  src64 = (unsigned long long)w * (unsigned long long)hgt *
          (unsigned long long)tjPixelSize[pf];
  if (src64 > MAX_OUTPUT_BYTES) {
    put_key_str("reason", "source exceeds consumer byte limit");
    return finish(EX_REJECTED);
  }
  src = (unsigned char *)malloc((size_t)src64);
  if (src == NULL) return finish(EX_INTERNAL);
  fill_pattern(src, w, hgt, tjPixelSize[pf]);

  h = tjInitCompress();
  if (h == NULL) {
    put_key_str("tj_error", tjGetErrorStr2(NULL));
    free(src);
    return finish(EX_TJ_FATAL);
  }

  if (own) {
    Guarded g;
    unsigned char *jb;
    unsigned long bs = tjBufSize(w, hgt, samp), js;

    if (bs == (unsigned long)-1) {
      put_key_str("failed_step", "tjBufSize");
      put_key_str("tj_error", tjGetErrorStr2(NULL));
      tjDestroy(h);
      free(src);
      return finish(EX_TJ_FATAL);
    }
    printf(",\"bufsize\":%lu", bs);
    if (!guarded_alloc(&g, (size_t)bs)) {
      tjDestroy(h);
      free(src);
      return finish(EX_INTERNAL);
    }
    jb = g.data;
    js = bs;
    rc = tjCompress2(h, src, w, 0, hgt, pf, &jb, &js, samp, qual,
                     flags | TJFLAG_NOREALLOC);
    printf(",\"compress_rc\":%d", rc);
    printf(",\"canaries_ok\":%s,\"buffer_owner_unchanged\":%s",
           guarded_ok(&g) ? "true" : "false",
           (jb == g.data && js <= bs) ? "true" : "false");
    if (!guarded_ok(&g)) {
      put_key_str("failed_step", "canary");
      ex = EX_CANARY;
    } else if (jb != g.data || js > bs) {
      put_key_str("failed_step", "buffer ownership");
      ex = EX_INTERNAL;
    } else if (rc != 0) {
      ex = put_tj_error("tj", h);
    } else {
      printf(",\"jpeg_bytes\":%lu,\"jpeg_fnv1a64\":\"%016llx\"", js,
             fnv1a64(jb, (size_t)js));
      if (!write_file(argv[8], jb, (size_t)js)) ex = EX_INTERNAL;
    }
    guarded_free(&g);
  } else {
    unsigned char *jb = NULL;
    unsigned long js = 0;

    if (flags & TJFLAG_NOREALLOC) {
      tjDestroy(h);
      free(src);
      return finish(EX_USAGE);
    }
    rc = tjCompress2(h, src, w, 0, hgt, pf, &jb, &js, samp, qual, flags);
    printf(",\"compress_rc\":%d", rc);
    if (rc != 0) {
      ex = put_tj_error("tj", h);
    } else if (jb == NULL) {
      ex = EX_INTERNAL;
    } else {
      printf(",\"jpeg_bytes\":%lu,\"jpeg_fnv1a64\":\"%016llx\"", js,
             fnv1a64(jb, (size_t)js));
      if (!write_file(argv[8], jb, (size_t)js)) ex = EX_INTERNAL;
    }
    if (jb != NULL) tjFree(jb);   /* allocated by TurboJPEG */
  }

  {
    int drc = tjDestroy(h);

    printf(",\"destroy_rc\":%d", drc);
    if (drc != 0) {
      put_key_str("cleanup_failed_step", "tjDestroy");
      if (ex == EX_OK) ex = EX_TJ_FATAL;
      else if (ex != EX_CANARY) ex = EX_INTERNAL;
    }
  }
  free(src);
  put_memory("mem_last");
  return finish(ex);
}

/* ------------------------------------------------------------------ */
/* bufsize                                                             */

static int cmd_bufsize(int argc, char **argv)
{
  int w = 0, hgt = 0, samp = 0;
  unsigned long bs;

  printf("{\"tool\":\"tj04_consumer\",\"mode\":\"bufsize\"");
  if (argc != 5 || !parse_int(argv[2], INT_MIN, INT_MAX, &w) ||
      !parse_int(argv[3], INT_MIN, INT_MAX, &hgt) ||
      !parse_int(argv[4], INT_MIN, INT_MAX, &samp))
    return finish(EX_USAGE);
  bs = tjBufSize(w, hgt, samp);
  printf(",\"bufsize\":%lu,\"is_error_value\":%s", bs,
         bs == (unsigned long)-1 ? "true" : "false");
  if (bs == (unsigned long)-1) {
    put_key_str("tj_error", tjGetErrorStr2(NULL));
    return finish(EX_TJ_FATAL);
  }
  return finish(EX_OK);
}

/* ------------------------------------------------------------------ */
/* handles: misuse checks; expectations live in the controller          */

/* Prints the error code and string only for a failed call (rc == -1), read
   once right after that call (tjGetErrorStr2 clears the instance flag). */
static void put_check_begin(const char *id, long long rc, tjhandle h,
                            int first)
{
  printf("%s{\"id\":\"%s\",\"rc\":%lld", first ? "" : ",", id, rc);
  if (rc == -1) {
    printf(",\"error_code\":%d,\"error\":", tjGetErrorCode(h));
    put_escaped(tjGetErrorStr2(h));
  } else {
    printf(",\"error_code\":null,\"error\":null");
  }
}

static void put_check(const char *id, long long rc, tjhandle h, int first)
{
  put_check_begin(id, rc, h, first);
  putchar('}');
}

static void put_init_failure(const char *id)
{
  printf(",{\"id\":\"%s\",\"rc\":null,\"init_failed\":true,\"error\":", id);
  put_escaped(tjGetErrorStr2(NULL));
  putchar('}');
}

typedef struct {
  int created, init_failures, destroy_failures;
} Lifecycle;

static tjhandle fresh_handle(int compress, Lifecycle *lc)
{
  tjhandle h = compress ? tjInitCompress() : tjInitDecompress();

  if (h == NULL) lc->init_failures++;
  else lc->created++;
  return h;
}

static void release_handle(tjhandle h, Lifecycle *lc)
{
  if (h != NULL && tjDestroy(h) != 0) lc->destroy_failures++;
}

/* One check on a fresh instance h_, destroyed afterwards. "call" is
   evaluated before put_check() reads the error state. Uses "lc" of the
   enclosing function. */
#define FRESH_CHECK(id, compress, call) do { \
    tjhandle h_ = fresh_handle((compress), &lc); \
    if (h_ == NULL) { \
      put_init_failure(id); \
    } else { \
      put_check((id), (long long)(call), h_, 0); \
      release_handle(h_, &lc); \
    } \
  } while (0)

/* Historical H12 input: SOI + EOI, a tables-only datastream
   (turbojpeg.h 1935-1941). */
static const unsigned char SOI_EOI[4] = { 0xFF, 0xD8, 0xFF, 0xD9 };

/* Real truncation (H13): SOI, SOF0 marker, Lf = 17, P = 8, end of data. The
   source manager then supplies a fake EOI (FF D9) (jdatasrc-tj.c 79-91), so
   Y = X = 0xFFD9 and Nf = 0xFF; Lf - 8 = 9 differs from 3 * Nf and get_sof
   raises JERR_BAD_LENGTH (jdmarker.c 258-280). */
static const unsigned char TRUNC_SOF0[7] = {
  0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08
};

/* Deterministic header-only fixtures (H14-H16). Not decodable images: no
   DQT, DHT or entropy-coded data. Layout (ITU-T T.81 B.2): SOI; SOF0 (Lf 17,
   P 8, Y 16, X 16, Nf 3, components 1/2/3, Tq 0); SOS (Ls 12, Ns 3, Td/Ta 0,
   Ss 0, Se 63, Ah/Al 0); EOI. Only byte HDR_Y_SAMP_OFFSET (H1/V1 of
   component 1) differs: 0x22 4:2:0, 0x42 4:1:0, 0x24 2:4. Header parsing
   returns at SOS (jdmarker.c 1036-1040), before any table is needed. */
#define HDR_FIXTURE_BYTES 37
#define HDR_Y_SAMP_OFFSET 13
#define HDR_FIXTURE(ysamp) { \
  0xFF, 0xD8, \
  0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0x10, 0x00, 0x10, 0x03, \
  0x01, (ysamp), 0x00, 0x02, 0x11, 0x00, 0x03, 0x11, 0x00, \
  0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, \
  0x00, 0x3F, 0x00, \
  0xFF, 0xD9 }
static const unsigned char HDR_420[HDR_FIXTURE_BYTES] = HDR_FIXTURE(0x22);
static const unsigned char HDR_410[HDR_FIXTURE_BYTES] = HDR_FIXTURE(0x42);
static const unsigned char HDR_24[HDR_FIXTURE_BYTES] = HDR_FIXTURE(0x24);

static void put_header_check(const char *id, const unsigned char *buf,
                             unsigned long size, Lifecycle *lc)
{
  int w = 0, hh = 0, ss = 0, cs = 0, rc;
  tjhandle h = fresh_handle(0, lc);

  if (h == NULL) {
    put_init_failure(id);
    return;
  }
  rc = tjDecompressHeader3(h, buf, size, &w, &hh, &ss, &cs);
  put_check_begin(id, (long long)rc, h, 0);
  if (rc == 0)
    printf(",\"width\":%d,\"height\":%d,\"subsamp\":%d,\"colorspace\":%d", w,
           hh, ss, cs);
  putchar('}');
  release_handle(h, lc);
}

static int cmd_handles(void)
{
  tjhandle ch, dh;
  unsigned char src[8 * 8 * 3];
  int w = 0, hh = 0, ss = 0, cs = 0;
  Guarded g, gd;
  unsigned char *jb;
  unsigned long js, bs;
  Lifecycle lc = { 0, 0, 0 };
  int canary, ex;

  printf("{\"tool\":\"tj04_consumer\",\"mode\":\"handles\"");
  /* Baseline instances: created and destroyed, never given a failing call. */
  ch = tjInitCompress();
  dh = tjInitDecompress();
  printf(",\"compress_handle\":%s,\"decompress_handle\":%s",
         ch ? "true" : "false", dh ? "true" : "false");
  if (ch == NULL || dh == NULL) {
    if (ch) tjDestroy(ch);
    if (dh) tjDestroy(dh);
    return finish(EX_TJ_FATAL);
  }
  memset(src, 0x80, sizeof(src));
  bs = tjBufSize(8, 8, TJSAMP_444);
  if (bs == (unsigned long)-1 || !guarded_alloc(&g, (size_t)bs)) {
    tjDestroy(ch);
    tjDestroy(dh);
    return finish(EX_INTERNAL);
  }
  if (!guarded_alloc(&gd, (size_t)(8 * 8 * 3))) {
    guarded_free(&g);
    tjDestroy(ch);
    tjDestroy(dh);
    return finish(EX_INTERNAL);
  }

  printf(",\"checks\":[");
  put_check("H01_destroy_null", tjDestroy(NULL), NULL, 1);
  FRESH_CHECK("H02_decompress_with_compress_handle", 1,
              tjDecompress2(h_, SOI_EOI, (unsigned long)sizeof(SOI_EOI),
                            gd.data, 8, 0, 8, TJPF_RGB, 0));
  jb = g.data;
  js = bs;
  FRESH_CHECK("H03_compress_with_decompress_handle", 0,
              tjCompress2(h_, src, 8, 0, 8, TJPF_RGB, &jb, &js, TJSAMP_444,
                          90, TJFLAG_NOREALLOC));
  FRESH_CHECK("H04_header_null_buffer", 0,
              tjDecompressHeader3(h_, NULL, 0, &w, &hh, &ss, &cs));
  FRESH_CHECK("H05_header_null_outputs", 0,
              tjDecompressHeader3(h_, SOI_EOI, (unsigned long)sizeof(SOI_EOI),
                                  NULL, NULL, NULL, NULL));
  FRESH_CHECK("H06_scanlimit_on_compress_handle", 1,
              tj3Set(h_, TJPARAM_SCANLIMIT, 1));
  FRESH_CHECK("H07_unknown_param", 0, tj3Set(h_, 9999, 0));
  FRESH_CHECK("H08_maxpixels_negative", 0,
              tj3Set(h_, TJPARAM_MAXPIXELS, -1));
  FRESH_CHECK("H09_decompress_null_input", 0,
              tjDecompress2(h_, NULL, 1, gd.data, 8, 0, 8, TJPF_RGB, 0));
  put_check("H10_bufsize_invalid_samp", (long long)(tjBufSize(8, 8, -1) ==
            (unsigned long)-1 ? -1 : 0), NULL, 0);
  put_check("H11_bufsize_zero_dims", (long long)(tjBufSize(0, 0, TJSAMP_444) ==
            (unsigned long)-1 ? -1 : 0), NULL, 0);
  FRESH_CHECK("H12_tables_only_soi_eoi_header", 0,
              tjDecompressHeader3(h_, SOI_EOI, (unsigned long)sizeof(SOI_EOI),
                                  &w, &hh, &ss, &cs));
  FRESH_CHECK("H12B_tables_only_soi_eoi_decompress", 0,
              tjDecompress2(h_, SOI_EOI, (unsigned long)sizeof(SOI_EOI),
                            gd.data, 8, 0, 8, TJPF_RGB, 0));
  FRESH_CHECK("H13_truncated_sof0_header", 0,
              tjDecompressHeader3(h_, TRUNC_SOF0,
                                  (unsigned long)sizeof(TRUNC_SOF0), &w, &hh,
                                  &ss, &cs));
  FRESH_CHECK("H13B_truncated_sof0_decompress", 0,
              tjDecompress2(h_, TRUNC_SOF0, (unsigned long)sizeof(TRUNC_SOF0),
                            gd.data, 8, 0, 8, TJPF_RGB, 0));
  put_header_check("H14_header_420_fixture", HDR_420,
                   (unsigned long)sizeof(HDR_420), &lc);
  put_header_check("H15_header_410_fixture", HDR_410,
                   (unsigned long)sizeof(HDR_410), &lc);
  put_header_check("H16_header_24_fixture", HDR_24,
                   (unsigned long)sizeof(HDR_24), &lc);
  printf("]");
  canary = guarded_ok(&g) && guarded_ok(&gd);
  printf(",\"canary_ok\":%s", canary ? "true" : "false");
  printf(",\"fresh_handles_created\":%d,\"fresh_handle_init_failures\":%d"
         ",\"fresh_handle_destroy_failures\":%d", lc.created,
         lc.init_failures, lc.destroy_failures);
  guarded_free(&gd);
  guarded_free(&g);
  printf(",\"destroy_compress_rc\":%d", tjDestroy(ch));
  printf(",\"destroy_decompress_rc\":%d", tjDestroy(dh));
  ex = canary ? EX_OK : EX_CANARY;
  if (ex == EX_OK && (lc.init_failures != 0 || lc.destroy_failures != 0))
    ex = EX_INTERNAL;
  return finish(ex);
}

/* ------------------------------------------------------------------ */
/* Harness probes (no TurboJPEG call): verify that the controller's job */
/* object limits are effective. Bounded by their own argument ranges.   */

static int cmd_memprobe(int argc, char **argv)
{
  int mib = 0;
  size_t bytes;
  unsigned char *p;

  printf("{\"tool\":\"tj04_consumer\",\"mode\":\"memprobe\"");
  if (argc != 3 || !parse_int(argv[2], 1, 1024, &mib)) return finish(EX_USAGE);
  bytes = (size_t)mib * 1024u * 1024u;
  printf(",\"requested_mib\":%d", mib);
  p = (unsigned char *)malloc(bytes);
  if (p == NULL) {
    put_key_str("reason", "allocation refused");
    put_memory("mem_last");
    return finish(EX_REJECTED);
  }
  memset(p, 0x3C, bytes);      /* commit and touch every page */
  printf(",\"touched_bytes\":%llu,\"checksum\":\"%016llx\"",
         (unsigned long long)bytes, fnv1a64(p, bytes));
  free(p);
  put_memory("mem_last");
  return finish(EX_OK);
}

static int cmd_spin(int argc, char **argv)
{
  int seconds = 0;
  ULONGLONG start, now = 0;
  volatile unsigned long long sink = 0;

  printf("{\"tool\":\"tj04_consumer\",\"mode\":\"spin\"");
  if (argc != 3 || !parse_int(argv[2], 1, 60, &seconds)) return finish(EX_USAGE);
  fflush(stdout);
  start = GetTickCount64();
  for (;;) {
    sink += 1;
    now = GetTickCount64();
    if (now - start >= (ULONGLONG)seconds * 1000u) break;
  }
  printf(",\"spun_ms\":%llu", (unsigned long long)(now - start));
  return finish(EX_OK);
}

/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
  if (argc >= 2 && strcmp(argv[1], "memprobe") == 0)
    return cmd_memprobe(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "spin") == 0)
    return cmd_spin(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "info") == 0 && argc == 2)
    return cmd_info();
  if (argc >= 2 && strcmp(argv[1], "decode") == 0)
    return cmd_decode(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "compress") == 0)
    return cmd_compress(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "bufsize") == 0)
    return cmd_bufsize(argc, argv);
  if (argc == 2 && strcmp(argv[1], "handles") == 0)
    return cmd_handles();
  printf("{\"tool\":\"tj04_consumer\",\"mode\":\"unknown\"");
  return finish(EX_USAGE);
}
