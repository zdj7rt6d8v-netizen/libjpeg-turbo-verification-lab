/*
 * tj04_control.c - TJ-04 control executable (laboratory candidate, PASO 35B)
 *
 * Built with exactly the same compiler and linker options as tj04_consumer.c
 * but WITHOUT turbojpeg.h or turbojpeg-static.lib. It exercises the same
 * non-TurboJPEG CRT and Windows functions as the consumer (file I/O, heap,
 * string parsing, environment, timing, mitigation and memory queries), so
 * that the difference between the imports/dependents of both executables is
 * the evidence of what the static library adds. It contains no image code.
 *
 * Usage:
 *   tj04_control info
 *   tj04_control copy <in> <out|->
 * Prints one JSON object on stdout. Exit codes: 0 OK, 40 usage, 50 internal.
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

#if !defined(_M_X64)
#error "x64 only"
#endif
#if !defined(_DLL)
#error "/MD required"
#endif
#if defined(_DEBUG)
#error "Release only"
#endif

#ifndef PF_AVX2_INSTRUCTIONS_AVAILABLE
#define PF_AVX2_INSTRUCTIONS_AVAILABLE 40
#endif

#define MAX_INPUT_BYTES (64ull * 1024ull * 1024ull)

enum { EX_OK = 0, EX_USAGE = 40, EX_INTERNAL = 50 };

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

static int finish(int ex)
{
  printf(",\"status\":");
  put_escaped(ex == EX_OK ? "OK" : (ex == EX_USAGE ? "USAGE" : "INTERNAL"));
  printf(",\"exit_code\":%d}\n", ex);
  fflush(stdout);
  return ex;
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

static int cmd_info(void)
{
  PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY cfg;
  PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY ss;
  PROCESS_MITIGATION_ASLR_POLICY aslr;
  char env[8];
  size_t envlen = 0;
  char buf[32];
  char *ctx = NULL;
  char *tok;
  char *end = NULL;
  long long parsed;
  LARGE_INTEGER freq, t0;
  BOOL ok;

  printf("{\"tool\":\"tj04_control\",\"mode\":\"info\"");
  printf(",\"sizeof_int\":%u,\"sizeof_unsigned_long\":%u,\"sizeof_size_t\":%u",
         (unsigned int)sizeof(int), (unsigned int)sizeof(unsigned long),
         (unsigned int)sizeof(size_t));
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
  printf(",\"env_jsimd_forcenone\":");
  if (getenv_s(&envlen, env, sizeof(env), "JSIMD_FORCENONE") == 0 &&
      envlen > 0)
    put_escaped(env);
  else
    put_escaped("");

  /* Same string helpers as the consumer's argument parser. */
  if (strncpy_s(buf, sizeof(buf), "12+34", _TRUNCATE) != 0)
    return finish(EX_INTERNAL);
  tok = strtok_s(buf, "+", &ctx);
  errno = 0;
  parsed = (tok != NULL) ? strtoll(tok, &end, 10) : -1;
  printf(",\"parser_selftest\":%lld", parsed);

  if (QueryPerformanceFrequency(&freq) && QueryPerformanceCounter(&t0))
    printf(",\"qpc_available\":true");
  else
    printf(",\"qpc_available\":false");

  put_modules();
  put_memory("mem");
  return finish(EX_OK);
}

static int cmd_copy(const char *inpath, const char *outpath)
{
  FILE *f = NULL;
  long long len;
  unsigned char *p;
  int ok = 1;

  printf("{\"tool\":\"tj04_control\",\"mode\":\"copy\"");
  if (fopen_s(&f, inpath, "rb") != 0 || f == NULL) return finish(EX_INTERNAL);
  if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return finish(EX_INTERNAL); }
  len = _ftelli64(f);
  if (len < 0 || (unsigned long long)len > MAX_INPUT_BYTES ||
      _fseeki64(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return finish(EX_INTERNAL);
  }
  p = (unsigned char *)malloc(len == 0 ? 1 : (size_t)len);
  if (p == NULL) { fclose(f); return finish(EX_INTERNAL); }
  if (len > 0 && fread(p, 1, (size_t)len, f) != (size_t)len) ok = 0;
  fclose(f);
  if (ok && strcmp(outpath, "-") != 0) {
    FILE *o = NULL;
    if (fopen_s(&o, outpath, "wb") != 0 || o == NULL) {
      ok = 0;
    } else {
      if (len > 0 && fwrite(p, 1, (size_t)len, o) != (size_t)len) ok = 0;
      if (fclose(o) != 0) ok = 0;
    }
  }
  free(p);
  printf(",\"bytes\":%lld", len);
  put_memory("mem_last");
  return finish(ok ? EX_OK : EX_INTERNAL);
}

int main(int argc, char **argv)
{
  if (argc == 2 && strcmp(argv[1], "info") == 0) return cmd_info();
  if (argc == 4 && strcmp(argv[1], "copy") == 0)
    return cmd_copy(argv[2], argv[3]);
  printf("{\"tool\":\"tj04_control\",\"mode\":\"unknown\"");
  return finish(EX_USAGE);
}
