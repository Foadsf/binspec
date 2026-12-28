// Bounds the memory of a worker process. In its own file, as the system's headers and the
// decompiler's disagree about names.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/resource.h>
#include <unistd.h>
#endif

static int status = 0;

/// Ends the process if its memory is limited. For allocators that find none left: the C library of
/// mimalloc has a `std::get_new_handler` of its own, which never knows a handler.
extern "C" void bs_out_of_memory(void)
{
  if (status != 0) std::_Exit(status);
}

/// The process may allocate `more` bytes from now on; beyond that it ends with the exit code `code`.
/// Some code makes the decompiler add to a block forever, which would otherwise take all memory
/// long before the time is up. Systems that do not support a limit are left without one.
extern "C" void bs_limit_memory(uint64_t more, int code)
{
  status = code;
  std::set_new_handler(bs_out_of_memory);
  if (sizeof(void *) < 8) return;
#ifdef _WIN32
  HANDLE job = CreateJobObjectW(nullptr, nullptr);
  if (job == nullptr) return;
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = {};
  info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
  info.ProcessMemoryLimit = (SIZE_T)(more + ((uint64_t)1 << 30));
  if (SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof info)) AssignProcessToJobObject(job, GetCurrentProcess());
#else
  uint64_t now = (uint64_t)1 << 30;
#ifdef __linux__
  if (FILE *f = std::fopen("/proc/self/statm", "r")) {
    unsigned long long pages = 0;
    if (std::fscanf(f, "%llu", &pages) == 1) now = pages * (uint64_t)sysconf(_SC_PAGESIZE);
    std::fclose(f);
  }
#endif
  struct rlimit r;
  if (getrlimit(RLIMIT_AS, &r) != 0) return;
  rlim_t want = (rlim_t)(now + more);
  if (r.rlim_cur != RLIM_INFINITY && r.rlim_cur <= want) return;
  r.rlim_cur = want;
  setrlimit(RLIMIT_AS, &r);
#endif
}
