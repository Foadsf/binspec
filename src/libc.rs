//! Signatures and behaviour of common C library and Windows functions. Typed arguments let the
//! decompiler recognise strings and buffers; functions that never return end a control path.

/// `name:RESULT(PARAMETERS)` with v void, i int, u unsigned, l long, z size_t, p void*, s char*,
/// w wide char*, d double, q 64-bit integer, `.` variadic.
const PROTOTYPES: &str = "
printf:i(s.) fprintf:i(ps.) dprintf:i(is.) sprintf:i(ss.) snprintf:i(szs.) vprintf:i(sp) vfprintf:i(psp) vsnprintf:i(szsp)
__printf_chk:i(is.) __fprintf_chk:i(pis.) __sprintf_chk:i(sizs.) __snprintf_chk:i(szizs.) syslog:v(is.) __syslog_chk:v(iis.)
scanf:i(s.) fscanf:i(ps.) sscanf:i(ss.) puts:i(s) fputs:i(sp) fputc:i(ip) putc:i(ip) putchar:i(i) perror:v(s)
fgets:s(sip) fgetc:i(p) getc:i(p) getchar:i(v) ungetc:i(ip) getline:l(ppp)
fopen:p(ss) fopen64:p(ss) fdopen:p(is) freopen:p(ssp) fclose:i(p) fflush:i(p) fread:z(pzzp) fwrite:z(pzzp) fseek:i(pli) ftell:l(p) rewind:v(p) feof:i(p) ferror:i(p) fileno:i(p) setvbuf:i(psiz)
open:i(si.) open64:i(si.) openat:i(isi.) close:i(i) read:l(ipz) write:l(ipz) lseek:l(ili) unlink:i(s) remove:i(s) rename:i(ss) mkdir:i(su) rmdir:i(s) access:i(si) chdir:i(s) getcwd:s(sz) dup:i(i) dup2:i(ii) pipe:i(p) ioctl:i(il.) __ioctl:i(il.) __ioctl_time64:i(il.) fcntl:i(ii.) isatty:i(i) stat:i(sp) lstat:i(sp) fstat:i(ip) chmod:i(su) readlink:l(ssz) symlink:i(ss) opendir:p(s) readdir:p(p) closedir:i(p)
malloc:p(z) calloc:p(zz) realloc:p(pz) reallocarray:p(pzz) free:v(p) memalign:p(zz) posix_memalign:i(pzz) aligned_alloc:p(zz) mmap:p(pziiil) munmap:i(pz) mprotect:i(pzi)
memcpy:p(ppz) memmove:p(ppz) memset:p(piz) memcmp:i(ppz) memchr:p(piz) bcmp:i(ppz) bzero:v(pz) __memcpy_chk:p(ppzz) __memset_chk:p(pizz) __memmove_chk:p(ppzz)
strlen:z(s) strnlen:z(sz) strcmp:i(ss) strncmp:i(ssz) strcasecmp:i(ss) strncasecmp:i(ssz) stricmp:i(ss) strcpy:s(ss) strncpy:s(ssz) strcat:s(ss) strncat:s(ssz) strchr:s(si) strrchr:s(si) strstr:s(ss) strdup:s(s) strndup:s(sz) strtok:s(ss) strtok_r:s(ssp) strerror:s(i) strspn:z(ss) strcspn:z(ss) strpbrk:s(ss) strcoll:i(ss) __strcpy_chk:s(ssz) __strcat_chk:s(ssz)
strtol:l(spi) strtoul:l(spi) strtod:d(sp) atoi:i(s) atol:l(s) atof:d(s)
toupper:i(i) tolower:i(i) isalpha:i(i) isdigit:i(i) isspace:i(i) isalnum:i(i) isprint:i(i) ispunct:i(i) isupper:i(i) islower:i(i) isxdigit:i(i) abs:i(i)
getenv:s(s) secure_getenv:s(s) setenv:i(ssi) unsetenv:i(s) putenv:i(s) system:i(s) popen:p(ss) pclose:i(p) atexit:i(p) exit:v(i) _exit:v(i) abort:v(v)
fork:i(v) execl:i(ss.) execlp:i(ss.) execv:i(sp) execve:i(spp) execvp:i(sp) waitpid:i(ipi) kill:i(ii) getpid:i(v) getppid:i(v) getuid:u(v) geteuid:u(v) getgid:u(v) getegid:u(v) sleep:u(u) usleep:i(u) signal:p(ip) sigaction:i(ipp)
time:l(p) clock:l(v) gettimeofday:i(pp) localtime:p(p) gmtime:p(p) mktime:l(p) strftime:z(szsp) nanosleep:i(pp) rand:i(v) srand:v(u) random:l(v) srandom:v(u)
qsort:v(pzzp) bsearch:p(ppzzp) setlocale:s(is) gettext:s(s) dcgettext:s(ssi) textdomain:s(s) bindtextdomain:s(ss) getopt:i(ips) getopt_long:i(ipspp)
socket:i(iii) connect:i(ipu) bind:i(ipu) listen:i(ii) accept:i(ipp) send:l(ipzi) recv:l(ipzi) sendto:l(ipzipu) recvfrom:l(ipzipp) setsockopt:i(iiipu) select:i(ipppp) poll:i(pli) gethostbyname:p(s) getaddrinfo:i(sspp) inet_addr:u(s)
dlopen:p(si) dlsym:p(ps) dlclose:i(p) dlerror:s(v) pthread_create:i(pppp) pthread_join:i(lp) pthread_mutex_lock:i(p) pthread_mutex_unlock:i(p) pthread_mutex_init:i(pp)
sin:d(d) cos:d(d) tan:d(d) asin:d(d) acos:d(d) atan:d(d) atan2:d(dd) sinh:d(d) cosh:d(d) tanh:d(d) exp:d(d) log:d(d) log2:d(d) log10:d(d) pow:d(dd) sqrt:d(d) cbrt:d(d) ceil:d(d) floor:d(d) round:d(d) trunc:d(d) fabs:d(d) fmod:d(dd) hypot:d(dd)
__libc_start_main:i(pipppp) __cxa_atexit:i(ppp) __cxa_finalize:v(p) __assert_fail:v(ssus) __stack_chk_fail:v(v)
wcslen:z(w) wcscmp:i(ww) wcscpy:w(ww) wcscat:w(ww) wcschr:w(wi) wprintf:i(w.) fwprintf:i(pw.) swprintf:i(wzw.) wscanf:i(w.) fwscanf:i(pw.) swscanf:i(ww.)
";

const WINDOWS: &str = "
CreateFileA:p(suupuup) CreateFileW:p(wuupuup) ReadFile:i(ppupp) WriteFile:i(ppupp) CloseHandle:i(p) DeleteFileA:i(s) DeleteFileW:i(w) GetFileSize:u(pp) SetFilePointer:u(pipu) FlushFileBuffers:i(p) GetFileAttributesW:u(w) GetFileAttributesA:u(s)
GetLastError:u(v) SetLastError:v(u) GetModuleHandleA:p(s) GetModuleHandleW:p(w) GetModuleFileNameA:u(psu) GetModuleFileNameW:u(pwu) GetProcAddress:p(ps) LoadLibraryA:p(s) LoadLibraryW:p(w) LoadLibraryExW:p(wpu) FreeLibrary:i(p)
VirtualAlloc:p(pzuu) VirtualFree:i(pzu) VirtualProtect:i(pzup) HeapAlloc:p(puz) HeapFree:i(pup) HeapReAlloc:p(pupz) GetProcessHeap:p(v) LocalFree:p(p)
GetStdHandle:p(u) GetCommandLineA:s(v) GetCommandLineW:w(v) GetCurrentProcess:p(v) GetCurrentProcessId:u(v) GetCurrentThreadId:u(v) GetCurrentThread:p(v) ExitProcess:v(u) TerminateProcess:i(pu) Sleep:v(u) GetTickCount:u(v) QueryPerformanceCounter:i(p) QueryPerformanceFrequency:i(p) GetSystemTimeAsFileTime:v(p)
InitializeCriticalSection:v(p) EnterCriticalSection:v(p) LeaveCriticalSection:v(p) DeleteCriticalSection:v(p) WaitForSingleObject:u(pu) CreateThread:p(pzppup) TlsGetValue:p(u) TlsSetValue:i(up) TlsAlloc:u(v)
MessageBoxA:i(pssu) MessageBoxW:i(pwwu) RegOpenKeyExW:i(pwuup) RegOpenKeyExA:i(psuup) RegCloseKey:i(p) RegQueryValueExW:i(pwpppp) IsDebuggerPresent:i(v) SetUnhandledExceptionFilter:p(p) UnhandledExceptionFilter:i(p) OutputDebugStringA:v(s) OutputDebugStringW:v(w) lstrlenA:i(s) lstrlenW:i(w)
";

const NEVER_RETURN: &[&str] = &[
    "exit", "_exit", "_Exit", "abort", "quick_exit", "err", "errx", "verr", "verrx", "longjmp", "_longjmp", "siglongjmp",
    "__longjmp_chk", "pthread_exit", "__assert_fail", "__assert", "__assert_rtn", "__assert13", "__stack_chk_fail",
    "__stack_chk_fail_local", "__stack_smash_handler", "__fortify_fail", "__chk_fail", "__cxa_throw", "__cxa_rethrow",
    "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_throw_bad_array_new_length", "__cxa_pure_virtual", "_Unwind_Resume",
    "_ZSt9terminatev", "_ZSt17__throw_bad_allocv", "_ZSt20__throw_length_errorPKc", "_ZSt19__throw_logic_errorPKc",
    "_ZSt20__throw_out_of_rangePKc", "_ZSt24__throw_out_of_range_fmtPKcz", "_ZSt16__throw_bad_castv",
    "ExitProcess", "ExitThread", "FatalExit", "FreeLibraryAndExitThread", "RaiseFailFastException", "_CxxThrowException",
    "_invalid_parameter_noinfo_noreturn", "_amsg_exit", "__std_terminate", "terminate", "_o__exit", "_o_exit", "_o_abort",
];

pub fn never_returns(name: &str) -> bool {
    NEVER_RETURN.contains(&name)
}

/// Remove prefixes that select a version of the same function.
pub fn bare(name: &str) -> &str {
    let n = name.split('@').next().unwrap_or(name);
    // 64-bit PowerPC has a second set for its 128-bit floating point format.
    let n = n.strip_suffix("ieee128").and_then(|n| n.strip_prefix("__")).unwrap_or(n);
    n.strip_prefix("__isoc99_").or(n.strip_prefix("__isoc23_")).unwrap_or(n)
}

fn find(table: &'static str, name: &str) -> Option<&'static str> {
    table.split_whitespace().find_map(|e| e.strip_prefix(name)?.strip_prefix(':'))
}

fn ctype(c: char, bits: u32, windows: bool) -> &'static str {
    match c {
        'v' => "void",
        'i' if bits < 32 => "int2",
        'u' if bits < 32 => "uint2",
        'i' => "int4",
        'u' => "uint4",
        'l' if bits >= 64 && !windows => "int8",
        'l' => "int4",
        'z' if bits >= 64 => "uint8",
        'z' if bits < 32 => "uint2",
        'z' => "uint4",
        'q' => "int8",
        's' => "char *",
        'w' if windows => "wchar2 *",
        'w' => "wchar4 *",
        'd' => "float8",
        _ => "void *",
    }
}

/// Number of fixed parameters of a known function.
pub fn parameters(name: &str) -> Option<usize> {
    let s = find(PROTOTYPES, bare(name)).or_else(|| find(WINDOWS, name))?;
    Some(s[2..].chars().filter(|c| !matches!(c, 'v' | '.' | ')')).count())
}

/// Result and parameter types in C99 terms; a trailing "..." marks variable arguments.
pub fn signature(name: &str, bits: u32, windows: bool) -> Option<(String, Vec<String>)> {
    let known = find(PROTOTYPES, bare(name)).or_else(|| windows.then(|| find(WINDOWS, name)).flatten())?;
    let c99 = |c: char| crate::clift::c99(ctype(c, bits, windows));
    let parameters = known[2..known.len() - 1].chars().filter(|c| *c != 'v').map(|c| if c == '.' { "...".into() } else { c99(c) });
    Some((c99(known.chars().next()?), parameters.collect()))
}

/// Format-string variadic function metadata: `(compact_signature, fmt_arg_index, is_scanf)`.
pub fn format_spec(name: &str) -> Option<(&'static str, usize, bool)> {
    let b = bare(name);
    let (fmt_index, is_scanf) = match b {
        "printf" | "wprintf" => (0, false),
        "fprintf" | "fwprintf" | "dprintf" | "sprintf" | "__printf_chk" | "syslog" => (1, false),
        "snprintf" | "swprintf" | "__fprintf_chk" | "__syslog_chk" => (2, false),
        "__sprintf_chk" => (3, false),
        "__snprintf_chk" => (4, false),
        "scanf" | "wscanf" => (0, true),
        "fscanf" | "fwscanf" | "sscanf" | "swscanf" => (1, true),
        _ => return None,
    };
    let sig = find(PROTOTYPES, b)?;
    Some((sig, fmt_index, is_scanf))
}

/// A declaration in the decompiler's C dialect for the stand-in function at `addr`.
pub fn prototype(name: &str, addr: u64, bits: u32, windows: bool) -> Option<String> {
    let (known, is_stdcall) = match find(PROTOTYPES, name) {
        Some(k) => (k, false),
        None if windows => (find(WINDOWS, name)?, bits == 32),
        None => return None,
    };
    let mut c = known.chars();
    let ret = ctype(c.next()?, bits, windows);
    let args: Vec<String> = known[2..known.len() - 1]
        .chars()
        .enumerate()
        .map(|(i, a)| match a {
            '.' => "...".into(),
            'v' => "void".into(),
            a => format!("{} a{i}", ctype(a, bits, windows)),
        })
        .collect();
    let (base, ptr) = match ret.split_once(" *") {
        Some((b, _)) => (b, "* "),
        None => (ret, ""),
    };
    let cc = if is_stdcall {
        "__stdcall "
    } else if windows && bits == 32 {
        "__cdecl "
    } else {
        ""
    };
    Some(format!("extern {base} {cc}{ptr}fn_{addr:x}({});", args.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_well_formed() {
        for e in PROTOTYPES.split_whitespace().chain(WINDOWS.split_whitespace()) {
            let (_, sig) = e.split_once(':').expect(e);
            assert!(sig.chars().nth(1) == Some('(') && sig.ends_with(')'), "{e}");
            assert!(sig.chars().all(|c| "viulzpswdq.()".contains(c)), "{e}");
        }
    }

    #[test]
    fn declarations() {
        assert_eq!(prototype("printf", 0x10, 64, false).unwrap(), "extern int4 fn_10(char * a0,...);");
        assert_eq!(prototype("getpid", 0x10, 32, false).unwrap(), "extern int4 fn_10(void);");
        assert!(prototype("print", 0x10, 64, false).is_none());
        assert_eq!(prototype("ReadFile", 0x10, 32, true).as_deref(), Some("extern int4 __stdcall fn_10(void * a0,void * a1,uint4 a2,void * a3,void * a4);"));
        assert_eq!(prototype("ReadFile", 0x10, 64, true).as_deref(), Some("extern int4 fn_10(void * a0,void * a1,uint4 a2,void * a3,void * a4);"));
        assert_eq!(prototype("malloc", 0x10, 32, true).as_deref(), Some("extern void __cdecl * fn_10(uint4 a0);"));
        assert_eq!(prototype("GetModuleHandleA", 0x10, 32, true).as_deref(), Some("extern void __stdcall * fn_10(char * a0);"));
        assert_eq!(format_spec("wprintf"), Some(("i(w.)", 0, false)));
        assert_eq!(format_spec("swprintf"), Some(("i(wzw.)", 2, false)));
        assert_eq!(bare("__isoc99_sscanf"), "sscanf");
        assert_eq!(format_spec("printf"), Some(("i(s.)", 0, false)));
        assert_eq!(format_spec("snprintf"), Some(("i(szs.)", 2, false)));
        assert_eq!(format_spec("__isoc99_sscanf"), Some(("i(ss.)", 1, true)));
        assert_eq!(format_spec("malloc"), None);
    }
}
