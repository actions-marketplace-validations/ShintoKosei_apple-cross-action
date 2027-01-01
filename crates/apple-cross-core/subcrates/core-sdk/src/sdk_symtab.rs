// SPDX-License-Identifier: Apache-2.0
//! Pre-Baked Apple SDK C99 Symbol Snapshot & Balanced Attribute Sanitizer
//! (`apple-cross-core sdk-symtab`).
//!
//! Eliminates the "Apple System-Header Wall" (`Availability.h`, `AvailabilityMacros.h`,
//! `TargetConditionals.h`, `__API_AVAILABLE(...)`, `__attribute__((...))`, `__DARWIN_ALIAS(...)`,
//! `_Nullable` / `_Nonnull`) in O(N) single-pass balanced parenthesis stripping without spawning
//! `clang -E`, while allowing `apple-cross-core sdk-symtab` to index real or synthesized `.sdk`
//! directories into a deterministic C99 typedef / function-prototype / constant snapshot.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkSymtabConfig {
    pub sdk_root: PathBuf,
    pub output: Option<PathBuf>,
    pub max_headers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkFuncProtoEntry {
    pub name: String,
    pub ret_c_type: String,
    pub arity: usize,
    pub is_variadic: bool,
    pub header: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkSymtabReport {
    pub ok: bool,
    pub sdk_root: String,
    pub headers_scanned: usize,
    pub total_bytes_scanned: usize,
    pub typedefs_extracted: usize,
    pub func_protos_extracted: usize,
    pub macro_constants_extracted: usize,
    pub sample_typedefs: Vec<String>,
    pub typedef_map: BTreeMap<String, String>,
    pub func_protos: Vec<SdkFuncProtoEntry>,
    pub macro_constants: BTreeMap<String, String>,
    pub output_path: Option<String>,
    pub elapsed_ms: f64,
}

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Returns `true` for Apple / Clang / GCC annotation macros whose balanced `(...)` payload
/// is purely declarative metadata and has zero C99 runtime / ABI size or calling-convention impact.
#[inline]
fn is_strippable_paren_annotation(ident: &str) -> bool {
    matches!(
        ident,
        "__attribute__"
            | "__attribute"
            | "__asm__"
            | "__asm"
            | "asm"
            | "__API_AVAILABLE"
            | "__API_UNAVAILABLE"
            | "__API_DEPRECATED"
            | "__API_DEPRECATED_WITH_REPLACEMENT"
            | "API_AVAILABLE"
            | "API_UNAVAILABLE"
            | "API_DEPRECATED"
            | "API_DEPRECATED_WITH_REPLACEMENT"
            | "__OSX_AVAILABLE"
            | "__OSX_AVAILABLE_STARTING"
            | "__OSX_AVAILABLE_BUT_DEPRECATED"
            | "__OSX_AVAILABLE_BUT_DEPRECATED_MSG"
            | "__OSX_DEPRECATED"
            | "__IOS_AVAILABLE"
            | "__IOS_PROHIBITED"
            | "__IOS_DEPRECATED"
            | "__TVOS_AVAILABLE"
            | "__TVOS_PROHIBITED"
            | "__TVOS_DEPRECATED"
            | "__WATCHOS_AVAILABLE"
            | "__WATCHOS_PROHIBITED"
            | "__WATCHOS_DEPRECATED"
            | "__XROS_AVAILABLE"
            | "__XROS_PROHIBITED"
            | "__DRIVERKIT_AVAILABLE"
            | "__SWIFT_UNAVAILABLE"
            | "__SWIFT_UNAVAILABLE_MSG"
            | "CF_AVAILABLE"
            | "CF_AVAILABLE_MAC"
            | "CF_AVAILABLE_IOS"
            | "CF_DEPRECATED"
            | "CF_SWIFT_NAME"
            | "NS_AVAILABLE"
            | "NS_AVAILABLE_MAC"
            | "NS_AVAILABLE_IOS"
            | "NS_DEPRECATED"
            | "NS_DEPRECATED_MAC"
            | "NS_DEPRECATED_IOS"
            | "NS_SWIFT_NAME"
            | "__DARWIN_ALIAS"
            | "__DARWIN_ALIAS_C"
            | "__DARWIN_ALIAS_I"
            | "__DARWIN_INODE64"
            | "__DARWIN_1050"
            | "__DARWIN_1050ALIAS"
            | "__DARWIN_1050ALIAS_C"
            | "__DARWIN_1050ALIAS_I"
            | "__DARWIN_1050INODE64"
            | "__DARWIN_EXTSN"
            | "__DARWIN_EXTSN_C"
            | "__printflike"
            | "__scanflike"
            | "__strftimelike"
            | "__strfmonlike"
            | "__alloc_size"
            | "__alloc_align"
            | "__ cold"
            | "SDL_PRINTF_VARARG_FUNC"
            | "SDL_PRINTF_VARARG_FUNCV"
            | "SDL_SCANF_VARARG_FUNC"
            | "SDL_SCANF_VARARG_FUNCV"
            | "SDL_WPRINTF_VARARG_FUNC"
            | "SDL_WPRINTF_VARARG_FUNCV"
            | "SDL_ALLOC_SIZE"
            | "SDL_ALLOC_SIZE2"
            | "SDL_ACQUIRE"
            | "SDL_ACQUIRE_SHARED"
            | "SDL_RELEASE"
            | "SDL_RELEASE_SHARED"
            | "SDL_RELEASE_GENERIC"
            | "SDL_TRY_ACQUIRE"
            | "SDL_TRY_ACQUIRE_SHARED"
            | "SDL_EXCLUDES"
            | "SDL_REQUIRES"
            | "SDL_REQUIRES_SHARED"
            | "SDL_GUARDED_BY"
            | "SDL_PT_GUARDED_BY"
    )
}

/// Returns `true` for bare identifier qualifiers/annotations in Apple/Clang/SDL/Lua/zlib headers
/// that expand to empty tokens in pure C99 compilation.
#[inline]
fn is_strippable_bare_qualifier(ident: &str) -> bool {
    matches!(
        ident,
        "_Nullable"
            | "_Nonnull"
            | "_Null_unspecified"
            | "_Nullable_result"
            | "__nullable"
            | "__nonnull"
            | "__null_unspecified"
            | "__unsafe_unretained"
            | "__autoreleasing"
            | "__strong"
            | "__weak"
            | "__bridge"
            | "__extension__"
            | "__header_always_inline"
            | "__always_inline"
            | "__pure"
            | "__pure2"
            | "__dead2"
            | "__unused"
            | "__used"
            | "__cold"
            | "__hot"
            | "__result_use_check"
            | "__swift_nonisolated"
            | "__swift_nonisolated_unsafe"
            | "_Noreturn"
            | "noreturn"
            | "CF_IMPLICIT_BRIDGING_ENABLED"
            | "CF_IMPLICIT_BRIDGING_DISABLED"
            | "CF_EXPORT"
            | "CF_INLINE"
            | "CF_EXTERN_C_BEGIN"
            | "CF_EXTERN_C_END"
            | "SDL_NORETURN"
            | "SDL_FORCE_INLINE"
            | "SDL_INLINE"
            | "SDL_INOUT_Z_CAP"
            | "SDL_OUT_Z_CAP"
            | "SDL_IN_BYTECAP"
            | "SDL_OUT_BYTECAP"
            | "SDL_INOUT_BYTECAP"
            | "SDL_PRINTF_FORMAT_STRING"
            | "SDL_SCANF_FORMAT_STRING"
            | "SDL_MUST_CHECK"
            | "SDL_MALLOC"
            | "SDL_ANALYZER_NORETURN"
            | "SDL_DECLSPEC"
            | "SDLCALL"
    )
}

/// Single-pass O(N) string/comment-aware Apple SDK & Clang attribute/availability stripper.
/// Preserves newlines 1:1 so line numbers and diagnostics stay exact.
pub fn sanitize_apple_c_attributes_fast(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        // Line comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            out.push(b'/');
            out.push(b'*');
            i += 2;
            while i < n {
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    out.push(b'*');
                    out.push(b'/');
                    i += 2;
                    break;
                }
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }
        // String or char literal
        if b == b'"' || b == b'\'' {
            let quote = b;
            out.push(b);
            i += 1;
            while i < n {
                let c = bytes[i];
                out.push(c);
                i += 1;
                if c == b'\\' && i < n {
                    out.push(bytes[i]);
                    i += 1;
                    continue;
                }
                if c == quote {
                    break;
                }
            }
            continue;
        }
        // Identifier check
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < n && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let ident = &src[start..i];
            if is_strippable_paren_annotation(ident) {
                // Look ahead past spaces/tabs for `(`
                let mut k = i;
                let mut nl_count = 0usize;
                while k < n && matches!(bytes[k], b' ' | b'\t' | b'\r' | b'\n') {
                    if bytes[k] == b'\n' {
                        nl_count += 1;
                    }
                    k += 1;
                }
                if k < n && bytes[k] == b'(' {
                    // Balanced paren skip (string/char literal safe!)
                    let mut depth = 0i32;
                    let mut p = k;
                    while p < n {
                        let pc = bytes[p];
                        if pc == b'\n' {
                            nl_count += 1;
                        } else if pc == b'"' || pc == b'\'' {
                            let q = pc;
                            p += 1;
                            while p < n {
                                if bytes[p] == b'\n' {
                                    nl_count += 1;
                                }
                                if bytes[p] == b'\\' && p + 1 < n {
                                    p += 2;
                                    continue;
                                }
                                if bytes[p] == q {
                                    break;
                                }
                                p += 1;
                            }
                        } else if pc == b'(' {
                            depth += 1;
                        } else if pc == b')' {
                            depth -= 1;
                            if depth == 0 {
                                p += 1;
                                break;
                            }
                        }
                        p += 1;
                    }
                    out.push(b' ');
                    out.resize(out.len() + nl_count, b'\n');
                    i = p;
                    continue;
                }
            }
            if is_strippable_bare_qualifier(ident) {
                // Some SDL SAL annotations take `(cap)` e.g. `SDL_OUT_BYTECAP(x)`!
                if ident.starts_with("SDL_") && (ident.ends_with("CAP") || ident.contains("BYTECAP")) {
                    let mut k = i;
                    while k < n && matches!(bytes[k], b' ' | b'\t') {
                        k += 1;
                    }
                    if k < n && bytes[k] == b'(' {
                        let mut depth = 0i32;
                        let mut p = k;
                        while p < n {
                            if bytes[p] == b'(' {
                                depth += 1;
                            } else if bytes[p] == b')' {
                                depth -= 1;
                                if depth == 0 {
                                    p += 1;
                                    break;
                                }
                            }
                            p += 1;
                        }
                        out.push(b' ');
                        i = p;
                        continue;
                    }
                }
                out.push(b' ');
                continue;
            }
            out.extend_from_slice(ident.as_bytes());
            continue;
        }

        out.push(b);
        i += 1;
    }

    // SAFETY: We only copied valid UTF-8 slices or ASCII bytes (`' '`, `'\n'`).
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

/// Built-in Virtual C99 / POSIX / Apple Availability Header Shim content injected when
/// pure-C99 TUs `#include <setjmp.h>`, `<time.h>`, `<locale.h>`, `<dlfcn.h>`, `<pthread.h>`,
/// `<dirent.h>`, `<sys/stat.h>`, `<sys/time.h>`, `<Availability*.h>`, `<TargetConditionals.h>`, etc.
pub fn virtual_c99_system_header_shim(rel: &str) -> Option<&'static str> {
    match rel {
        "Availability.h"
        | "AvailabilityMacros.h"
        | "AvailabilityInternal.h"
        | "AvailabilityInternalLegacy.h"
        | "AvailabilityVersions.h"
        | "os/availability.h"
        | "TargetConditionals.h"
        | "ConditionalMacros.h"
        | "sys/cdefs.h"
        | "_types.h"
        | "sys/_types.h"
        | "machine/types.h"
        | "arm/types.h"
        | "alloca.h"
        | "stdnoreturn.h"
        | "stdbool.h"
        | "stddef.h"
        | "stdint.h"
        | "inttypes.h"
        | "limits.h"
        | "float.h"
        | "assert.h"
        | "errno.h"
        | "sys/errno.h"
        | "ctype.h"
        | "wctype.h"
        | "string.h"
        | "strings.h"
        | "stdlib.h"
        | "stdio.h"
        | "math.h"
        | "libgen.h" => Some(""),
        "stdarg.h" => Some(""),
        "wchar.h" => Some(
            "typedef int wint_t;\ntypedef long mbstate_t;\n\
             size_t wcslen(const wchar_t *s);\n\
             int wcscmp(const wchar_t *a, const wchar_t *b);\n\
             int wcsncmp(const wchar_t *a, const wchar_t *b, size_t n);\n\
             wchar_t *wcscpy(wchar_t *d, const wchar_t *s);\n\
             wchar_t *wcschr(const wchar_t *s, wchar_t c);\n",
        ),
        "setjmp.h" => Some(
            "typedef long jmp_buf[37];\n\
             typedef long sigjmp_buf[38];\n\
             int setjmp(jmp_buf env);\n\
             void longjmp(jmp_buf env, int val);\n\
             int _setjmp(jmp_buf env);\n\
             void _longjmp(jmp_buf env, int val);\n",
        ),
        "signal.h" | "sys/signal.h" => Some(
            "typedef int sig_atomic_t;\n\
             typedef void (*sig_t)(int);\n\
             int raise(int sig);\n\
             int kill(int pid, int sig);\n",
        ),
        "locale.h" => Some(
            "struct lconv {\n\
               char *decimal_point;\n\
               char *thousands_sep;\n\
               char *grouping;\n\
               char *int_curr_symbol;\n\
               char *currency_symbol;\n\
               char *mon_decimal_point;\n\
               char *mon_thousands_sep;\n\
               char *mon_grouping;\n\
               char *positive_sign;\n\
               char *negative_sign;\n\
             };\n\
             char *setlocale(int category, const char *locale);\n\
             struct lconv *localeconv(void);\n",
        ),
        "time.h" => Some(
            "typedef unsigned long clock_t;\n\
             struct tm {\n\
               int tm_sec; int tm_min; int tm_hour; int tm_mday; int tm_mon;\n\
               int tm_year; int tm_wday; int tm_yday; int tm_isdst;\n\
               long tm_gmtoff; char *tm_zone;\n\
             };\n\
             struct timespec { long tv_sec; long tv_nsec; };\n\
             clock_t clock(void);\n\
             double difftime(time_t t1, time_t t0);\n\
             int clock_gettime(int clk_id, struct timespec *tp);\n\
             int nanosleep(const struct timespec *rqtp, struct timespec *rmtp);\n",
        ),
        "sys/time.h" => Some(
            "struct timeval { long tv_sec; int tv_usec; };\n\
             struct timezone { int tz_minuteswest; int tz_dsttime; };\n\
             int gettimeofday(struct timeval *tv, void *tz);\n",
        ),
        "sys/types.h" | "sys/param.h" => Some(
            "typedef unsigned int uid_t;\n\
             typedef unsigned int gid_t;\n\
             typedef unsigned int id_t;\n\
             typedef unsigned short nlink_t;\n\
             typedef int dev_t;\n\
             typedef unsigned long long ino_t;\n\
             typedef long blkcnt_t;\n\
             typedef int blksize_t;\n",
        ),
        "sys/stat.h" => Some(
            "struct stat {\n\
               int st_dev; unsigned short st_mode; unsigned short st_nlink;\n\
               unsigned long long st_ino; unsigned int st_uid; unsigned int st_gid;\n\
               int st_rdev; long st_atime; long st_atimensec;\n\
               long st_mtime; long st_mtimensec; long st_ctime; long st_ctimensec;\n\
               long long st_size; long long st_blocks; int st_blksize;\n\
               unsigned int st_flags; unsigned int st_gen;\n\
             };\n\
             int chmod(const char *path, mode_t mode);\n",
        ),
        "unistd.h" | "fcntl.h" | "sys/fcntl.h" | "sys/wait.h" | "sys/ioctl.h" | "getopt.h"
        | "utime.h" | "poll.h" | "sys/select.h" => Some(
            "char *getcwd(char *buf, size_t size);\n\
             int chdir(const char *path);\n\
             int rmdir(const char *path);\n\
             unsigned int sleep(unsigned int seconds);\n\
             int usleep(unsigned int usec);\n\
             int getpid(void);\n\
             long sysconf(int name);\n\
             int dup(int fd);\n\
             int dup2(int fd, int fd2);\n\
             int pipe(int fds[2]);\n\
             int fsync(int fd);\n\
             int ftruncate(int fd, off_t length);\n\
             off_t lseek(int fd, off_t offset, int whence);\n",
        ),
        "dlfcn.h" => Some(
            "typedef struct dl_info {\n\
               const char *dli_fname; void *dli_fbase;\n\
               const char *dli_sname; void *dli_saddr;\n\
             } Dl_info;\n\
             void *dlopen(const char *path, int mode);\n\
             void *dlsym(void *handle, const char *symbol);\n\
             int dlclose(void *handle);\n\
             char *dlerror(void);\n\
             int dladdr(const void *addr, Dl_info *info);\n",
        ),
        "dirent.h" => Some(
            "typedef struct __dirdesc DIR;\n\
             struct dirent {\n\
               unsigned long long d_ino; unsigned long long d_seekoff;\n\
               unsigned short d_reclen; unsigned short d_namlen;\n\
               unsigned char d_type; char d_name[1024];\n\
             };\n\
             DIR *opendir(const char *name);\n\
             struct dirent *readdir(DIR *dirp);\n\
             int closedir(DIR *dirp);\n",
        ),
        "pthread.h" | "sched.h" | "os/lock.h" => Some(
            "typedef void *pthread_t;\n\
             typedef struct { long __sig; char __opaque[56]; } pthread_mutex_t;\n\
             typedef struct { long __sig; char __opaque[8]; } pthread_mutexattr_t;\n\
             typedef struct { long __sig; char __opaque[40]; } pthread_cond_t;\n\
             typedef struct { long __sig; char __opaque[8]; } pthread_condattr_t;\n\
             typedef unsigned long pthread_key_t;\n\
             typedef unsigned int os_unfair_lock;\n\
             int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *a);\n\
             int pthread_mutex_destroy(pthread_mutex_t *m);\n\
             int pthread_mutex_lock(pthread_mutex_t *m);\n\
             int pthread_mutex_trylock(pthread_mutex_t *m);\n\
             int pthread_mutex_unlock(pthread_mutex_t *m);\n\
             pthread_t pthread_self(void);\n\
             int sched_yield(void);\n",
        ),
        "sys/mman.h" => Some(
            "void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset);\n\
             int munmap(void *addr, size_t len);\n\
             int mprotect(void *addr, size_t len, int prot);\n",
        ),
        "sys/utsname.h" => Some(
            "struct utsname { char sysname[256]; char nodename[256]; char release[256]; char version[256]; char machine[256]; };\nint uname(struct utsname *name);\n",
        ),
        "sys/sysctl.h" => Some(
            "int sysctl(int *name, unsigned int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen);\n\
             int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);\n",
        ),
        "mach/mach_time.h" => Some(
            "typedef struct mach_timebase_info { unsigned int numer; unsigned int denom; } mach_timebase_info_data_t;\n\
             uint64_t mach_absolute_time(void);\n\
             int mach_timebase_info(mach_timebase_info_data_t *info);\n",
        ),
        _ => None,
    }
}

fn collect_sdk_headers(root: &Path, max_headers: usize) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let usr_inc = root.join("usr").join("include");
    let mut stack = Vec::new();
    if usr_inc.is_dir() {
        stack.push(usr_inc);
    } else if root.is_dir() {
        stack.push(root.to_path_buf());
    }
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|s| s.to_str()) == Some("h") {
                files.push(p);
                if files.len() >= max_headers {
                    return files;
                }
            }
        }
    }
    files
}

pub fn run_sdk_symtab(cfg: &SdkSymtabConfig) -> Result<SdkSymtabReport, String> {
    let t0 = Instant::now();
    let limit = cfg.max_headers.max(1);
    let headers = collect_sdk_headers(&cfg.sdk_root, limit);

    let mut total_bytes = 0usize;
    let mut typedef_map: BTreeMap<String, String> = BTreeMap::new();
    let mut macro_constants: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_funcs: BTreeSet<String> = BTreeSet::new();
    let mut func_protos: Vec<SdkFuncProtoEntry> = Vec::new();

    // Seed built-in Apple/Darwin C99 baseline typedefs so even a minimal synthesized SDK reports rich types
    for (alias, target) in [
        ("size_t", "unsigned long"),
        ("ssize_t", "long"),
        ("ptrdiff_t", "long"),
        ("intptr_t", "long"),
        ("uintptr_t", "unsigned long"),
        ("off_t", "long long"),
        ("time_t", "long"),
        ("clock_t", "unsigned long"),
        ("pid_t", "int"),
        ("uid_t", "unsigned int"),
        ("gid_t", "unsigned int"),
        ("mode_t", "unsigned short"),
        ("wchar_t", "int"),
        ("jmp_buf", "long[37]"),
        ("sigjmp_buf", "long[38]"),
        ("CFIndex", "long"),
        ("CFOptionFlags", "unsigned long"),
        ("CFTypeID", "unsigned long"),
        ("CFHashCode", "unsigned long"),
        ("CGFloat", "double"),
        ("NSInteger", "long"),
        ("NSUInteger", "unsigned long"),
        ("OSStatus", "int"),
        ("kern_return_t", "int"),
        ("mach_port_t", "unsigned int"),
    ] {
        typedef_map.insert(alias.to_string(), target.to_string());
    }

    for hp in &headers {
        let Ok(raw) = fs::read_to_string(hp) else {
            continue;
        };
        total_bytes += raw.len();
        let rel = hp
            .strip_prefix(&cfg.sdk_root)
            .unwrap_or(hp)
            .to_string_lossy()
            .replace('\\', "/");
        let clean = sanitize_apple_c_attributes_fast(&raw);

        for line in clean.lines() {
            let tr = line.trim();
            if let Some(rest) = tr.strip_prefix("#define ") {
                let mut parts = rest.split_whitespace();
                if let (Some(name), Some(val)) = (parts.next(), parts.next()) {
                    if !name.contains('(')
                        && name.bytes().all(is_ident_cont)
                        && (val.starts_with("0x")
                            || val.bytes().next().is_some_and(|c| c.is_ascii_digit()))
                    {
                        macro_constants.entry(name.to_string()).or_insert_with(|| val.to_string());
                    }
                }
                continue;
            }
            if let Some(rest) = tr.strip_prefix("typedef ") {
                if let Some(semi) = rest.strip_suffix(';') {
                    let body = semi.trim();
                    if !body.contains('{') && !body.contains('(') {
                        if let Some(last_sp) = body.rfind(|c: char| c.is_ascii_whitespace() || c == '*') {
                            let alias = body[last_sp + 1..].trim();
                            let target = body[..=last_sp].trim();
                            if !alias.is_empty()
                                && alias.bytes().all(is_ident_cont)
                                && !target.is_empty()
                            {
                                typedef_map.insert(alias.to_string(), target.to_string());
                            }
                        }
                    }
                }
                continue;
            }
            // Lightweight top-level C function prototype scan (`RetType fn_name(args...) [stripped_attrs];`)
            if let Some(decl) = tr.strip_suffix(';').map(str::trim_end) {
                if decl.ends_with(')') && !tr.starts_with('#') && !tr.starts_with("typedef ") {
                    if let Some(lp) = decl.find('(') {
                        let prefix = decl[..lp].trim();
                        let args_str = decl[lp + 1..decl.len() - 1].trim();
                    if !prefix.is_empty() && !args_str.contains('(') {
                        if let Some(split_pos) =
                            prefix.rfind(|c: char| c.is_ascii_whitespace() || c == '*')
                        {
                            let fname = prefix[split_pos + 1..].trim();
                            let ret_ty = prefix[..=split_pos]
                                .trim()
                                .trim_start_matches("extern ")
                                .trim();
                            if !fname.is_empty()
                                && fname.bytes().all(is_ident_cont)
                                && !ret_ty.is_empty()
                                && seen_funcs.insert(fname.to_string())
                            {
                                let is_var = args_str.contains("...");
                                let arity = if args_str.is_empty() || args_str == "void" {
                                    0
                                } else {
                                    args_str
                                        .split(',')
                                        .filter(|p| p.trim() != "...")
                                        .count()
                                };
                                func_protos.push(SdkFuncProtoEntry {
                                    name: fname.to_string(),
                                    ret_c_type: ret_ty.to_string(),
                                    arity,
                                    is_variadic: is_var,
                                    header: rel.clone(),
                                });
                            }
                        }
                    }
                }
            }
            }
        }
    }

    let sample_typedefs: Vec<String> = typedef_map
        .iter()
        .take(16)
        .map(|(k, v)| format!("{k} = {v}"))
        .collect();

    let mut rep = SdkSymtabReport {
        ok: true,
        sdk_root: cfg.sdk_root.to_string_lossy().into_owned(),
        headers_scanned: headers.len(),
        total_bytes_scanned: total_bytes,
        typedefs_extracted: typedef_map.len(),
        func_protos_extracted: func_protos.len(),
        macro_constants_extracted: macro_constants.len(),
        sample_typedefs,
        typedef_map,
        func_protos,
        macro_constants,
        output_path: None,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    };

    if let Some(out_p) = &cfg.output {
        if let Some(parent) = out_p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        rep.output_path = Some(out_p.to_string_lossy().into_owned());
        let encoded =
            serde_json::to_vec_pretty(&rep).map_err(|e| format!("JSON encode error: {e}"))?;
        fs::write(out_p, encoded)
            .map_err(|e| format!("Failed writing {}: {e}", out_p.display()))?;
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_strips_nested_apple_availability_and_attributes_preserving_lines() {
        let raw = "extern int foo(const char * _Nullable p) __API_AVAILABLE(macos(15.0), ios(18.0)) __attribute__((__format__(__printf__, 1, 0))) __DARWIN_ALIAS(foo);\nint bar = 42;\n";
        let clean = sanitize_apple_c_attributes_fast(raw);
        assert_eq!(clean.lines().count(), 2);
        assert!(!clean.contains("__API_AVAILABLE"));
        assert!(!clean.contains("__attribute__"));
        assert!(!clean.contains("__DARWIN_ALIAS"));
        assert!(!clean.contains("_Nullable"));
        assert!(clean.contains("extern int foo(const char *   p)"));
        assert!(clean.contains("int bar = 42;"));
    }
}
