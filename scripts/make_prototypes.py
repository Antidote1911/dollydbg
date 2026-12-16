#!/usr/bin/env python3
"""Fabrique resources/decompiler/{linux,windows}{64,32}.txt : prototypes et types de la libc et de Windows.

Le décompilateur s'en sert pour nommer et typer les arguments des appels (src/decompiler/decompilerfacts.cpp). Tout est
lu par libclang dans les en-têtes installés (glibc ; mingw-w64) : tailles et décalages sont donc ceux du compilateur,
pour chacune des quatre cibles. À relancer à la main ; les fichiers produits sont dans le dépôt.

Une ligne par élément, champs séparés par des tabulations :
  F  nom  retour  drapeaux (v : « … », s : stdcall)  [type  nom]…
  T  nom  type désigné
  S  nom  taille  [décalage  taille  type  nom]…     (U : union)
  E  nom  taille  [valeur  nom]…
"""
import pathlib
import re
import subprocess
import sys

import clang.cindex as c

ROOT = pathlib.Path(__file__).resolve().parent.parent
LINUX = """stdio stdlib string strings ctype wchar wctype math complex fenv time unistd fcntl signal errno pthread semaphore dirent
dlfcn setjmp locale poll termios pwd grp glob fnmatch regex getopt iconv langinfo syslog utime spawn sched ucontext link elf execinfo search
netdb ifaddrs mqueue aio ftw libgen malloc mntent monetary netinet/in netinet/tcp netinet/ip arpa/inet net/if pty shadow stdarg inttypes
threads uchar wordexp sys/types sys/stat sys/mman sys/socket sys/un sys/time sys/resource sys/wait sys/select sys/ioctl sys/epoll
sys/eventfd sys/signalfd sys/timerfd sys/inotify sys/ptrace sys/sendfile sys/uio sys/utsname sys/statvfs sys/statfs sys/mount sys/prctl
sys/random sys/reboot sys/sem sys/shm sys/msg sys/ipc sys/sysinfo sys/syscall sys/times sys/file sys/personality sys/user sys/xattr
sys/fanotify sys/auxv sys/uio""".split()
WINDOWS = """winsock2 ws2tcpip windows shellapi shlobj shlwapi commctrl commdlg wininet tlhelp32 psapi dbghelp winternl bcrypt
wincrypt iphlpapi ole2 objbase oleauto userenv wtsapi32 setupapi mmsystem dwmapi uxtheme lmcons lmaccess lmshare sddl aclapi winsvc
winreg winver wingdi imm rpcdce tchar stdio stdlib string mbstring wchar wctype ctype conio direct io process math time sys/stat
sys/timeb fcntl signal setjmp locale malloc errno float search share stdint inttypes GL/gl GL/glu d3d9 d3d11 dinput dsound xinput""".split()
# Absents des en-têtes, courants dans les programmes : appels vérifiés de la glibc, exécution C et C++.
EXTRA_COMMON = """
void __cxa_throw(void *object, void *type, void (*destructor)(void *));
void *__cxa_allocate_exception(size_t size);
void __cxa_free_exception(void *object);
void *__cxa_begin_catch(void *exception);
void __cxa_end_catch(void);
void __cxa_rethrow(void);
int __cxa_guard_acquire(void *guard);
void __cxa_guard_release(void *guard);
void __cxa_guard_abort(void *guard);
void __cxa_pure_virtual(void);
void __cxa_bad_cast(void);
void *__dynamic_cast(const void *object, const void *from, const void *to, ptrdiff_t hint);
void _Unwind_Resume(void *exception);
"""
EXTRA_LINUX = EXTRA_COMMON + """
int __printf_chk(int flag, const char *format, ...);
int __fprintf_chk(FILE *stream, int flag, const char *format, ...);
int __sprintf_chk(char *s, int flag, size_t size, const char *format, ...);
int __snprintf_chk(char *s, size_t n, int flag, size_t size, const char *format, ...);
int __vprintf_chk(int flag, const char *format, va_list args);
int __vfprintf_chk(FILE *stream, int flag, const char *format, va_list args);
int __vsnprintf_chk(char *s, size_t n, int flag, size_t size, const char *format, va_list args);
int __asprintf_chk(char **out, int flag, const char *format, ...);
int __dprintf_chk(int fd, int flag, const char *format, ...);
void *__memcpy_chk(void *dest, const void *src, size_t n, size_t size);
void *__memmove_chk(void *dest, const void *src, size_t n, size_t size);
void *__memset_chk(void *s, int c, size_t n, size_t size);
char *__strcpy_chk(char *dest, const char *src, size_t size);
char *__strncpy_chk(char *dest, const char *src, size_t n, size_t size);
char *__strcat_chk(char *dest, const char *src, size_t size);
char *__strncat_chk(char *dest, const char *src, size_t n, size_t size);
char *__fgets_chk(char *s, size_t size, int n, FILE *stream);
ssize_t __read_chk(int fd, void *buf, size_t n, size_t size);
int __isoc99_scanf(const char *format, ...);
int __isoc99_sscanf(const char *s, const char *format, ...);
int __isoc99_fscanf(FILE *stream, const char *format, ...);
int __isoc23_scanf(const char *format, ...);
int __isoc23_sscanf(const char *s, const char *format, ...);
int __isoc23_fscanf(FILE *stream, const char *format, ...);
long __isoc23_strtol(const char *nptr, char **endptr, int base);
unsigned long __isoc23_strtoul(const char *nptr, char **endptr, int base);
long long __isoc23_strtoll(const char *nptr, char **endptr, int base);
unsigned long long __isoc23_strtoull(const char *nptr, char **endptr, int base);
void __stack_chk_fail(void);
int __libc_start_main(int (*main)(int, char **, char **), int argc, char **argv, void (*init)(void), void (*fini)(void), void (*rtld_fini)(void), void *stack_end);
void __cxa_finalize(void *d);
int __cxa_atexit(void (*f)(void *), void *arg, void *d);
"""
EXTRA_WINDOWS = EXTRA_COMMON + """
void _CxxThrowException(void *object, void *info);
void _invalid_parameter_noinfo(void);
"""
TARGETS = {
    "linux64": (LINUX, EXTRA_LINUX, ["--target=x86_64-linux-gnu", "-D_GNU_SOURCE"]),
    "linux32": (LINUX, EXTRA_LINUX, ["--target=i686-linux-gnu", "-D_GNU_SOURCE"]),
    "windows64": (WINDOWS, EXTRA_WINDOWS, ["--target=x86_64-w64-mingw32", "--sysroot=/usr/x86_64-w64-mingw32", "-isystem/usr/x86_64-w64-mingw32/include"]),
    "windows32": (WINDOWS, EXTRA_WINDOWS, ["--target=i686-w64-mingw32", "--sysroot=/usr/i686-w64-mingw32", "-isystem/usr/i686-w64-mingw32/include"]),
}
K, T = c.CursorKind, c.TypeKind
RECORDS = (K.STRUCT_DECL, K.UNION_DECL)


class Target:
    def __init__(self):
        self.lines, self.done, self.names = {}, set(), {}

    def unnamed(self, decl):
        name = decl.spelling
        return not name or "(" in name or " " in name

    def record_name(self, decl, hint):
        if not self.unnamed(decl):
            return decl.spelling
        return self.names.setdefault(decl.get_usr() or str(decl.location), hint)

    def text(self, t, hint):
        """Type écrit comme en C, sans const ; les types nommés rencontrés sont décrits à leur tour."""
        kind = t.kind
        if kind in (T.POINTER, T.LVALUEREFERENCE, T.BLOCKPOINTER):
            to = t.get_pointee()
            if to.get_canonical().kind in (T.FUNCTIONPROTO, T.FUNCTIONNOPROTO) and to.kind != T.TYPEDEF:
                return "code*"
            return self.text(to, hint) + "*"
        if kind == T.CONSTANTARRAY:
            return self.array(t, hint)
        if kind in (T.INCOMPLETEARRAY, T.VARIABLEARRAY):
            return self.text(t.element_type, hint) + "*"
        if kind in (T.FUNCTIONPROTO, T.FUNCTIONNOPROTO):
            return "code"
        if kind == T.ELABORATED or (kind == T.UNEXPOSED and t.get_canonical().kind != kind):
            decl = t.get_declaration()
            return self.text(decl.type if decl.kind != K.NO_DECL_FOUND and decl.type.kind != kind else t.get_canonical(), hint)
        decl = t.get_declaration()
        if kind == T.TYPEDEF:
            name = decl.spelling
            if name in ("size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t", "wchar_t", "bool") or re.fullmatch(r"u?int(8|16|32|64)_t", name):
                return name
            if "va_list" in name:
                return "void*"
            if ("T", name) not in self.done:
                self.done.add(("T", name))
                to = self.text(decl.underlying_typedef_type, name)
                if to != name:
                    self.lines.setdefault(name, f"T\t{name}\t{to}")
            return name
        if kind == T.RECORD:
            return self.record(t, decl, hint)
        if kind == T.ENUM:
            return self.enum(decl, hint)
        name = t.get_canonical().spelling
        return re.sub(r"\b(const|volatile|restrict|__restrict)\b", "", name).strip()

    def array(self, t, hint):
        dims = ""
        while t.kind == T.CONSTANTARRAY:
            dims += f"[{t.element_count}]"
            t = t.element_type
        return self.text(t, hint) + dims

    def enum(self, decl, hint):
        name = self.record_name(decl, hint)
        if ("R", name) not in self.done:
            self.done.add(("R", name))
            size = decl.type.get_size()
            values = [f"{v.enum_value}\t{v.spelling}" for v in decl.get_children() if v.kind == K.ENUM_CONSTANT_DECL]
            if size > 0 and values:
                self.lines.setdefault(name, "\t".join([f"E\t{name}\t{size}"] + values))
        return name

    def record(self, t, decl, hint):
        decl = decl.get_definition() or decl
        name = self.record_name(decl, hint)
        if ("R", name) in self.done:
            return name
        self.done.add(("R", name))
        size = t.get_size()
        if size <= 0 or not decl.is_definition():
            return name
        fields = []
        self.members(t, decl, 0, name, fields)
        tag = "U" if decl.kind == K.UNION_DECL else "S"
        self.lines[name] = "\t".join([f"{tag}\t{name}\t{size}"] + fields)
        return name

    def members(self, t, decl, base, name, fields):
        seen = set()
        for f in t.get_fields():
            if f.is_bitfield():
                continue
            at = f.get_field_offsetof() // 8
            label = f.spelling if f.spelling and "(" not in f.spelling else f"field_{at:x}"
            if label in seen:
                continue
            seen.add(label)
            size = f.type.get_size()
            if size <= 0:
                continue
            fields.append(f"{base + at}\t{size}\t{self.text(f.type, name + '_' + label)}\t{label}")

    def function(self, f):
        name = f.spelling
        kind = f.type
        if name in self.done or name.startswith(("_mm", "__builtin", "__m", "_Interlocked", "Interlocked")) or f.storage_class == c.StorageClass.STATIC:
            return
        self.done.add(name)
        flags = ""
        if kind.kind == T.FUNCTIONPROTO and kind.is_function_variadic():
            flags += "v"
        if c.conf.lib.clang_getFunctionTypeCallingConv(kind) == 2:
            flags += "s"
        parts = ["F", name, self.text(f.result_type, name + "_return"), flags]
        for i, a in enumerate(f.get_arguments(), 1):
            parts += [self.text(a.type, f"{name}_{i}"), a.spelling.lstrip("_") or f"param_{i}"]
        self.lines["F " + name] = "\t".join(parts)


def walk(cursor, out):
    for d in cursor.get_children():
        if d.kind == K.FUNCTION_DECL:
            out.function(d)
        elif d.kind in (K.LINKAGE_SPEC, K.UNEXPOSED_DECL):
            walk(d, out)


def main():
    c.conf.lib.clang_getFunctionTypeCallingConv.argtypes = [c.Type]
    own = ["-resource-dir", subprocess.run(["clang", "-print-resource-dir"], capture_output=True, text=True, check=True).stdout.strip()]
    for name, (headers, extra, args) in TARGETS.items():
        out = Target()
        # winhttp.h et wininet.h déclarent autrement les mêmes noms : chacun son unité.
        for group in (headers, ["windows", "winhttp"] if name.startswith("windows") else []):
            if not group:
                continue
            present = [f"#if __has_include(<{h}.h>)\n#include <{h}.h>\n#endif" for h in group]
            source = "\n".join(["#include <stdio.h>", "#include <stddef.h>", "#include <stdarg.h>"] + present) + "\n" + (extra if group is headers else "")
            if name.startswith("windows"):
                source = "#include <winsock2.h>\n" + source
            unit = c.Index.create().parse("all.c", ["-std=gnu17", "-w", "-ferror-limit=0"] + own + args, [("all.c", source)])
            errors = [d for d in unit.diagnostics if d.severity >= c.Diagnostic.Error]
            for d in errors[:8]:
                print(f"{name}: {d}", file=sys.stderr)
            if errors:  # un type non résolu deviendrait « int » : mieux vaut ne rien écrire
                sys.exit(1)
            walk(unit.cursor, out)
        text = "\n".join(out.lines[k] for k in sorted(out.lines)) + "\n"
        (ROOT / "resources/decompiler" / f"{name}.txt").write_text(text, encoding="utf-8")
        count = sum(1 for k in out.lines if k.startswith("F "))
        print(f"{name} : {count} fonctions, {len(out.lines) - count} types, {len(text) // 1024} Kio")


main()
