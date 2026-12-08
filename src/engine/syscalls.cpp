#include "syscalls.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace cm {

namespace {

// Types des arguments, un caractère chacun :
//   i entier signé (32 bits)   u entier non signé   x hexadécimal   o octal
//   p pointeur (NULL si nul)   s chaîne du processus   d descripteur de dossier (AT_FDCWD)
//   O drapeaux d'ouverture (O_RDONLY|O_CLOEXEC)   P protection (PROT_READ|PROT_EXEC)
//   M drapeaux de mmap (MAP_PRIVATE|MAP_ANONYMOUS)   R requête de ptrace (PTRACE_TRACEME)
struct Signature {
    const char* name;
    const char* args;
};

const Signature kSignatures[] = {
    {"read", "ipu"}, {"write", "ipu"}, {"open", "sOo"}, {"openat", "dsOo"}, {"openat2", "dspu"}, {"close", "i"},
    {"stat", "sp"}, {"fstat", "ip"}, {"lstat", "sp"}, {"newfstatat", "dspx"}, {"statx", "dsxxp"}, {"poll", "pui"},
    {"lseek", "iii"}, {"mmap", "puPMii"}, {"mprotect", "puP"}, {"munmap", "pu"}, {"brk", "p"}, {"mremap", "puuxp"},
    {"madvise", "pui"}, {"msync", "pux"}, {"rt_sigaction", "ippu"}, {"rt_sigprocmask", "ippu"}, {"rt_sigreturn", ""},
    {"sigaltstack", "pp"}, {"ioctl", "ixp"}, {"pread64", "ipui"}, {"pwrite64", "ipui"}, {"readv", "ipi"},
    {"writev", "ipi"}, {"access", "sx"}, {"faccessat", "dsx"}, {"faccessat2", "dsxx"}, {"pipe", "p"}, {"pipe2", "px"},
    {"select", "ipppp"}, {"sched_yield", ""}, {"dup", "i"}, {"dup2", "ii"}, {"dup3", "iix"}, {"pause", ""},
    {"nanosleep", "pp"}, {"clock_nanosleep", "ixpp"}, {"clock_gettime", "ip"}, {"clock_getres", "ip"},
    {"gettimeofday", "pp"}, {"time", "p"}, {"times", "p"}, {"alarm", "u"}, {"getitimer", "ip"}, {"setitimer", "ipp"},
    {"timerfd_create", "ix"}, {"timerfd_settime", "ixpp"}, {"timerfd_gettime", "ip"}, {"getpid", ""}, {"getppid", ""},
    {"gettid", ""}, {"getuid", ""}, {"geteuid", ""}, {"getgid", ""}, {"getegid", ""}, {"setuid", "i"}, {"setgid", "i"},
    {"getpgrp", ""}, {"setsid", ""}, {"socket", "iii"}, {"connect", "ipu"}, {"accept", "ipp"}, {"accept4", "ippx"},
    {"bind", "ipu"}, {"listen", "ii"}, {"shutdown", "ii"}, {"sendto", "ipuxpu"}, {"recvfrom", "ipuxpp"},
    {"sendmsg", "ipx"}, {"recvmsg", "ipx"}, {"getsockopt", "iiipp"}, {"setsockopt", "iiipu"}, {"getsockname", "ipp"},
    {"getpeername", "ipp"}, {"socketpair", "iiip"}, {"clone", "xpppp"}, {"clone3", "pu"}, {"fork", ""}, {"vfork", ""},
    {"execve", "spp"}, {"execveat", "dsppx"}, {"exit", "i"}, {"exit_group", "i"}, {"wait4", "ipxp"},
    {"waitid", "iipxp"}, {"kill", "ii"}, {"tkill", "ii"}, {"tgkill", "iii"}, {"uname", "p"}, {"fcntl", "iix"},
    {"flock", "ii"}, {"fsync", "i"}, {"fdatasync", "i"}, {"truncate", "si"}, {"ftruncate", "ii"},
    {"getdents", "ipu"}, {"getdents64", "ipu"}, {"getcwd", "pu"}, {"chdir", "s"}, {"fchdir", "i"}, {"rename", "ss"},
    {"renameat", "dsds"}, {"renameat2", "dsdsx"}, {"mkdir", "so"}, {"mkdirat", "dso"}, {"rmdir", "s"},
    {"creat", "so"}, {"link", "ss"}, {"unlink", "s"}, {"unlinkat", "dsx"}, {"symlink", "ss"}, {"readlink", "spu"},
    {"readlinkat", "dspu"}, {"chmod", "so"}, {"fchmod", "io"}, {"chown", "sii"}, {"umask", "o"},
    {"getrlimit", "ip"}, {"setrlimit", "ip"}, {"prlimit64", "iipp"}, {"getrusage", "ip"}, {"sysinfo", "p"},
    {"ptrace", "Ripp"}, {"prctl", "ixxxx"}, {"arch_prctl", "xp"}, {"personality", "x"}, {"seccomp", "uxp"},
    {"futex", "pixppx"}, {"set_tid_address", "p"}, {"set_robust_list", "pu"}, {"rseq", "puxx"},
    {"getrandom", "pux"}, {"memfd_create", "sx"}, {"process_vm_readv", "ipupux"}, {"process_vm_writev", "ipupux"},
    {"epoll_create", "i"}, {"epoll_create1", "x"}, {"epoll_ctl", "iiip"}, {"epoll_wait", "ipii"},
    {"epoll_pwait", "ipiipu"}, {"eventfd", "u"}, {"eventfd2", "ux"}, {"inotify_init1", "x"},
    {"inotify_add_watch", "isx"}, {"mlock", "pu"}, {"munlock", "pu"}, {"shmget", "iux"}, {"shmat", "ipx"},
    {"sched_getaffinity", "iup"}, {"sched_setaffinity", "iup"}, {"ppoll", "puppu"}, {"pselect6", "ippppp"},
    {"utimensat", "dspx"}, {"sendfile", "iipu"}, {"mincore", "pup"}, {"pkey_mprotect", "puPi"}, {"close_range", "uux"},
    {"mount", "sssxp"}, {"umount2", "sx"}, {"chroot", "s"}, {"sethostname", "su"}, {"kcmp", "iiiuu"},
    {"perf_event_open", "piiix"}, {"userfaultfd", "x"}, {"io_uring_setup", "up"}, {"pidfd_open", "ix"},
};

const char* const kErrno[] = {
    nullptr, "EPERM", "ENOENT", "ESRCH", "EINTR", "EIO", "ENXIO", "E2BIG", "ENOEXEC", "EBADF", "ECHILD", "EAGAIN",
    "ENOMEM", "EACCES", "EFAULT", "ENOTBLK", "EBUSY", "EEXIST", "EXDEV", "ENODEV", "ENOTDIR", "EISDIR", "EINVAL",
    "ENFILE", "EMFILE", "ENOTTY", "ETXTBSY", "EFBIG", "ENOSPC", "ESPIPE", "EROFS", "EMLINK", "EPIPE", "EDOM", "ERANGE",
    "EDEADLK", "ENAMETOOLONG", "ENOLCK", "ENOSYS", "ENOTEMPTY", "ELOOP",
};

struct ErrnoExtra {
    int code;
    const char* name;
};
const ErrnoExtra kErrnoExtra[] = {
    {61, "ENODATA"}, {75, "EOVERFLOW"}, {88, "ENOTSOCK"}, {95, "EOPNOTSUPP"}, {97, "EAFNOSUPPORT"},
    {98, "EADDRINUSE"}, {104, "ECONNRESET"}, {107, "ENOTCONN"}, {110, "ETIMEDOUT"}, {111, "ECONNREFUSED"},
    {115, "EINPROGRESS"}, {512, "ERESTARTSYS"}, {513, "ERESTARTNOINTR"}, {514, "ERESTARTNOHAND"},
    {516, "ERESTART_RESTARTBLOCK"},
};

std::string hex(uint64_t v)
{
    char buf[24];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

std::string quoted(const std::string& s)
{
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') out += '\\', out += static_cast<char>(c);
        else if (c == '\n') out += "\\n";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20 || c == 0x7F) {
            char buf[8];
            std::snprintf(buf, sizeof buf, "\\x%02x", c);
            out += buf;
        } else out += static_cast<char>(c);
    }
    return out + "\"";
}

} // namespace

const std::vector<std::pair<int, const char*>>& syscallTable()
{
    static const std::vector<std::pair<int, const char*>> table = {
#include "syscalls_x64.inc"
    };
    return table;
}

std::string syscallName(long nr)
{
    const auto& t = syscallTable();
    size_t lo = 0, hi = t.size();
    while (lo < hi) {
        const size_t mid = (lo + hi) / 2;
        if (t[mid].first < nr) lo = mid + 1;
        else hi = mid;
    }
    if (lo < t.size() && t[lo].first == nr) return t[lo].second;
    return "syscall_" + std::to_string(nr);
}

namespace {
const std::vector<std::pair<int, const char*>>& i386Table()
{
    static const std::vector<std::pair<int, const char*>> table = {
#include "syscalls_i386.inc"
    };
    return table;
}
} // namespace

std::string syscallNameI386(long nr)
{
    const auto& t = i386Table();
    auto it = std::lower_bound(t.begin(), t.end(), nr, [](const auto& e, long n) { return e.first < n; });
    if (it != t.end() && it->first == nr) return it->second;
    return "syscall_" + std::to_string(nr);
}

long syscallI386ToX64(long nr)
{
    static const std::vector<long> map = [] {
        std::vector<long> m;
        for (const auto& [n, name] : i386Table()) {
            if (m.size() <= static_cast<size_t>(n)) m.resize(static_cast<size_t>(n) + 1, -1);
            const std::string s = name;
            if (s == "mmap" || s == "select") continue; // anciennes versions à structure
            for (const auto& [n64, name64] : syscallTable())
                if (s == name64) m[static_cast<size_t>(n)] = n64;
        }
        return m;
    }();
    return nr >= 0 && static_cast<size_t>(nr) < map.size() ? map[static_cast<size_t>(nr)] : -1;
}

long syscallNumber(const std::string& name)
{
    if (name.empty()) return -1;
    for (const auto& [nr, n] : syscallTable())
        if (name == n) return nr;
    std::string digits = name;
    if (digits.rfind("syscall_", 0) == 0) digits.erase(0, 8);
    char* end = nullptr;
    const long v = std::strtol(digits.c_str(), &end, 0);
    return end && *end == '\0' && end != digits.c_str() && v >= 0 ? v : -1;
}

const char* errnoName(long code)
{
    if (code > 0 && code < static_cast<long>(sizeof kErrno / sizeof *kErrno)) return kErrno[code];
    for (const auto& e : kErrnoExtra)
        if (e.code == code) return e.name;
    return "";
}

namespace {
struct Flag {
    uint64_t bit;
    const char* name;
};

// Bits connus séparés par '|', reste en hexadécimal ; 'zero' si la valeur est nulle.
std::string flagsText(uint64_t v, std::initializer_list<Flag> flags, const char* zero)
{
    if (!v) return zero;
    std::string out;
    for (const Flag& f : flags)
        if (f.bit && (v & f.bit) == f.bit) {
            out += out.empty() ? "" : "|";
            out += f.name;
            v &= ~f.bit;
        }
    if (v) out += (out.empty() ? "" : "|") + hex(v);
    return out;
}

// x86-64 (Linux) : valeurs de <fcntl.h>, <sys/mman.h> et <sys/ptrace.h>.
std::string openFlags(uint64_t v)
{
    v &= 0xFFFFFFFFu;
    static const char* const access[] = {"O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE"};
    std::string out = access[v & 3];
    const std::string rest = flagsText(v & ~3ull,
                                       {{0x410000, "O_TMPFILE"}, {0x40, "O_CREAT"}, {0x80, "O_EXCL"}, {0x100, "O_NOCTTY"},
                                        {0x200, "O_TRUNC"}, {0x400, "O_APPEND"}, {0x800, "O_NONBLOCK"}, {0x101000, "O_SYNC"},
                                        {0x1000, "O_DSYNC"}, {0x2000, "O_ASYNC"}, {0x4000, "O_DIRECT"}, {0x10000, "O_DIRECTORY"},
                                        {0x20000, "O_NOFOLLOW"}, {0x40000, "O_NOATIME"}, {0x80000, "O_CLOEXEC"}, {0x200000, "O_PATH"}},
                                       "");
    return rest.empty() ? out : out + "|" + rest;
}

std::string ptraceRequest(uint64_t v)
{
    static const Flag requests[] = {
        {0, "PTRACE_TRACEME"},       {1, "PTRACE_PEEKTEXT"},  {2, "PTRACE_PEEKDATA"},     {3, "PTRACE_PEEKUSER"},
        {4, "PTRACE_POKETEXT"},      {5, "PTRACE_POKEDATA"},  {6, "PTRACE_POKEUSER"},     {7, "PTRACE_CONT"},
        {8, "PTRACE_KILL"},          {9, "PTRACE_SINGLESTEP"}, {12, "PTRACE_GETREGS"},    {13, "PTRACE_SETREGS"},
        {16, "PTRACE_ATTACH"},       {17, "PTRACE_DETACH"},   {24, "PTRACE_SYSCALL"},     {0x4200, "PTRACE_SETOPTIONS"},
        {0x4201, "PTRACE_GETEVENTMSG"}, {0x4202, "PTRACE_GETSIGINFO"}, {0x4204, "PTRACE_GETREGSET"},
        {0x4206, "PTRACE_SEIZE"},    {0x4207, "PTRACE_INTERRUPT"}, {0x4208, "PTRACE_LISTEN"},
    };
    for (const Flag& r : requests)
        if (r.bit == (v & 0xFFFFFFFFu)) return r.name;
    return std::to_string(static_cast<int32_t>(v));
}
} // namespace

std::string formatSyscall(long nr, const std::array<uint64_t, 6>& args,
                          const std::function<bool(uint64_t, size_t, std::string&)>& readString)
{
    const std::string name = syscallName(nr);
    const char* sig = "xxxxxx";
    for (const auto& s : kSignatures)
        if (name == s.name) {
            sig = s.args;
            break;
        }
    std::string out = name + "(";
    for (size_t i = 0; sig[i] && i < 6; ++i) {
        if (i) out += ", ";
        const uint64_t v = args[i];
        switch (sig[i]) {
        case 'i': out += std::to_string(static_cast<int32_t>(v)); break;
        case 'u': out += std::to_string(v); break;
        case 'o': {
            char buf[32];
            std::snprintf(buf, sizeof buf, "0%llo", static_cast<unsigned long long>(v & 0xFFFFFFFFu));
            out += v ? buf : "0";
            break;
        }
        case 'd': out += static_cast<int32_t>(v) == -100 ? "AT_FDCWD" : std::to_string(static_cast<int32_t>(v)); break;
        case 'p': out += v ? hex(v) : "NULL"; break;
        case 'O': out += openFlags(v); break;
        case 'P': out += flagsText(v, {{1, "PROT_READ"}, {2, "PROT_WRITE"}, {4, "PROT_EXEC"}}, "PROT_NONE"); break;
        case 'M': {
            static const char* const kinds[] = {"0", "MAP_SHARED", "MAP_PRIVATE", "MAP_SHARED_VALIDATE"};
            const std::string rest = flagsText(v & ~0xFull,
                                               {{0x10, "MAP_FIXED"}, {0x20, "MAP_ANONYMOUS"}, {0x100, "MAP_GROWSDOWN"},
                                                {0x800, "MAP_DENYWRITE"}, {0x1000, "MAP_EXECUTABLE"}, {0x2000, "MAP_LOCKED"},
                                                {0x4000, "MAP_NORESERVE"}, {0x8000, "MAP_POPULATE"}, {0x10000, "MAP_NONBLOCK"},
                                                {0x20000, "MAP_STACK"}, {0x40000, "MAP_HUGETLB"}, {0x80000, "MAP_SYNC"},
                                                {0x100000, "MAP_FIXED_NOREPLACE"}},
                                               "");
            out += (v & 0xF) < 4 ? kinds[v & 0xF] : hex(v & 0xF);
            if (!rest.empty()) out += "|" + rest;
            break;
        }
        case 'R': out += ptraceRequest(v); break;
        case 's': {
            std::string s;
            if (!v) out += "NULL";
            else if (readString && readString(v, 128, s)) out += quoted(s.size() > 96 ? s.substr(0, 96) + "…" : s);
            else out += hex(v);
            break;
        }
        default: out += hex(v); break;
        }
    }
    return out + ")";
}

std::string formatSyscallResult(uint64_t value)
{
    const int64_t s = static_cast<int64_t>(value);
    if (s < 0 && s >= -4095) {
        const char* n = errnoName(-s);
        return std::to_string(s) + (*n ? " (" + std::string(n) + ")" : std::string());
    }
    return s >= 0 && s < 0x10000 ? std::to_string(s) : hex(value);
}

} // namespace cm
