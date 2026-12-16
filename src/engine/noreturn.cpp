#include "noreturn.hpp"

#include <algorithm>
#include <iterator>
#include <unordered_set>

namespace cm {

bool neverReturns(std::string_view name)
{
    static const std::unordered_set<std::string_view> known{
        // C et Linux
        "exit", "_exit", "_Exit", "abort", "quick_exit", "reboot", "panic", "__assert_fail", "__assert_perror_fail", "__assert_rtn", "__assert", "__stack_chk_fail",
        "__stack_chk_fail_local", "__fortify_fail", "__chk_fail", "__libc_fatal", "longjmp", "_longjmp", "siglongjmp", "__longjmp_chk", "pthread_exit", "thrd_exit", "err", "errx",
        "verr", "verrx", "__libc_start_main",
        // C++
        "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_pure_virtual", "__cxa_deleted_virtual", "__cxa_throw_bad_array_new_length",
        "__cxa_call_unexpected", "__cxa_call_terminate", "__cxa_terminate", "__clang_call_terminate", "_Unwind_Resume", "terminate", "std::terminate", "__cxxabiv1::__terminate",
        "_CxxThrowException", "std::rethrow_exception",
        // Windows et Visual C++
        "ExitProcess", "ExitThread", "FatalExit", "FatalAppExitA", "FatalAppExitW", "FreeLibraryAndExitThread", "RtlExitUserProcess", "RtlExitUserThread", "RtlRaiseStatus",
        "RaiseFailFastException", "RpcRaiseException", "ExRaiseAccessViolation", "ExRaiseDatatypeMisalignment", "ExRaiseStatus", "KeBugCheck", "KeBugCheckEx", "_invoke_watson",
        "_invalid_parameter_noinfo_noreturn", "_endthread", "_endthreadex", "_purecall", "__report_gsfailure", "__report_rangecheckfailure", "__raise_securityfailure", "__fastfail",
        "_amsg_exit", "__crtExitProcess", "__scrt_fastfail",
        // Rust
        "rust_panic", "__rust_start_panic", "rust_begin_unwind", "__rust_drop_panic", "__rust_foreign_exception", "__rg_oom", "std::process::abort", "std::process::exit",
        "std::sys::abort_internal", "alloc::alloc::handle_alloc_error", "alloc::raw_vec::capacity_overflow", "alloc::raw_vec::handle_error", "std::alloc::rust_oom",
        "alloc::handle_alloc_error", "raw_vec::capacity_overflow", "raw_vec::handle_error", "process::abort", "process::exit",
        // Go
        "runtime.abort", "runtime.dieFromSignal", "runtime.exitThread", "runtime.fatal", "runtime.fatalthrow", "runtime.fatalpanic", "runtime.throw", "runtime.newstack",
        "runtime.mstart", "runtime.gopanic", "runtime.goexit", "runtime.goexit0", "runtime.goexit1", "runtime.Goexit", "runtime.sigpanic", "runtime.sigpanic0",
        "runtime.unreachableMethod"};
    static constexpr std::string_view families[] = {"std::__throw_", "__throw_", "std::_X", "core::panicking::", "panicking::panic", "std::panicking::begin_panic",
                                                    "std::panicking::rust_panic", "core::slice::index::slice_", "runtime.panic", "runtime.goPanic"};
    if (name.ends_with("@plt")) name.remove_suffix(4);
    if (name.ends_with(".abi0")) name.remove_suffix(5);
    if (const size_t open = name.find('('); open != std::string_view::npos && open > 0) name = name.substr(0, open);
    if (known.contains(name) || name.ends_with("::unwrap_failed") || name.ends_with("::expect_failed")) return true;
    if (std::any_of(std::begin(families), std::end(families), [&](std::string_view f) { return name.starts_with(f); })) return true;
    // Nom décoré d'un programme 32 bits : un « _ » de plus, et la taille des arguments.
    if (name.size() < 2 || name[0] != '_') return false;
    name.remove_prefix(1);
    return known.contains(name.substr(0, name.find('@')));
}

} // namespace cm
