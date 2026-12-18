#pragma once

#include <optional>
#include <string>
#include <vector>

#include <libdrakvuf/libdrakvuf.h>

#include "libhookdsl/hookdsl.hpp"
#include "private.h"

namespace syscalls_ns
{

const syscall_t* find_win_syscall(const std::string& name);

hookdsl::FieldMap parse_win_syscall_args(
    drakvuf_t drakvuf,
    drakvuf_trap_info_t* info,
    const syscall_t* sc,
    const std::vector<uint64_t>& args,
    bool is_ret,
    bool ret_success,
    const hookdsl::MemoryReader* memory);

}
