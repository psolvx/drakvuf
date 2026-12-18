#include "hookdsl_adapter.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <libvmi/libvmi.h>

#include "plugins/helpers/vmi_lock_guard.h"
#include "plugins/output_format.h"

namespace {

size_t read_size_limit() { return 4096; }

std::string basename_of(const char* name)
{
    if (!name)
        return {};

    std::string out(name);
    auto pos = out.find_last_of("/\\");
    if (pos != std::string::npos)
        out.erase(0, pos + 1);
    return out;
}

std::vector<std::pair<std::string, fmt::Aarg>> hookdsl_field_pairs(const hookdsl::FieldMap& fields);

fmt::Aarg hookdsl_field_arg(const hookdsl::FieldValue& value)
{
    if (value.is_string())
        return fmt::Aarg(fmt::Estr<std::string>(value.str));
    if (value.is_map())
    {
        const auto pairs = value.map ? hookdsl_field_pairs(*value.map)
                                     : std::vector<std::pair<std::string, fmt::Aarg>>{};
        return fmt::Aarg(fmt::Skey(pairs));
    }
    if (value.hex)
        return fmt::Aarg(fmt::Xval(value.u64));
    return fmt::Aarg(fmt::Nval<unsigned long>(static_cast<unsigned long>(value.u64)));
}

std::vector<std::pair<std::string, fmt::Aarg>> hookdsl_field_pairs(const hookdsl::FieldMap& fields)
{
    std::vector<std::pair<std::string, fmt::Aarg>> out;
    out.reserve(fields.size());
    for (const auto& [key, value] : fields)
        out.emplace_back(key, hookdsl_field_arg(value));
    return out;
}

fmt::Subkey format_hookdsl_fields(const hookdsl::FieldMap& fields)
{
    return fmt::Skey(hookdsl_field_pairs(fields));
}

std::string lower_ascii(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string basename_lower(const char* path)
{
    if (!path)
        return {};
    std::string s(path);
    auto pos = s.find_last_of("\\/");
    if (pos != std::string::npos)
        s.erase(0, pos + 1);
    return lower_ascii(std::move(s));
}

struct retro_process
{
    addr_t eprocess = 0;
    vmi_pid_t pid = 0;
    vmi_pid_t ppid = 0;
    std::string process_name;
    std::string image;
    uint32_t bitness = 0;
};

struct retro_module
{
    addr_t base = 0;
    uint64_t size = 0;
};

void enumerate_process_visitor(drakvuf_t drakvuf, addr_t eprocess, void* visitor_ctx)
{
    auto* out = static_cast<std::vector<retro_process>*>(visitor_ctx);
    if (!out)
        return;

    proc_data_t data{};
    if (!drakvuf_get_process_data(drakvuf, eprocess, &data))
        return;

    retro_process p;
    p.eprocess = eprocess;
    p.pid = data.pid;
    p.ppid = data.ppid;
    p.process_name = data.name ? data.name : "";
    p.image = basename_lower(data.name);
    p.bitness = static_cast<uint32_t>(data.bitness);
    g_free(const_cast<char*>(data.name));
    out->push_back(std::move(p));
}

struct module_enum_ctx
{
    std::unordered_map<addr_t, retro_module>* out = nullptr;
};

bool enumerate_module_visitor(drakvuf_t drakvuf, const module_info_t* module_info, void* visitor_ctx)
{
    (void)drakvuf;
    auto* ctx = static_cast<module_enum_ctx*>(visitor_ctx);
    if (!ctx || !ctx->out || !module_info)
        return false;

    retro_module mod;
    mod.base = module_info->base_addr;
    mod.size = module_info->size;
    (*ctx->out)[module_info->eprocess_addr] = mod;
    return false;
}

bool matches_basic_retroactive_filter(const hookdsl::RetroactiveFilter& filter,
                                      const retro_process& process)
{
    if (filter.image && process.image != *filter.image)
        return false;
    if (filter.pid && static_cast<uint32_t>(process.pid) != *filter.pid)
        return false;
    if (filter.ppid && static_cast<uint32_t>(process.ppid) != *filter.ppid)
        return false;
    if (filter.bitness && process.bitness != *filter.bitness)
        return false;
    return true;
}

bool matches_commandline_filter(drakvuf_t drakvuf,
                                const hookdsl::RetroactiveFilter& filter,
                                const retro_process& process)
{
    if (filter.commandline_contains.empty())
        return true;

    char* cmdline = drakvuf_get_process_commandline_by_pid(drakvuf, process.eprocess, process.pid);
    if (!cmdline)
        return false;

    const std::string lower_cmdline = lower_ascii(cmdline);
    g_free(cmdline);
    for (const auto& needle : filter.commandline_contains)
    {
        if (lower_cmdline.find(needle) == std::string::npos)
            return false;
    }
    return true;
}

} // namespace

std::vector<hookdsl_retroactive_target> collect_hookdsl_retroactive_targets(
    drakvuf_t drakvuf,
    const hookdsl::HookProgram& program)
{
    std::vector<hookdsl_retroactive_target> out;

    bool has_retroactive = false;
    for (const auto& hook : program.hooks)
    {
        if (hook.kind == hookdsl::HookKind::Usermode && hook.retroactive.enabled)
        {
            has_retroactive = true;
            break;
        }
    }
    if (!has_retroactive)
        return out;

    std::vector<retro_process> processes;
    drakvuf_enumerate_processes(drakvuf, enumerate_process_visitor, &processes);

    std::unordered_set<std::string> needed_modules;
    for (const auto& hook : program.hooks)
    {
        if (hook.kind != hookdsl::HookKind::Usermode || !hook.retroactive.enabled || !hook.image)
            continue;
        needed_modules.insert(*hook.image);
        for (const auto& mod : hook.retroactive.filter.has_modules)
            needed_modules.insert(mod);
    }

    std::unordered_map<std::string, std::unordered_map<addr_t, retro_module>> module_index;
    for (const auto& module_name : needed_modules)
    {
        module_enum_ctx ctx;
        ctx.out = &module_index[module_name];
        drakvuf_enumerate_processes_with_module(drakvuf, module_name.c_str(),
                                                enumerate_module_visitor, &ctx);
    }

    std::unordered_set<std::string> seen;
    for (const auto& hook : program.hooks)
    {
        if (hook.kind != hookdsl::HookKind::Usermode || !hook.retroactive.enabled ||
            !hook.image || !hook.rva)
        {
            continue;
        }

        const auto& filter = hook.retroactive.filter;
        for (const auto& process : processes)
        {
            if (!matches_basic_retroactive_filter(filter, process))
                continue;

            auto module_ok = [&](const std::string& module_name) -> bool
            {
                auto mit = module_index.find(module_name);
                if (mit == module_index.end())
                    return false;
                auto eit = mit->second.find(process.eprocess);
                if (eit == mit->second.end())
                    return false;
                if (eit->second.size != 0 && *hook.rva >= eit->second.size)
                    return false;
                return true;
            };

            if (!module_ok(*hook.image))
                continue;

            bool modules_ok = true;
            for (const auto& required_module : filter.has_modules)
            {
                if (!module_ok(required_module))
                {
                    modules_ok = false;
                    break;
                }
            }
            if (!modules_ok || !matches_commandline_filter(drakvuf, filter, process))
                continue;

            std::string key = std::to_string(process.eprocess) + ":" +
                *hook.image + ":" + std::to_string(*hook.rva);
            if (!seen.insert(std::move(key)).second)
                continue;

            hookdsl_retroactive_target target;
            target.hook = &hook;
            target.eprocess = process.eprocess;
            target.pid = process.pid;
            target.ppid = process.ppid;
            target.bitness = process.bitness;
            target.process_name = process.process_name;
            target.image = *hook.image;
            target.rva = *hook.rva;
            out.push_back(std::move(target));
        }
    }

    return out;
}

void emit_hookdsl_retroactive_event(output_format_t format,
                                    drakvuf_t drakvuf,
                                    const char* plugin_name,
                                    const hookdsl::HookSpec& hook,
                                    const hookdsl_retroactive_target& target,
                                    const char* status,
                                    addr_t address)
{
    std::optional<fmt::Qstr<std::string>> symbol_opt;
    if (hook.symbol)
        symbol_opt = fmt::Qstr<std::string>(*hook.symbol);

    fmt::print(format, plugin_name, drakvuf, nullptr,
        keyval("TimeStamp", TimeVal{UNPACK_TIMEVAL(g_get_real_time())}),
        keyval("Event", fmt::Rstr("retroactive_hook")),
        keyval("Status", fmt::Estr<std::string>(status ? status : "")),
        keyval("PID", fmt::Nval(target.pid)),
        keyval("PPID", fmt::Nval(target.ppid)),
        keyval("RunningProcess", fmt::Qstr<std::string>(target.process_name)),
        keyval("Bitness", fmt::Nval(static_cast<int>(target.bitness))),
        keyval("Hook", fmt::Estr<std::string>(hook.id)),
        keyval("Dll", fmt::Estr<std::string>(target.image)),
        keyval("Symbol", symbol_opt),
        keyval("RVA", fmt::Xval(target.rva)),
        keyval("Address", fmt::Xval(address)),
        keyval("EProcess", fmt::Xval(target.eprocess))
    );
}

void emit_hookdsl_retroactive_summary(output_format_t format,
                                      drakvuf_t drakvuf,
                                      const char* plugin_name,
                                      size_t configured,
                                      size_t matched,
                                      size_t request_ok,
                                      size_t request_failed)
{
    fmt::print(format, plugin_name, drakvuf, nullptr,
        keyval("TimeStamp", TimeVal{UNPACK_TIMEVAL(g_get_real_time())}),
        keyval("Event", fmt::Rstr("retroactive_hooks")),
        keyval("Configured", fmt::Nval(configured)),
        keyval("Matched", fmt::Nval(matched)),
        keyval("RequestOk", fmt::Nval(request_ok)),
        keyval("RequestFailed", fmt::Nval(request_failed))
    );
}

hookdsl::ReadResult DrakvufMemoryReader::read(const hookdsl::AddressSpace& as,
                                             uint64_t addr,
                                             size_t size) const
{
    hookdsl::ReadResult result;

    if (size == 0 || size > read_size_limit() || addr == 0 ||
        addr > std::numeric_limits<uint64_t>::max() - size)
    {
        result.status = hookdsl::ReadStatus::InvalidAddress;
        return result;
    }

    if (as.dtb == 0)
    {
        result.status = hookdsl::ReadStatus::InvalidAddress;
        return result;
    }

    auto vmi = vmi_lock_guard(drakvuf_);

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = as.dtb,
        .addr = addr
    );

    std::vector<uint8_t> buffer(size, 0);
    size_t bytes_read = 0;
    status_t rc = vmi_read(vmi, &ctx, size, buffer.data(), &bytes_read);
    result.bytes_read = bytes_read;

    if (rc == VMI_SUCCESS)
    {
        if (bytes_read != size)
        {
            result.status = hookdsl::ReadStatus::ShortRead;
            result.bytes.assign(buffer.begin(), buffer.begin() + static_cast<ptrdiff_t>(bytes_read));
            return result;
        }
        result.status = hookdsl::ReadStatus::Ok;
        result.bytes = std::move(buffer);
        return result;
    }

    if (as.dtb)
    {
        addr_t pa = 0;
        if (vmi_pagetable_lookup(vmi, as.dtb, addr, &pa) != VMI_SUCCESS)
        {
            result.status = hookdsl::ReadStatus::Unmapped;
            return result;
        }
    }

    result.status = hookdsl::ReadStatus::IoError;
    return result;
}

std::string hookdsl_process_image(const drakvuf_trap_info_t* info)
{
    if (!info)
        return {};
    proc_data_t proc = info->attached_proc_data.pid ? info->attached_proc_data : info->proc_data;
    if (proc.pid == 0 && info->proc_data.pid != 0)
        proc = info->proc_data;
    return basename_of(proc.name);
}

hookdsl::HookContext hookdsl_context_builder::build() const
{
    hookdsl::HookContext ctx;
    if (!info)
        return ctx;

    proc_data_t proc = info->attached_proc_data.pid ? info->attached_proc_data : info->proc_data;
    if (proc.pid == 0 && info->proc_data.pid != 0)
        proc = info->proc_data;

    ctx.pid = static_cast<uint32_t>(proc.pid);
    ctx.tid = proc.tid;
    if (ctx.tid == 0)
    {
        uint32_t tid = 0;
        if (drakvuf_get_current_thread_id(drakvuf, info, &tid))
            ctx.tid = tid;
    }
    ctx.process_image = basename_of(proc.name);

    const bool is32 = drakvuf_process_is32bit(drakvuf, info);
    ctx.ptr_size = is32 ? 4 : 8;
    if (pre_args)
    {
        const size_t count = argc > 0 ? std::min(pre_args->size(), argc) : pre_args->size();
        ctx.args.assign(pre_args->begin(), pre_args->begin() + static_cast<ptrdiff_t>(count));
    }
    else if (!is32 && info->regs && argc > 0)
    {
        if (argc >= 1) ctx.args.push_back(static_cast<uint64_t>(info->regs->rcx));
        if (argc >= 2) ctx.args.push_back(static_cast<uint64_t>(info->regs->rdx));
        if (argc >= 3) ctx.args.push_back(static_cast<uint64_t>(info->regs->r8));
        if (argc >= 4) ctx.args.push_back(static_cast<uint64_t>(info->regs->r9));
        if (argc > 4)
        {
            size_t remaining = argc - 4;
            std::vector<uint64_t> stack_args(remaining, 0);
            auto vmi = vmi_lock_guard(drakvuf);
            ACCESS_CONTEXT(ac,
                .translate_mechanism = VMI_TM_PROCESS_DTB,
                .dtb = static_cast<addr_t>(info->regs->cr3),
                .addr = info->regs->rsp + 0x28
            );
            size_t bytes_read = 0;
            status_t rc = vmi_read(vmi, &ac, remaining * sizeof(uint64_t),
                                   stack_args.data(), &bytes_read);
            if (rc != VMI_SUCCESS || bytes_read != remaining * sizeof(uint64_t))
                std::fill(stack_args.begin(), stack_args.end(), 0);
            ctx.args.insert(ctx.args.end(), stack_args.begin(), stack_args.end());
        }
    }
    else
    {
        for (size_t i = 1; i <= argc; ++i)
        {
            ctx.args.push_back(static_cast<uint64_t>(
                drakvuf_get_function_argument(drakvuf, info, static_cast<int>(i))));
        }
    }

    ctx.ret = ret;
    if (need_teb)
        ctx.teb = static_cast<uint64_t>(drakvuf_get_current_thread_teb(drakvuf, info));
    ctx.memory = memory;

    ctx.address_space.pid = ctx.pid;
    ctx.address_space.dtb = info->regs ? static_cast<uint64_t>(info->regs->cr3) : 0;

    drakvuf_t vmi_drakvuf = drakvuf;
    drakvuf_trap_info_t* trap_info = info;
    ctx.field_resolver = [vmi_drakvuf, trap_info](const std::string& kind,
                                                   uint64_t raw,
                                                   hookdsl::FieldValue& out) -> bool
    {
        if (kind == "pid_from_handle")
        {
            vmi_pid_t pid = 0;
            if (!drakvuf_get_pid_from_handle(vmi_drakvuf, trap_info, raw, &pid))
                return false;
            out = hookdsl::FieldValue::make_uint(static_cast<uint64_t>(pid));
            return true;
        }
        if (kind == "tid_from_handle")
        {
            uint32_t tid = 0;
            if (!drakvuf_get_tid_from_handle(vmi_drakvuf, trap_info, raw, &tid))
                return false;
            out = hookdsl::FieldValue::make_uint(static_cast<uint64_t>(tid));
            return true;
        }
        if (kind == "pid_from_thread_handle")
        {
            vmi_pid_t pid = 0;
            if (!drakvuf_get_pid_from_thread_handle(vmi_drakvuf, trap_info, raw, &pid))
                return false;
            out = hookdsl::FieldValue::make_uint(static_cast<uint64_t>(pid));
            return true;
        }
        if (kind == "ascii_string")
        {
            char* str = drakvuf_read_ascii_str(vmi_drakvuf, trap_info, raw);
            if (!str)
                return false;
            out = hookdsl::FieldValue::make_string(std::string(str));
            g_free(str);
            return true;
        }
        if (kind == "unicode_string")
        {
            unicode_string_t* us = drakvuf_read_unicode(vmi_drakvuf, trap_info, raw);
            if (!us)
                return false;
            const char* contents = us->contents ? reinterpret_cast<const char*>(us->contents) : "";
            out = hookdsl::FieldValue::make_string(std::string(contents));
            vmi_free_unicode_str(us);
            return true;
        }
        if (kind == "filename_from_handle")
        {
            char* str = drakvuf_get_filename_from_handle(vmi_drakvuf, trap_info, raw);
            if (!str)
                return false;
            out = hookdsl::FieldValue::make_string(std::string(str));
            g_free(str);
            return true;
        }
        if (kind == "filename_from_object_attributes")
        {
            char* str = drakvuf_get_filename_from_object_attributes(vmi_drakvuf, trap_info, raw);
            if (!str)
                return false;
            out = hookdsl::FieldValue::make_string(std::string(str));
            g_free(str);
            return true;
        }
        return false;
    };
    return ctx;
}

hookdsl::HookContext make_hookdsl_context(drakvuf_t drakvuf,
                                          drakvuf_trap_info_t* info,
                                          const hookdsl::MemoryReader* memory,
                                          size_t argc,
                                          std::optional<uint64_t> ret,
                                          bool need_teb)
{
    hookdsl_context_builder builder{drakvuf, info, memory, argc, ret, need_teb};
    return builder.build();
}

hookdsl::HookContext make_hookdsl_context_with_args(drakvuf_t drakvuf,
                                                    drakvuf_trap_info_t* info,
                                                    const hookdsl::MemoryReader* memory,
                                                    const std::vector<uint64_t>& args,
                                                    std::optional<uint64_t> ret,
                                                    bool need_teb)
{
    hookdsl_context_builder builder{drakvuf, info, memory, args.size(), ret, need_teb};
    builder.pre_args = &args;
    return builder.build();
}

void emit_hookdsl_events(output_format_t format,
                         drakvuf_t drakvuf,
                         drakvuf_trap_info_t* info,
                         hookdsl::HookRuntime& runtime,
                         const char* plugin_name)
{
    for (auto& ev : runtime.take_events())
    {
        if (ev.arg_replacements.empty())
        {
            fmt::print(format, plugin_name, drakvuf, info,
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("EventPID", fmt::Nval(ev.pid)),
                keyval("EventTID", fmt::Nval(ev.tid)),
                keyval("EventProcess", fmt::Qstr(ev.process)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("args", format_hookdsl_fields(ev.fields)));
        }
        else
        {
            fmt::print(format, plugin_name, drakvuf, info,
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("EventPID", fmt::Nval(ev.pid)),
                keyval("EventTID", fmt::Nval(ev.tid)),
                keyval("EventProcess", fmt::Qstr(ev.process)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("args", format_hookdsl_fields(ev.fields)),
                keyval("ReplacedArgs", format_hookdsl_fields(ev.arg_replacements)));
        }
    }
}

void emit_hookdsl_syscall_entry_events(output_format_t format,
                                       drakvuf_t drakvuf,
                                       drakvuf_trap_info_t* info,
                                       hookdsl::HookRuntime& runtime,
                                       const hookdsl_syscall_entry_meta& meta)
{
    std::optional<fmt::Estr<std::string>> from_module_opt;
    if (meta.from_module)
        from_module_opt = fmt::Estr<std::string>(*meta.from_module);
    std::optional<fmt::Estr<std::string>> from_parent_opt;
    if (meta.from_parent_module)
        from_parent_opt = fmt::Estr<std::string>(*meta.from_parent_module);
    std::optional<fmt::Rstr<const char*>> priv_mode_opt;
    if (meta.previous_mode)
        priv_mode_opt = fmt::Rstr<const char*>(meta.previous_mode);
    const char* module = meta.module ? meta.module : "";

    for (auto& ev : runtime.take_events())
    {
        if (ev.arg_replacements.empty())
        {
            fmt::print(format, "syscall", drakvuf, info,
                keyval("Module", fmt::Qstr(module)),
                keyval("vCPU", fmt::Nval(info->vcpu)),
                keyval("CR3", fmt::Xval(info->regs->cr3)),
                keyval("Syscall", fmt::Nval(meta.nr)),
                keyval("NArgs", fmt::Nval(meta.nargs)),
                keyval("PreviousMode", priv_mode_opt),
                keyval("FromModule", from_module_opt),
                keyval("FromParentModule", from_parent_opt),
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("args", format_hookdsl_fields(ev.fields)));
        }
        else
        {
            fmt::print(format, "syscall", drakvuf, info,
                keyval("Module", fmt::Qstr(module)),
                keyval("vCPU", fmt::Nval(info->vcpu)),
                keyval("CR3", fmt::Xval(info->regs->cr3)),
                keyval("Syscall", fmt::Nval(meta.nr)),
                keyval("NArgs", fmt::Nval(meta.nargs)),
                keyval("PreviousMode", priv_mode_opt),
                keyval("FromModule", from_module_opt),
                keyval("FromParentModule", from_parent_opt),
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("args", format_hookdsl_fields(ev.fields)),
                keyval("ReplacedArgs", format_hookdsl_fields(ev.arg_replacements)));
        }
    }
}

void emit_hookdsl_syscall_return_events(output_format_t format,
                                        drakvuf_t drakvuf,
                                        drakvuf_trap_info_t* info,
                                        hookdsl::HookRuntime& runtime,
                                        int nr,
                                        const char* ret_info)
{
    const char* module = (info && info->trap && info->trap->breakpoint.module)
        ? info->trap->breakpoint.module : "";
    for (auto& ev : runtime.take_events())
    {
        if (ev.arg_replacements.empty())
        {
            fmt::print(format, "sysret", drakvuf, info,
                keyval("Module", fmt::Qstr(module)),
                keyval("vCPU", fmt::Nval(info->vcpu)),
                keyval("CR3", fmt::Xval(info->regs->cr3)),
                keyval("Syscall", fmt::Nval(nr)),
                keyval("Ret", fmt::Xval(info->regs->rax)),
                keyval("Info", fmt::Rstr(ret_info ? ret_info : "")),
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("args", format_hookdsl_fields(ev.fields)));
        }
        else
        {
            fmt::print(format, "sysret", drakvuf, info,
                keyval("Module", fmt::Qstr(module)),
                keyval("vCPU", fmt::Nval(info->vcpu)),
                keyval("CR3", fmt::Xval(info->regs->cr3)),
                keyval("Syscall", fmt::Nval(nr)),
                keyval("Ret", fmt::Xval(info->regs->rax)),
                keyval("Info", fmt::Rstr(ret_info ? ret_info : "")),
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("args", format_hookdsl_fields(ev.fields)),
                keyval("ReplacedArgs", format_hookdsl_fields(ev.arg_replacements)));
        }
    }
}

void emit_hookdsl_apimon_events(output_format_t format,
                                drakvuf_t drakvuf,
                                drakvuf_trap_info_t* info,
                                hookdsl::HookRuntime& runtime,
                                const std::optional<std::string>& from_module)
{
    std::optional<fmt::Qstr<std::string>> module_opt;
    if (from_module)
        module_opt = fmt::Qstr<std::string>(*from_module);
    const uint64_t rip = (info && info->regs) ? info->regs->rip : 0;
    const uint64_t rax = (info && info->regs) ? info->regs->rax : 0;

    for (auto& ev : runtime.take_events())
    {
        if (ev.arg_replacements.empty())
        {
            fmt::print(format, "apimon", drakvuf, info,
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("CalledFrom", fmt::Xval(rip)),
                keyval("ReturnValue", fmt::Xval(rax)),
                keyval("FromModule", module_opt),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("args", format_hookdsl_fields(ev.fields)));
        }
        else
        {
            fmt::print(format, "apimon", drakvuf, info,
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("CalledFrom", fmt::Xval(rip)),
                keyval("ReturnValue", fmt::Xval(rax)),
                keyval("FromModule", module_opt),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("args", format_hookdsl_fields(ev.fields)),
                keyval("ReplacedArgs", format_hookdsl_fields(ev.arg_replacements)));
        }
    }
}

void emit_hookdsl_errors(output_format_t format,
                         drakvuf_t drakvuf,
                         drakvuf_trap_info_t* info,
                         hookdsl::HookRuntime& runtime,
                         const char* plugin_name)
{
    for (const auto& err : runtime.take_errors())
    {
        fmt::print(format, plugin_name, drakvuf, info,
            keyval("Event", fmt::Qstr("hookdsl_error")),
            keyval("Hook", fmt::Qstr(err.hook)),
            keyval("Field", fmt::Qstr(err.field)),
            keyval("Status", fmt::Qstr(hookdsl::eval_status_name(err.status))),
            keyval("ReadStatus", fmt::Qstr(hookdsl::read_status_name(err.read_status))),
            keyval("Address", fmt::Xval(err.address)),
            keyval("Error", fmt::Qstr(err.error)));
    }
}
