#include "hookdsl_adapter.hpp"

#include <algorithm>
#include <limits>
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

} // namespace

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
                         hookdsl::HookRuntime& runtime)
{
    for (auto& ev : runtime.take_events())
    {
        if (ev.arg_replacements.empty())
        {
            fmt::print(format, "hookdsl", drakvuf, info,
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("EventPID", fmt::Nval(ev.pid)),
                keyval("EventTID", fmt::Nval(ev.tid)),
                keyval("EventProcess", fmt::Qstr(ev.process)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("Fields", format_hookdsl_fields(ev.fields)));
        }
        else
        {
            fmt::print(format, "hookdsl", drakvuf, info,
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("EventPID", fmt::Nval(ev.pid)),
                keyval("EventTID", fmt::Nval(ev.tid)),
                keyval("EventProcess", fmt::Qstr(ev.process)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("Fields", format_hookdsl_fields(ev.fields)),
                keyval("ReplacedArgs", format_hookdsl_fields(ev.arg_replacements)));
        }
    }
}

void emit_hookdsl_errors(output_format_t format,
                         drakvuf_t drakvuf,
                         drakvuf_trap_info_t* info,
                         hookdsl::HookRuntime& runtime)
{
    for (const auto& err : runtime.take_errors())
    {
        fmt::print(format, "hookdsl", drakvuf, info,
            keyval("Event", fmt::Qstr("hookdsl_error")),
            keyval("Hook", fmt::Qstr(err.hook)),
            keyval("Field", fmt::Qstr(err.field)),
            keyval("Status", fmt::Qstr(hookdsl::eval_status_name(err.status))),
            keyval("ReadStatus", fmt::Qstr(hookdsl::read_status_name(err.read_status))),
            keyval("Address", fmt::Xval(err.address)),
            keyval("Error", fmt::Qstr(err.error)));
    }
}
