#include "hookdsl.h"

#include <algorithm>
#include <cctype>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <glib.h>

#include "plugins/output_format.h"
#include "../syscalls/parsers_win.hpp"

namespace {

std::string dsl_lower(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

struct HookDslReturnData : PluginResult
{
    std::shared_ptr<hookdsl::PendingInvocation> pending;
    uint64_t uid = 0;
};

void on_dll_discovered(drakvuf_t drakvuf, const std::string& dll_name,
                       const dll_view_t* dll, void* extra);

void on_dll_hooked(drakvuf_t drakvuf, const dll_view_t* dll,
                   const std::vector<hook_target_view_t>& targets, void* extra)
{
    (void)drakvuf;
    (void)dll;
    (void)targets;
    (void)extra;
    PRINT_DEBUG("[HOOKDSL] DLL hooked\n");
}

event_response_t usermode_entry_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (!info || !info->trap || !info->trap->data)
        return VMI_EVENT_RESPONSE_NONE;

    auto* target = static_cast<hook_target_entry_t*>(info->trap->data);
    if (!target || !target->plugin)
        return VMI_EVENT_RESPONSE_NONE;

    vmi_pid_t current_pid = info->attached_proc_data.pid ? info->attached_proc_data.pid
        : info->proc_data.pid;
    if (target->pid != current_pid)
        return VMI_EVENT_RESPONSE_NONE;

    auto* plugin = static_cast<hookdsl_plugin*>(target->plugin);
    if (plugin->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    try
    {
        return plugin->usermode_entry_impl(drakvuf, info, target->target_name);
    }
    catch (const std::exception& e)
    {
        PRINT_DEBUG("[HOOKDSL] usermode entry callback exception: %s\n", e.what());
        return VMI_EVENT_RESPONSE_NONE;
    }
}

void on_dll_discovered(drakvuf_t drakvuf, const std::string& dll_name,
                       const dll_view_t* dll, void* extra)
{
    auto* plugin = static_cast<hookdsl_plugin*>(extra);
    if (!plugin || !dll)
        return;

    PRINT_DEBUG("[HOOKDSL] DLL discovered: %s\n", dll_name.c_str());

    plugin->wanted_hooks_for_dll(dll_name, [&](const plugin_target_config_entry_t& entry)
    {
        plugin->request_usermode_hook_once(drakvuf, dll, entry);
    });
}

std::vector<std::pair<std::string, fmt::Aarg>> field_pairs(const hookdsl::FieldMap& fields);

fmt::Aarg field_arg(const hookdsl::FieldValue& value)
{
    if (value.is_string())
        return fmt::Aarg(fmt::Estr<std::string>(value.str));
    if (value.is_map())
    {
        const auto pairs = value.map ? field_pairs(*value.map)
                                     : std::vector<std::pair<std::string, fmt::Aarg>>{};
        return fmt::Aarg(fmt::Skey(pairs));
    }
    return fmt::Aarg(fmt::Nval<unsigned long>(static_cast<unsigned long>(value.u64)));
}

std::vector<std::pair<std::string, fmt::Aarg>> field_pairs(const hookdsl::FieldMap& fields)
{
    std::vector<std::pair<std::string, fmt::Aarg>> out;
    out.reserve(fields.size());
    for (const auto& [key, value] : fields)
        out.emplace_back(key, field_arg(value));
    return out;
}

fmt::Subkey format_fields(const hookdsl::FieldMap& fields)
{
    return fmt::Skey(field_pairs(fields));
}

event_response_t running_hook_entry_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (!info || !info->trap)
        return VMI_EVENT_RESPONSE_NONE;

    auto* extra = static_cast<hookdsl_plugin::running_hook_extra*>(
        drakvuf_get_extra_from_running_trap(info->trap));
    if (!extra || !extra->plugin)
        return VMI_EVENT_RESPONSE_NONE;

    return extra->plugin->running_usermode_entry_cb(drakvuf, info);
}

void running_hook_install_cb(drakvuf_t drakvuf, void* extra, bool installed, addr_t func_addr)
{
    auto* target = static_cast<hookdsl_plugin::running_hook_extra*>(extra);
    if (!target || !target->plugin || !target->target.hook)
        return;

    emit_hookdsl_retroactive_event(target->plugin->m_output_format, drakvuf, "hookdsl",
                                   *target->target.hook, target->target,
                                   installed ? "installed" : "install_failed", func_addr);
}

} // namespace

bool hookdsl_plugin::request_usermode_hook_once(drakvuf_t drakvuf,
                                                const dll_view_t* dll,
                                                const plugin_target_config_entry_t& entry)
{
    if (!dll)
        return false;

    std::string key = std::to_string(dll->dtb) + ":" +
        std::to_string(dll->real_dll_base) + ":" + entry.function_name;
    if (!requested_usermode_targets_.insert(std::move(key)).second)
        return false;

    drakvuf_request_usermode_hook(drakvuf, dll, &entry, usermode_entry_cb, this);
    return true;
}

hookdsl_plugin::hookdsl_plugin(drakvuf_t drakvuf, const hookdsl_config* config,
                               output_format_t output)
    : pluginex(drakvuf, output)
    , memory_(std::make_unique<DrakvufMemoryReader>(drakvuf))
{
    if (!config || !config->config_path)
    {
        std::cerr << "Loading hookdsl configuration failed: --hookdsl-config is required\n";
        throw -1;
    }

    try
    {
        program_ = std::make_unique<hookdsl::HookProgram>(hookdsl::compile_config(config->config_path));
    }
    catch (const std::exception& e)
    {
        std::cerr << "Loading hookdsl configuration failed: " << e.what() << "\n";
        throw -1;
    }

    runtime_ = std::make_unique<hookdsl::HookRuntime>(*program_);

    for (const auto& hook : program_->hooks)
    {
        if (hook.kind == hookdsl::HookKind::Syscall)
        {
            if (hook.auto_args && (!hook.syscall || !syscalls_ns::find_win_syscall(*hook.syscall)))
            {
                std::cerr << "Unknown Windows syscall for auto_args hook " << hook.id << "\n";
                throw -1;
            }
            auto& argc = syscall_argc_[*hook.syscall];
            argc = std::max(argc, hook.argc);
        }
        else if (hook.export_name)
        {
            export_targets_.insert(dsl_lower(*hook.export_name));
            wanted_hooks_.add_hook(*hook.image, *hook.export_name, HookActions::empty(),
                                   std::vector<std::unique_ptr<ArgumentPrinter>>{});
        }
        else
        {
            usermode_targets_[hook.id] = {*hook.image, *hook.rva, hook.argc};
            wanted_hooks_.add_hook(*hook.image, hook.id, *hook.rva, HookActions::empty(),
                                   std::vector<std::unique_ptr<ArgumentPrinter>>{});
        }
    }

    for (const auto& [name, argc] : syscall_argc_)
    {
        (void)argc;
        auto hook = createSyscallHook(name, &hookdsl_plugin::syscall_entry_cb);
        if (!hook)
        {
            std::cerr << "Failed to install hookdsl syscall hook for " << name << "\n";
            continue;
        }
        syscall_hooks_.push_back(std::move(hook));
    }

    bool has_retroactive = false;
    for (const auto& hook : program_->hooks)
    {
        if (hook.kind == hookdsl::HookKind::Usermode && hook.retroactive.enabled)
        {
            has_retroactive = true;
            break;
        }
    }

    if (!wanted_hooks_.empty() || has_retroactive)
    {
        if (!drakvuf_are_userhooks_supported(drakvuf))
        {
            PRINT_DEBUG("[HOOKDSL] Usermode hooking not supported\n");
        }
        else
        {
            usermode_cb_registration reg =
            {
                .pre_cb = on_dll_discovered,
                .post_cb = on_dll_hooked,
                .extra = static_cast<void*>(this)
            };
            drakvuf_register_usermode_callback(drakvuf, &reg);
            usermode_registered_ = true;

            if (has_retroactive)
                install_retroactive_hooks(drakvuf);
        }
    }
}

void hookdsl_plugin::install_retroactive_hooks(drakvuf_t drakvuf)
{
    if (!program_)
        return;

    size_t configured = 0;
    for (const auto& hook : program_->hooks)
        if (hook.kind == hookdsl::HookKind::Usermode && hook.retroactive.enabled)
            ++configured;

    auto targets = collect_hookdsl_retroactive_targets(drakvuf, *program_);
    size_t requested = 0;
    size_t failed = 0;
    for (const auto& target : targets)
    {
        auto extra = std::make_unique<running_hook_extra>();
        extra->plugin = this;
        extra->target_name = target.hook->id;
        extra->target = target;
        auto* raw_extra = extra.get();
        running_hook_extras_.push_back(std::move(extra));

        bool ok = drakvuf_request_userhook_on_running_process_rva(
            drakvuf, target.eprocess, target.image, target.rva,
            running_hook_entry_cb, raw_extra, running_hook_install_cb, raw_extra);
        if (ok)
        {
            ++requested;
        }
        else
        {
            ++failed;
            emit_hookdsl_retroactive_event(m_output_format, drakvuf, "hookdsl",
                                           *target.hook, target, "request_failed", 0);
        }
    }
    emit_hookdsl_retroactive_summary(m_output_format, drakvuf, "hookdsl",
                                     configured, targets.size(), requested, failed);
}

void hookdsl_plugin::wanted_hooks_for_dll(const std::string& dll_name,
                                          const std::function<void(const plugin_target_config_entry_t&)>& visitor) const
{
    wanted_hooks_.visit_hooks_for(dll_name, [&](const auto& entry)
    {
        visitor(entry);
    });
}

bool hookdsl_plugin::stop_impl()
{
    ret_hooks_.clear();
    syscall_hooks_.clear();
    bool userhooks_stopped = true;
    if (usermode_registered_)
        userhooks_stopped = drakvuf_stop_userhooks(drakvuf);
    return userhooks_stopped && pluginex::stop_impl();
}

void hookdsl_plugin::emit_errors(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (!runtime_)
        return;

    for (const auto& err : runtime_->take_errors())
    {
        fmt::print(m_output_format, "hookdsl", drakvuf, info,
            keyval("Event", fmt::Qstr("hookdsl_error")),
            keyval("Hook", fmt::Qstr(err.hook)),
            keyval("Field", fmt::Qstr(err.field)),
            keyval("Status", fmt::Qstr(hookdsl::eval_status_name(err.status))),
            keyval("ReadStatus", fmt::Qstr(hookdsl::read_status_name(err.read_status))),
            keyval("Address", fmt::Xval(err.address)),
            keyval("Error", fmt::Qstr(err.error)));
    }
}

void hookdsl_plugin::emit_pending_events(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (!runtime_)
        return;

    for (auto& ev : runtime_->take_events())
    {
        if (ev.arg_replacements.empty())
        {
            fmt::print(m_output_format, "hookdsl", drakvuf, info,
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("EventPID", fmt::Nval(ev.pid)),
                keyval("EventTID", fmt::Nval(ev.tid)),
                keyval("EventProcess", fmt::Qstr(ev.process)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("Fields", format_fields(ev.fields)));
        }
        else
        {
            fmt::print(m_output_format, "hookdsl", drakvuf, info,
                keyval("Event", fmt::Qstr(ev.event)),
                keyval("Hook", fmt::Qstr(ev.hook)),
                keyval("EventPID", fmt::Nval(ev.pid)),
                keyval("EventTID", fmt::Nval(ev.tid)),
                keyval("EventProcess", fmt::Qstr(ev.process)),
                keyval("Phase", fmt::Qstr(ev.phase)),
                keyval("Fields", format_fields(ev.fields)),
                keyval("ReplacedArgs", format_fields(ev.arg_replacements)));
        }
    }
}

void hookdsl_plugin::attach_pending(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
                                    std::vector<hookdsl::PendingInvocation> pending,
                                    bool syscall_user_return)
{
    for (auto& invocation : pending)
    {
        auto shared = std::make_shared<hookdsl::PendingInvocation>(std::move(invocation));
        uint64_t uid = next_hook_uid_++;
        const char* name = (info && info->trap && info->trap->name) ? info->trap->name : "hookdsl";

        auto hook = createReturnHook<HookDslReturnData>(
            info,
            &hookdsl_plugin::usermode_return_cb,
            name,
            drakvuf_get_limited_traps_ttl(drakvuf),
            syscall_user_return);

        if (!hook)
        {
            PRINT_DEBUG("[HOOKDSL] failed to create return hook\n");
            continue;
        }

        auto* params = libhook::GetTrapParams<HookDslReturnData>(hook->trap_);
        params->pending = std::move(shared);
        params->uid = uid;
        ret_hooks_[uid] = std::move(hook);
    }
}

event_response_t hookdsl_plugin::syscall_entry_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (!runtime_ || is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    const char* trap_name = (info && info->trap && info->trap->name) ? info->trap->name : "";
    std::string syscall(trap_name);

    const std::string image = hookdsl_process_image(info);
    auto requirements = runtime_->syscall_requirements(syscall, image);
    if (!requirements)
        return VMI_EVENT_RESPONSE_NONE;

    const syscalls_ns::syscall_t* sc = syscalls_ns::find_win_syscall(syscall);
    size_t argc = requirements->argc;
    if (requirements->auto_args && sc)
        argc = std::max(argc, static_cast<size_t>(sc->num_args));
    auto ctx = make_hookdsl_context(drakvuf, info, memory_.get(),
                                    argc, std::nullopt,
                                    requirements->uses_teb);
    if (requirements->auto_args && sc)
    {
        auto saved_args = ctx.args;
        auto memory = memory_.get();
        ctx.auto_syscall_args = [drakvuf, info, sc, saved_args = std::move(saved_args),
                                 memory](bool is_return) -> std::optional<hookdsl::FieldMap>
        {
            if (is_return)
                return std::nullopt;
            return syscalls_ns::parse_win_syscall_args(
                drakvuf, info, sc, saved_args, false, false, memory);
        };
    }
    auto pending = runtime_->invoke_syscall(syscall, ctx);
    emit_pending_events(drakvuf, info);
    attach_pending(drakvuf, info, std::move(pending), true);
    emit_errors(drakvuf, info);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t hookdsl_plugin::usermode_entry_impl(drakvuf_t drakvuf,
                                                     drakvuf_trap_info_t* info,
                                                     const std::string& target_name)
{
    if (!runtime_ || is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    const std::string image = hookdsl_process_image(info);
    std::optional<hookdsl::HookRequirements> requirements;
    std::vector<hookdsl::PendingInvocation> pending;

    if (auto it = usermode_targets_.find(target_name); it != usermode_targets_.end())
    {
        const auto& target = it->second;
        requirements = runtime_->usermode_requirements(target.image, target.rva, image);
        if (!requirements)
            return VMI_EVENT_RESPONSE_NONE;
        auto ctx = make_hookdsl_context(drakvuf, info, memory_.get(),
                                        requirements->argc, std::nullopt,
                                        requirements->uses_teb);
        pending = runtime_->invoke_usermode(target.image, target.rva, ctx);
    }
    else if (export_targets_.count(dsl_lower(target_name)))
    {
        requirements = runtime_->usermode_requirements_symbol(target_name, image);
        if (!requirements)
            return VMI_EVENT_RESPONSE_NONE;
        auto ctx = make_hookdsl_context(drakvuf, info, memory_.get(),
                                        requirements->argc, std::nullopt,
                                        requirements->uses_teb);
        pending = runtime_->invoke_usermode_export(target_name, ctx);
    }
    else
    {
        return VMI_EVENT_RESPONSE_NONE;
    }
    emit_pending_events(drakvuf, info);
    attach_pending(drakvuf, info, std::move(pending), false);
    emit_errors(drakvuf, info);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t hookdsl_plugin::running_usermode_entry_cb(drakvuf_t drakvuf,
                                                           drakvuf_trap_info_t* info)
{
    if (!info || !info->trap || is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    auto* extra = static_cast<running_hook_extra*>(
        drakvuf_get_extra_from_running_trap(info->trap));
    if (!extra || extra->plugin != this)
        return VMI_EVENT_RESPONSE_NONE;

    try
    {
        return usermode_entry_impl(drakvuf, info, extra->target_name);
    }
    catch (const std::exception& e)
    {
        PRINT_DEBUG("[HOOKDSL] running usermode callback exception: %s\n", e.what());
        return VMI_EVENT_RESPONSE_NONE;
    }
}

event_response_t hookdsl_plugin::usermode_return_cb(drakvuf_t drakvuf,
                                                    drakvuf_trap_info_t* info)
{
    auto* plugin = GetTrapPlugin<hookdsl_plugin>(info);
    if (!plugin || !plugin->runtime_)
        return VMI_EVENT_RESPONSE_NONE;

    auto* params = libhook::GetTrapParams<HookDslReturnData>(info);
    if (!params || !params->pending)
        return VMI_EVENT_RESPONSE_NONE;

    auto ctx = make_hookdsl_context(
        drakvuf, info, plugin->memory_.get(), 0,
        info && info->regs ? std::optional<uint64_t>(info->regs->rax) : std::nullopt);

    if (params->pending->hook && params->pending->hook->auto_args && params->pending->hook->syscall)
    {
        const auto* sc = syscalls_ns::find_win_syscall(*params->pending->hook->syscall);
        if (sc)
        {
            auto saved_args = params->pending->args;
            const uint64_t retval = info && info->regs ? static_cast<uint64_t>(info->regs->rax) : 0;
            auto memory = plugin->memory_.get();
            ctx.auto_syscall_args = [drakvuf, info, sc, saved_args = std::move(saved_args),
                                     retval, memory](bool is_return) -> std::optional<hookdsl::FieldMap>
            {
                if (!is_return)
                    return std::nullopt;
                return syscalls_ns::parse_win_syscall_args(
                    drakvuf, info, sc, saved_args, true,
                    static_cast<int32_t>(retval) >= 0, memory);
            };
        }
    }

    plugin->runtime_->complete_return(*params->pending, ctx);
    plugin->emit_pending_events(drakvuf, info);
    plugin->emit_errors(drakvuf, info);
    plugin->ret_hooks_.erase(params->uid);
    return VMI_EVENT_RESPONSE_NONE;
}
