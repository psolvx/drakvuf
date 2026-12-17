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

namespace {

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
            auto& argc = syscall_argc_[*hook.syscall];
            argc = std::max(argc, hook.argc);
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

    std::vector<retro_process> processes;
    drakvuf_enumerate_processes(drakvuf, enumerate_process_visitor, &processes);

    std::unordered_set<std::string> needed_modules;
    for (const auto& hook : program_->hooks)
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

    for (const auto& hook : program_->hooks)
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

            bool modules_ok = true;
            auto check_module = [&](const std::string& module_name) -> bool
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

            if (!check_module(*hook.image))
                continue;
            for (const auto& required_module : filter.has_modules)
            {
                if (!check_module(required_module))
                {
                    modules_ok = false;
                    break;
                }
            }
            if (!modules_ok)
                continue;

            if (!matches_commandline_filter(drakvuf, filter, process))
                continue;

            std::string key = std::to_string(process.eprocess) + ":" +
                *hook.image + ":" + std::to_string(*hook.rva);
            if (!requested_retroactive_targets_.insert(std::move(key)).second)
                continue;

            auto extra = std::make_unique<running_hook_extra>();
            extra->plugin = this;
            extra->target_name = hook.id;
            auto* raw_extra = extra.get();
            running_hook_extras_.push_back(std::move(extra));

            PRINT_DEBUG("[HOOKDSL] retroactive hook %s on %s pid %d\n",
                        hook.id.c_str(), hook.image->c_str(), static_cast<int>(process.pid));
            drakvuf_request_userhook_on_running_process_rva(
                drakvuf, process.eprocess, *hook.image, *hook.rva,
                running_hook_entry_cb, raw_extra);
        }
    }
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

    auto ctx = make_hookdsl_context(drakvuf, info, memory_.get(),
                                    requirements->argc, std::nullopt,
                                    requirements->uses_teb);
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

    auto it = usermode_targets_.find(target_name);
    if (it == usermode_targets_.end())
        return VMI_EVENT_RESPONSE_NONE;

    const auto& target = it->second;
    const std::string image = hookdsl_process_image(info);
    auto requirements = runtime_->usermode_requirements(target.image, target.rva, image);
    if (!requirements)
        return VMI_EVENT_RESPONSE_NONE;

    auto ctx = make_hookdsl_context(drakvuf, info, memory_.get(),
                                    requirements->argc, std::nullopt,
                                    requirements->uses_teb);
    auto pending = runtime_->invoke_usermode(target.image, target.rva, ctx);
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

    plugin->runtime_->complete_return(*params->pending, ctx);
    plugin->emit_pending_events(drakvuf, info);
    plugin->emit_errors(drakvuf, info);
    plugin->ret_hooks_.erase(params->uid);
    return VMI_EVENT_RESPONSE_NONE;
}
