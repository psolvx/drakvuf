#pragma once

#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <libusermode/userhook.hpp>

#include "plugins/plugins_ex.h"
#include "hookdsl_adapter.hpp"

struct hookdsl_config
{
    const char* config_path;
};

class hookdsl_plugin : public pluginex
{
public:
    hookdsl_plugin(drakvuf_t drakvuf, const hookdsl_config* config, output_format_t output);
    ~hookdsl_plugin() override = default;

    bool stop_impl() override;

    event_response_t syscall_entry_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t usermode_return_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t usermode_entry_impl(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
                                         const std::string& target_name);
    event_response_t running_usermode_entry_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    struct running_hook_extra
    {
        hookdsl_plugin* plugin = nullptr;
        std::string target_name;
        hookdsl_retroactive_target target;
    };

    void emit_pending_events(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    void emit_errors(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    void attach_pending(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
                        std::vector<hookdsl::PendingInvocation> pending,
                        bool syscall_user_return);
    void wanted_hooks_for_dll(
        const std::string& dll_name,
        const std::function<void(const plugin_target_config_entry_t&)>& visitor) const;
    bool request_usermode_hook_once(drakvuf_t drakvuf,
                                    const dll_view_t* dll,
                                    const plugin_target_config_entry_t& entry);

private:
    struct usermode_target
    {
        std::string image;
        uint64_t rva = 0;
        size_t argc = 0;
    };

    void install_retroactive_hooks(drakvuf_t drakvuf);

    std::unique_ptr<hookdsl::HookProgram> program_;
    std::unique_ptr<hookdsl::HookRuntime> runtime_;
    std::unique_ptr<DrakvufMemoryReader> memory_;

    wanted_hooks_t wanted_hooks_;
    std::unordered_set<std::string> requested_usermode_targets_;
    std::vector<std::unique_ptr<running_hook_extra>> running_hook_extras_;
    std::unordered_map<std::string, usermode_target> usermode_targets_;
    std::unordered_set<std::string> export_targets_;
    std::unordered_map<std::string, size_t> syscall_argc_;
    std::vector<std::unique_ptr<libhook::SyscallHook>> syscall_hooks_;
    std::unordered_map<uint64_t, std::unique_ptr<libhook::ReturnHook>> ret_hooks_;
    uint64_t next_hook_uid_ = 1;
    bool usermode_registered_ = false;
};
