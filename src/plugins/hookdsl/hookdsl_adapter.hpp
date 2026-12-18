#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <libdrakvuf/libdrakvuf.h>

#include "libhookdsl/hookdsl.hpp"

class DrakvufMemoryReader final : public hookdsl::MemoryReader
{
public:
    explicit DrakvufMemoryReader(drakvuf_t drakvuf) : drakvuf_(drakvuf) {}

    hookdsl::ReadResult read(const hookdsl::AddressSpace& as, uint64_t addr, size_t size) const override;

private:
    drakvuf_t drakvuf_;
};

struct hookdsl_context_builder
{
    drakvuf_t drakvuf;
    drakvuf_trap_info_t* info;
    const hookdsl::MemoryReader* memory;
    size_t argc;
    std::optional<uint64_t> ret;
    bool need_teb = true;
    const std::vector<uint64_t>* pre_args = nullptr;

    hookdsl::HookContext build() const;
};

struct hookdsl_retroactive_target
{
    const hookdsl::HookSpec* hook = nullptr;
    addr_t eprocess = 0;
    vmi_pid_t pid = 0;
    vmi_pid_t ppid = 0;
    uint32_t bitness = 0;
    std::string process_name;
    std::string image;
    uint64_t rva = 0;
};

std::vector<hookdsl_retroactive_target> collect_hookdsl_retroactive_targets(
    drakvuf_t drakvuf,
    const hookdsl::HookProgram& program);

void emit_hookdsl_retroactive_event(output_format_t format,
                                    drakvuf_t drakvuf,
                                    const char* plugin_name,
                                    const hookdsl::HookSpec& hook,
                                    const hookdsl_retroactive_target& target,
                                    const char* status,
                                    addr_t address);

void emit_hookdsl_retroactive_summary(output_format_t format,
                                      drakvuf_t drakvuf,
                                      const char* plugin_name,
                                      size_t configured,
                                      size_t matched,
                                      size_t request_ok,
                                      size_t request_failed);

std::string hookdsl_process_image(const drakvuf_trap_info_t* info);

hookdsl::HookContext make_hookdsl_context(drakvuf_t drakvuf,
                                          drakvuf_trap_info_t* info,
                                          const hookdsl::MemoryReader* memory,
                                          size_t argc,
                                          std::optional<uint64_t> ret,
                                          bool need_teb = true);

hookdsl::HookContext make_hookdsl_context_with_args(drakvuf_t drakvuf,
                                                    drakvuf_trap_info_t* info,
                                                    const hookdsl::MemoryReader* memory,
                                                    const std::vector<uint64_t>& args,
                                                    std::optional<uint64_t> ret,
                                                    bool need_teb = true);

void emit_hookdsl_events(output_format_t format,
                         drakvuf_t drakvuf,
                         drakvuf_trap_info_t* info,
                         hookdsl::HookRuntime& runtime,
                         const char* plugin_name = "hookdsl");

struct hookdsl_syscall_entry_meta
{
    const char* module = nullptr;
    int nr = 0;
    size_t nargs = 0;
    const char* previous_mode = nullptr;
    std::optional<std::string> from_module;
    std::optional<std::string> from_parent_module;
};

void emit_hookdsl_syscall_entry_events(output_format_t format,
                                       drakvuf_t drakvuf,
                                       drakvuf_trap_info_t* info,
                                       hookdsl::HookRuntime& runtime,
                                       const hookdsl_syscall_entry_meta& meta);

void emit_hookdsl_syscall_return_events(output_format_t format,
                                        drakvuf_t drakvuf,
                                        drakvuf_trap_info_t* info,
                                        hookdsl::HookRuntime& runtime,
                                        int nr,
                                        const char* ret_info);

void emit_hookdsl_apimon_events(output_format_t format,
                                drakvuf_t drakvuf,
                                drakvuf_trap_info_t* info,
                                hookdsl::HookRuntime& runtime,
                                const std::optional<std::string>& from_module);

void emit_hookdsl_errors(output_format_t format,
                         drakvuf_t drakvuf,
                         drakvuf_trap_info_t* info,
                         hookdsl::HookRuntime& runtime,
                         const char* plugin_name = "hookdsl");
