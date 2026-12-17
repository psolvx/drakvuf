#pragma once

#include <cstdint>
#include <optional>
#include <string>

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

    hookdsl::HookContext build() const;
};

std::string hookdsl_process_image(const drakvuf_trap_info_t* info);

hookdsl::HookContext make_hookdsl_context(drakvuf_t drakvuf,
                                          drakvuf_trap_info_t* info,
                                          const hookdsl::MemoryReader* memory,
                                          size_t argc,
                                          std::optional<uint64_t> ret,
                                          bool need_teb = true);
