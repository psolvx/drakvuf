#include "parsers_win.hpp"

#include <algorithm>
#include <cstring>
#include <memory>
#include <optional>

#include <glib.h>

#include "win.h"

using namespace syscalls_ns;

namespace
{

enum class ParserKind
{
    None,
    Pchar,
    PunicodeString,
    PobjectAttributes,
    Pcontext,
    ProcessHandle,
    ThreadHandle,
    FileHandle,
    SetInformationThreadWow64,
};

struct ParseState
{
    drakvuf_t drakvuf = nullptr;
    drakvuf_trap_info_t* info = nullptr;
    const syscall_t* sc = nullptr;
    const std::vector<uint64_t>& all_args;
    hookdsl::FieldMap& fields;
    const hookdsl::MemoryReader* memory = nullptr;
    hookdsl::AddressSpace address_space;
};

uint64_t value_from_uint64(arg_type_t type, uint64_t val)
{
    auto it = arg_types.find(type);
    if (it == arg_types.end())
        return val;

    switch (it->second.size)
    {
        case ARG_SIZE_8:
            return val & 0xff;
        case ARG_SIZE_16:
            return val & 0xffff;
        case ARG_SIZE_32:
            return val & 0xffffffff;
        case ARG_SIZE_64:
        case ARG_SIZE_NATIVE:
        case ARG_SIZE_VOID:
            return val;
    }
    return val;
}

size_t scalar_read_size(arg_type_t type)
{
    auto it = arg_types.find(type);
    if (it == arg_types.end())
        return 0;

    switch (it->second.size)
    {
        case ARG_SIZE_8:
            return sizeof(uint8_t);
        case ARG_SIZE_16:
            return sizeof(uint16_t);
        case ARG_SIZE_32:
            return sizeof(uint32_t);
        case ARG_SIZE_64:
            return sizeof(uint64_t);
        case ARG_SIZE_NATIVE:
            return sizeof(uint64_t);
        default:
            return 0;
    }
}

bool arg_type_is_hex(arg_type_t type)
{
    auto it = arg_types.find(type);
    if (it == arg_types.end())
        return false;
    const auto& info = it->second;
    if (info.is_ptr)
        return true;
    if (!info.name)
        return false;
    return strcmp(info.name, "HANDLE") == 0 ||
           strcmp(info.name, "ALPC_HANDLE") == 0 ||
           strcmp(info.name, "HINSTANCE") == 0 ||
           strcmp(info.name, "HWND") == 0 ||
           strcmp(info.name, "HHOOK") == 0;
}

std::optional<uint64_t> read_integer(const ParseState& st, uint64_t addr, size_t size)
{
    if (!st.memory || !addr || size == 0 || size > 8)
        return std::nullopt;

    auto result = st.memory->read(st.address_space, addr, size);
    if (result.status != hookdsl::ReadStatus::Ok || result.bytes.size() != size)
        return std::nullopt;

    uint64_t value = 0;
    for (size_t i = 0; i < size; ++i)
        value |= static_cast<uint64_t>(result.bytes[i]) << (8 * i);
    return value;
}

std::string canonical_arg_name(const arg_t& arg)
{
    if (!arg.name)
        return {};
    std::string name(arg.name);
    size_t pos = 0;
    while (pos + 1 < name.size() && name[pos] == '*')
        ++pos;
    return name.substr(pos);
}

std::optional<uint64_t> arg_value_by_name(const ParseState& st, const std::string& name)
{
    if (!st.sc)
        return std::nullopt;

    for (unsigned int i = 0; i < st.sc->num_args && i < st.all_args.size(); ++i)
    {
        if (name == canonical_arg_name(st.sc->args[i]))
            return st.all_args[i];
    }
    return std::nullopt;
}

void replace_field(hookdsl::FieldMap& fields, const std::string& name, hookdsl::FieldValue value)
{
    fields[name] = std::move(value);
}

void parse_pchar(ParseState& st, const arg_t& arg, uint64_t value)
{
    if (value == 0)
        return;

    char* cstr = drakvuf_read_ascii_str(st.drakvuf, st.info, value);
    if (!cstr)
        return;

    replace_field(st.fields, canonical_arg_name(arg), hookdsl::FieldValue::make_string(std::string(cstr)));
    g_free(cstr);
}

void parse_punicode_string(ParseState& st, const arg_t& arg, uint64_t value)
{
    if (value == 0)
        return;

    unicode_string_t* us = drakvuf_read_unicode(st.drakvuf, st.info, value);
    if (!us)
        return;

    const char* contents = us->contents ? reinterpret_cast<const char*>(us->contents) : "";
    replace_field(st.fields, canonical_arg_name(arg), hookdsl::FieldValue::make_string(std::string(contents)));
    vmi_free_unicode_str(us);
}

void parse_pobject_attributes(ParseState& st, const arg_t& arg, uint64_t value)
{
    if (value == 0)
        return;

    char* cstr = drakvuf_get_filename_from_object_attributes(st.drakvuf, st.info, value);
    if (!cstr)
        return;

    replace_field(st.fields, canonical_arg_name(arg), hookdsl::FieldValue::make_string(std::string(cstr)));
    g_free(cstr);
}

void parse_file_handle(ParseState& st, const arg_t& arg, uint64_t value)
{
    if (value == 0)
        return;

    char* cstr = drakvuf_get_filename_from_handle(st.drakvuf, st.info, value);
    if (!cstr)
        return;

    replace_field(st.fields, canonical_arg_name(arg), hookdsl::FieldValue::make_string(std::string(cstr)));
    g_free(cstr);
}

void parse_process_handle(ParseState& st, const arg_t& arg, uint64_t value)
{
    if (arg.type != HANDLE || value == 0)
        return;

    vmi_pid_t pid = 0;
    if (drakvuf_get_pid_from_handle(st.drakvuf, st.info, value, &pid) && pid != 0)
    {
        replace_field(st.fields, canonical_arg_name(arg) + "_PID",
                      hookdsl::FieldValue::make_uint(static_cast<uint64_t>(pid)));
    }
}

void parse_thread_handle(ParseState& st, const arg_t& arg, uint64_t value)
{
    if (arg.type != HANDLE || value == 0)
        return;

    uint32_t tid = 0;
    if (drakvuf_get_tid_from_handle(st.drakvuf, st.info, value, &tid) && tid != 0)
    {
        replace_field(st.fields, canonical_arg_name(arg) + "_TID",
                      hookdsl::FieldValue::make_uint(static_cast<uint64_t>(tid)));
    }

    vmi_pid_t pid = 0;
    if (drakvuf_get_pid_from_thread_handle(st.drakvuf, st.info, value, &pid) && pid != 0)
    {
        replace_field(st.fields, canonical_arg_name(arg) + "_PID",
                      hookdsl::FieldValue::make_uint(static_cast<uint64_t>(pid)));
    }
}

void parse_pcontext(ParseState& st, uint64_t value)
{
    if (value == 0)
        return;

    auto context = std::make_shared<hookdsl::FieldMap>();
    if (auto rip = read_integer(st, value + 0xf8, sizeof(uint64_t)))
        (*context)["rip"] = hookdsl::FieldValue::make_uint(*rip, true);
    if (auto rcx = read_integer(st, value + 0x80, sizeof(uint64_t)))
        (*context)["rcx"] = hookdsl::FieldValue::make_uint(*rcx, true);

    if (!context->empty())
        st.fields["Context"] = hookdsl::FieldValue::make_map(std::move(context));
}

void parse_set_information_thread_wow64(ParseState& st, uint64_t value)
{
    auto tic = arg_value_by_name(st, "ThreadInformationClass");
    if (!tic || *tic != 0x1d || value == 0)
        return;

    auto context = std::make_shared<hookdsl::FieldMap>();
    if (auto eax = read_integer(st, value + 0xb0, sizeof(uint64_t)))
        (*context)["eax"] = hookdsl::FieldValue::make_uint(*eax, true);
    if (auto eip = read_integer(st, value + 0xb8, sizeof(uint64_t)))
        (*context)["eip"] = hookdsl::FieldValue::make_uint(*eip, true);

    if (!context->empty())
        st.fields["Wow64Context"] = hookdsl::FieldValue::make_map(std::move(context));
}

ParserKind select_parser(const syscall_t* sc, const arg_t& arg, arg_type_t type)
{
    const std::string name = canonical_arg_name(arg);
    if (sc && sc->name && strcmp(sc->name, "NtSetInformationThread") == 0 &&
        name == "ThreadInformation")
        return ParserKind::SetInformationThreadWow64;

    if (name == "ProcessHandle")
        return ParserKind::ProcessHandle;
    if (name == "ThreadHandle")
        return ParserKind::ThreadHandle;
    if (name == "FileHandle")
        return ParserKind::FileHandle;

    switch (type)
    {
        case PCHAR:
            return ParserKind::Pchar;
        case PUNICODE_STRING:
            return ParserKind::PunicodeString;
        case POBJECT_ATTRIBUTES:
            return ParserKind::PobjectAttributes;
        case PCONTEXT:
            return ParserKind::Pcontext;
        default:
            return ParserKind::None;
    }
}

}

namespace syscalls_ns
{

const syscall_t* find_win_syscall(const std::string& name)
{
    for (unsigned int i = 0; i < NUM_SYSCALLS_NT; ++i)
    {
        if (nt[i] && nt[i]->name && name == nt[i]->name)
            return nt[i];
    }
    for (unsigned int i = 0; i < NUM_SYSCALLS_WIN32K; ++i)
    {
        if (win32k[i] && win32k[i]->name && name == win32k[i]->name)
            return win32k[i];
    }
    return nullptr;
}

hookdsl::FieldMap parse_win_syscall_args(
    drakvuf_t drakvuf,
    drakvuf_trap_info_t* info,
    const syscall_t* sc,
    const std::vector<uint64_t>& args,
    bool is_ret,
    bool ret_success,
    const hookdsl::MemoryReader* memory)
{
    hookdsl::FieldMap fields;
    if (!sc || !info)
        return fields;

    ParseState st{
        drakvuf,
        info,
        sc,
        args,
        fields,
        memory,
        {}
    };

    if (info->regs)
        st.address_space.dtb = static_cast<uint64_t>(info->regs->cr3);
    if (info->attached_proc_data.pid)
        st.address_space.pid = static_cast<uint32_t>(info->attached_proc_data.pid);
    else
        st.address_space.pid = static_cast<uint32_t>(info->proc_data.pid);

    const size_t count = std::min(args.size(), static_cast<size_t>(sc->num_args));
    for (size_t i = 0; i < count; ++i)
    {
        const arg_t& original_arg = sc->args[i];
        const std::string field_name = canonical_arg_name(original_arg);
        const uint64_t raw_value = value_from_uint64(original_arg.type, args[i]);

        auto type_it = arg_types.find(original_arg.type);
        const arg_type_info_t* type_info = type_it == arg_types.end() ? nullptr : &type_it->second;

        if (original_arg.dir == DIR_OUT && type_info && !type_info->is_ptr && !is_ret)
        {
            st.fields[field_name] = hookdsl::FieldValue::make_string("<out>");
            continue;
        }

        arg_type_t parse_type = original_arg.type;
        uint64_t value_to_parse = raw_value;
        std::optional<uint64_t> dereferenced_value;
        const bool is_value_complete = original_arg.dir != DIR_OUT || is_ret;

        if (raw_value && type_info && type_info->is_ptr &&
            type_info->ptr_for_type != VOID && is_value_complete && ret_success)
        {
            const size_t read_size = scalar_read_size(type_info->ptr_for_type);
            if (auto value = read_integer(st, raw_value, read_size))
            {
                dereferenced_value = value_from_uint64(type_info->ptr_for_type, *value);
                parse_type = type_info->ptr_for_type;
                value_to_parse = *dereferenced_value;
            }
        }

        st.fields[field_name] = hookdsl::FieldValue::make_uint(raw_value, arg_type_is_hex(original_arg.type));

        if (!is_value_complete)
            continue;

        const ParserKind parser = select_parser(sc, original_arg, parse_type);
        switch (parser)
        {
            case ParserKind::Pchar:
                parse_pchar(st, original_arg, value_to_parse);
                break;
            case ParserKind::PunicodeString:
                parse_punicode_string(st, original_arg, value_to_parse);
                break;
            case ParserKind::PobjectAttributes:
                parse_pobject_attributes(st, original_arg, value_to_parse);
                break;
            case ParserKind::Pcontext:
                parse_pcontext(st, value_to_parse);
                break;
            case ParserKind::ProcessHandle:
                parse_process_handle(st, original_arg, value_to_parse);
                break;
            case ParserKind::ThreadHandle:
                parse_thread_handle(st, original_arg, value_to_parse);
                break;
            case ParserKind::FileHandle:
                parse_file_handle(st, original_arg, value_to_parse);
                break;
            case ParserKind::SetInformationThreadWow64:
                parse_set_information_thread_wow64(st, value_to_parse);
                break;
            case ParserKind::None:
                if (dereferenced_value)
                {
                    st.fields[std::string("*") + field_name] =
                        hookdsl::FieldValue::make_uint(*dereferenced_value, arg_type_is_hex(parse_type));
                }
                break;
        }
    }

    return fields;
}

}
