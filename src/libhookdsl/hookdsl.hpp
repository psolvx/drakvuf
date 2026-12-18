#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace hookdsl {

class DslError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
class CompileError : public DslError {
public:
    using DslError::DslError;
};

enum class ReadStatus {
    Ok,
    Unmapped,
    InvalidAddress,
    ShortRead,
    IoError,
};

const char* read_status_name(ReadStatus status);

struct ReadResult {
    ReadStatus status = ReadStatus::InvalidAddress;
    std::vector<uint8_t> bytes;
    size_t bytes_read = 0;
};

struct AddressSpace {
    uint32_t pid = 0;
    uint64_t dtb = 0;
};

class MemoryReader {
public:
    virtual ~MemoryReader() = default;
    virtual ReadResult read(const AddressSpace& as, uint64_t addr, size_t size) const = 0;
};

enum class EvalStatus {
    Ok,
    MissingArg,
    MissingSaved,
    MissingRet,
    MissingParent,
    NullPointer,
    MemoryError,
    ResolveFailed,
    InvalidExpression,
};

const char* eval_status_name(EvalStatus status);

struct EvalResult {
    EvalStatus status = EvalStatus::Ok;
    uint64_t value = 0;
    std::string error;
    ReadStatus read_status = ReadStatus::Ok;
    uint64_t address = 0;

    bool ok() const { return status == EvalStatus::Ok; }
};

enum class Op {
    Const, LoadArg, LoadSaved, LoadPid, LoadTid, LoadTeb, LoadRet, LoadParent,
    Add, Sub, Mul, BitAnd, BitOr, Eq, Ne, Gt, Ge, Lt, Le, And, Or,
    DerefU8, DerefU16, DerefU32, DerefU64, DerefPtr,
    CastU8, CastU16, CastU32, CastU64, CastS32, CastS64, NtSuccess,
};

struct Instr {
    Op op = Op::Const;
    uint64_t imm = 0;
    std::string name;
    uint8_t width = 0; // non-zero => mask LoadArg to this many bytes
};

struct ExprCompileOptions {
    const std::unordered_map<std::string, uint64_t>* arg_names = nullptr;
    const std::unordered_map<uint64_t, uint8_t>* arg_widths = nullptr;
    bool allow_parent = false;
};

struct EvalContext {
    uint32_t pid = 0;
    uint32_t tid = 0;
    std::vector<uint64_t> args;
    std::unordered_map<std::string, uint64_t> saved;
    std::optional<uint64_t> ret;
    std::optional<uint64_t> parent;
    uint64_t teb = 0;
    AddressSpace address_space;
    const MemoryReader* memory = nullptr;
    size_t ptr_size = 8;
};

struct CompiledExpr {
    std::string source;
    std::vector<Instr> ops;
    int64_t max_arg = -1;
    bool uses_teb = false;
    bool uses_parent = false;

    EvalResult run(const EvalContext& ctx) const;
};

CompiledExpr compile_expr(
    const std::string& source,
    const std::unordered_map<std::string, uint64_t>& layouts,
    const std::unordered_set<std::string>& saved_names = {},
    bool allow_ret = true,
    const ExprCompileOptions& options = {});

enum class HookKind { Usermode, Syscall };

struct FieldMap;

struct FieldValue {
    enum class Kind { UInt, String, Map };
    Kind kind = Kind::UInt;
    uint64_t u64 = 0;
    bool hex = false;
    std::string str;
    std::shared_ptr<FieldMap> map;

    static FieldValue make_uint(uint64_t value, bool hex = false);
    static FieldValue make_string(std::string value);
    static FieldValue make_map(std::shared_ptr<FieldMap> value);

    bool is_uint() const { return kind == Kind::UInt; }
    bool is_string() const { return kind == Kind::String; }
    bool is_map() const { return kind == Kind::Map; }
    bool operator==(uint64_t value) const { return kind == Kind::UInt && u64 == value; }
    bool operator!=(uint64_t value) const { return !(*this == value); }
};

struct FieldMap : std::map<std::string, FieldValue> {
    using std::map<std::string, FieldValue>::map;
};

using FieldResolver = std::function<bool(const std::string&, uint64_t, FieldValue&)>;
using AutoSyscallArgsFn = std::function<std::optional<FieldMap>(bool is_return)>;

struct AutoType;
struct AutoField {
    std::string name;
    uint64_t offset = 0;
    bool optional = false;
    std::shared_ptr<AutoType> type;   // inline value at offset
    std::shared_ptr<AutoType> ptr_to; // read pointer at offset, parse target
};

// Bounded, metadata-driven argument value descriptor.
// Top-level fields evaluate an expression to a raw value. Scalars/pointers are
// returned directly unless deref is set; strings, structs, arrays and GUIDs
// treat the raw value as an address.
struct AutoType {
    enum class Kind {
        U8, U16, U32, U64,
        I8, I16, I32, I64,
        Bool, Ptr, Handle, Guid,
        Ascii, Utf16, Struct, Array,
    };

    Kind kind = Kind::Ptr;
    bool deref = false;
    uint64_t size = 0;
    uint64_t count = 0;
    size_t max_depth = 2;
    size_t max_elements = 64;
    size_t max_bytes = 16384;
    size_t max_string = 4096;
    std::optional<std::string> count_expr_src;
    std::optional<CompiledExpr> count_expr;
    std::optional<std::string> bytes_expr_src;
    std::optional<CompiledExpr> bytes_expr;
    std::shared_ptr<AutoType> elem;
    std::vector<AutoField> fields;
};

struct AutoEvalError {
    EvalStatus status = EvalStatus::Ok;
    ReadStatus read_status = ReadStatus::Ok;
    uint64_t address = 0;
    std::string error;
};

bool eval_auto_field(const AutoType& desc,
                     const EvalContext& ctx,
                     uint64_t raw,
                     FieldValue& out,
                     AutoEvalError& err);

struct FieldSpec {
    std::string name;
    std::string type = "u64";
    std::string expr;
    std::string resolve;
    std::optional<std::string> replaces;
    std::optional<std::string> when_expr;
    std::optional<CompiledExpr> when;
    bool optional = false;
    CompiledExpr program;
    std::optional<AutoType> auto_type;
    std::vector<FieldSpec> fields;
};

struct ArgSpec {
    std::string name;
    std::string type;
    std::string dir;
    uint8_t width = 0;
};

struct SyscallSpec {
    uint64_t argc = 0;
    std::vector<ArgSpec> args;
};

struct ModuleSpec {
    std::unordered_map<std::string, uint64_t> symbols;
};

struct RetroactiveFilter {
    std::optional<std::string> image;
    std::optional<uint32_t> pid;
    std::optional<uint32_t> ppid;
    std::optional<uint32_t> bitness;
    std::vector<std::string> has_modules;
    std::vector<std::string> commandline_contains;
};

struct RetroactiveSpec {
    bool enabled = false;
    RetroactiveFilter filter;
};

struct HookSpec {
    std::string id;
    HookKind kind = HookKind::Syscall;
    std::string emit;
    std::optional<std::string> process_image;
    std::string target_label;
    std::optional<std::string> image;
    std::optional<std::string> symbol;
    std::optional<std::string> export_name;
    std::optional<uint64_t> rva;
    std::optional<std::string> syscall;
    bool auto_args = false;
    RetroactiveSpec retroactive;
    std::unordered_map<std::string, CompiledExpr> save;
    std::optional<CompiledExpr> entry_when;
    std::vector<FieldSpec> entry_fields;
    std::optional<CompiledExpr> return_when;
    std::vector<FieldSpec> return_fields;
    bool entry_phase = true;
    bool has_return = false;
    size_t argc = 0;
};

struct HookProgram {
    std::string profile;
    std::unordered_map<std::string, uint64_t> layouts;
    std::unordered_map<std::string, ModuleSpec> modules;
    std::unordered_map<std::string, SyscallSpec> syscalls;
    std::unordered_map<std::string, uint64_t> syscall_argc;
    std::vector<HookSpec> hooks;
    std::unordered_map<std::string, size_t> by_id;
};

HookProgram compile_config(const std::string& path);
HookProgram compile_program_from_json(const std::string& json_text);

struct HookContext {
    uint32_t pid = 0;
    uint32_t tid = 0;
    std::string process_image;
    std::vector<uint64_t> args;
    std::optional<uint64_t> ret;
    uint64_t teb = 0;
    AddressSpace address_space;
    const MemoryReader* memory = nullptr;
    size_t ptr_size = 8;
    FieldResolver field_resolver;
    AutoSyscallArgsFn auto_syscall_args;
};

struct PendingInvocation {
    const HookSpec* hook = nullptr;
    std::unordered_map<std::string, uint64_t> saved;
    std::vector<uint64_t> args;
    uint32_t server_pid = 0;
    uint32_t server_tid = 0;
    std::string process_image;
};

struct Event {
    std::string event;
    std::string hook;
    uint32_t pid = 0;
    uint32_t tid = 0;
    std::string process;
    std::string phase;
    FieldMap fields;
    FieldMap arg_replacements;
};

struct RuntimeError {
    std::string hook;
    uint32_t pid = 0;
    uint32_t tid = 0;
    std::string field;
    EvalStatus status = EvalStatus::InvalidExpression;
    std::string error;
    ReadStatus read_status = ReadStatus::Ok;
    uint64_t address = 0;
};

struct HookRequirements {
    size_t argc = 0;
    bool uses_teb = false;
    bool auto_args = false;
};

class HookRuntime {
public:
    explicit HookRuntime(const HookProgram& program);

    std::optional<uint64_t> resolve_usermode_symbol(const std::string& image, const std::string& symbol) const;
    bool has_syscall(const std::string& syscall) const;
    std::optional<HookRequirements> syscall_requirements(
        const std::string& syscall, const std::string& process_image) const;
    std::optional<HookRequirements> usermode_requirements(
        const std::string& image, uint64_t rva, const std::string& process_image) const;
    std::optional<HookRequirements> usermode_requirements_symbol(
        const std::string& symbol, const std::string& process_image) const;
    std::vector<PendingInvocation> invoke_syscall(const std::string& syscall, const HookContext& ctx);
    std::vector<PendingInvocation> invoke_usermode(
        const std::string& image, uint64_t rva, const HookContext& ctx);
    std::vector<PendingInvocation> invoke_usermode_symbol(
        const std::string& image, const std::string& symbol, const HookContext& ctx);
    std::vector<PendingInvocation> invoke_usermode_export(
        const std::string& symbol, const HookContext& ctx);
    std::optional<Event> complete_return(const PendingInvocation& pending, const HookContext& ctx);

    std::vector<Event> take_events();
    std::vector<RuntimeError> take_errors();

    std::vector<Event> events;
    std::vector<RuntimeError> errors;

private:
    const HookProgram* program_;
    std::unordered_map<std::string, std::vector<const HookSpec*>> by_syscall_;
    std::map<std::pair<std::string, uint64_t>, std::vector<const HookSpec*>> by_usermode_;
    std::unordered_map<std::string, std::vector<const HookSpec*>> by_export_;

    std::vector<PendingInvocation> invoke_hooks(const std::vector<const HookSpec*>& hooks,
                                                const HookContext& ctx);
    std::optional<HookRequirements> requirements_for_hooks(
        const std::vector<const HookSpec*>& hooks, const std::string& process_image) const;
    std::optional<PendingInvocation> run_entry(const HookSpec& hook, const HookContext& ctx);
    bool eval_fields(const std::vector<FieldSpec>& fields,
                     const EvalContext& ctx,
                     const HookSpec& hook,
                     const HookContext& hook_ctx,
                     FieldMap& out,
                     FieldMap* replacements = nullptr);
    Event emit_event(const HookSpec& hook, uint32_t pid, uint32_t tid,
                     const std::string& process, const std::string& phase,
                     const FieldMap& fields, const FieldMap& replacements);
    void add_error(const HookSpec& hook, uint32_t pid, uint32_t tid,
                   const std::string& field, const EvalResult& result);
    void add_error(const HookSpec& hook, uint32_t pid, uint32_t tid,
                   const std::string& field, const std::string& msg);
};

} // namespace hookdsl
