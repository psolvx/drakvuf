#include "hookdsl.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <json-c/json.h>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace hookdsl {
namespace {

struct JsonGuard {
    json_object* p = nullptr;
    ~JsonGuard() { if (p) json_object_put(p); }
};

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

json_object* get(json_object* obj, const char* key) {
    json_object* out = nullptr;
    if (!obj || json_object_get_type(obj) != json_type_object) return nullptr;
    if (!json_object_object_get_ex(obj, key, &out)) return nullptr;
    return out;
}

const char* get_str(json_object* obj, const char* key, const char* def = nullptr) {
    json_object* v = get(obj, key);
    if (!v || json_object_get_type(v) == json_type_null) {
        if (def) return def;
        throw CompileError(std::string("missing string field '") + key + "'");
    }
    const char* s = json_object_get_string(v);
    if (!s) throw CompileError(std::string("field '") + key + "' is not a string");
    return s;
}

std::optional<std::string> get_opt_str(json_object* obj, const char* key) {
    json_object* v = get(obj, key);
    if (!v || json_object_get_type(v) == json_type_null) return std::nullopt;
    const char* s = json_object_get_string(v);
    if (!s) throw CompileError(std::string("field '") + key + "' is not a string");
    return std::string(s);
}

uint64_t parse_u64(json_object* v, const char* what) {
    if (!v) throw CompileError(std::string("missing ") + what);
    if (json_object_get_type(v) == json_type_int) {
        int64_t n = json_object_get_int64(v);
        if (n < 0) throw CompileError(std::string("negative ") + what);
        return static_cast<uint64_t>(n);
    }
    if (json_object_get_type(v) == json_type_string) {
        const char* s = json_object_get_string(v);
        try {
            size_t used = 0;
            uint64_t n = std::stoull(s, &used, 0);
            if (used != std::string(s).size()) throw std::invalid_argument("trailing");
            return n;
        } catch (...) {
            throw CompileError(std::string("bad integer ") + what);
        }
    }
    throw CompileError(std::string("bad ") + what);
}

std::optional<uint64_t> get_opt_u64(json_object* obj, const char* key) {
    json_object* v = get(obj, key);
    if (!v || json_object_get_type(v) == json_type_null) return std::nullopt;
    return parse_u64(v, key);
}

bool get_bool(json_object* obj, const char* key, bool def) {
    json_object* v = get(obj, key);
    if (!v || json_object_get_type(v) == json_type_null) return def;
    if (json_object_get_type(v) != json_type_boolean)
        throw CompileError(std::string("field '") + key + "' is not a boolean");
    return json_object_get_boolean(v) != 0;
}

std::vector<std::string> parse_string_or_list(json_object* v, const std::string& what) {
    std::vector<std::string> out;
    if (!v || json_object_get_type(v) == json_type_null) return out;
    if (json_object_get_type(v) == json_type_string) {
        const char* s = json_object_get_string(v);
        if (!s) throw CompileError(what + " must be a string");
        out.emplace_back(s);
        return out;
    }
    if (json_object_get_type(v) != json_type_array)
        throw CompileError(what + " must be a string or array of strings");
    size_t n = json_object_array_length(v);
    for (size_t i = 0; i < n; ++i) {
        json_object* item = json_object_array_get_idx(v, i);
        if (!item || json_object_get_type(item) != json_type_string)
            throw CompileError(what + " array entries must be strings");
        out.emplace_back(json_object_get_string(item));
    }
    return out;
}

RetroactiveFilter parse_retroactive_filter(json_object* filter, const std::string& hook_id) {
    RetroactiveFilter out;
    if (!filter || json_object_get_type(filter) != json_type_object)
        throw CompileError(hook_id + ": retroactive.filter must be an object");

    if (auto img = get_opt_str(filter, "image")) {
        if (img->empty()) throw CompileError(hook_id + ": retroactive filter image must not be empty");
        out.image = lower(*img);
    }
    if (auto pid = get_opt_u64(filter, "pid")) {
        if (*pid > std::numeric_limits<uint32_t>::max())
            throw CompileError(hook_id + ": retroactive filter pid out of range");
        out.pid = static_cast<uint32_t>(*pid);
    }
    if (auto ppid = get_opt_u64(filter, "ppid")) {
        if (*ppid > std::numeric_limits<uint32_t>::max())
            throw CompileError(hook_id + ": retroactive filter ppid out of range");
        out.ppid = static_cast<uint32_t>(*ppid);
    }
    if (auto bitness = get_opt_u64(filter, "bitness")) {
        if (*bitness != 32 && *bitness != 64)
            throw CompileError(hook_id + ": retroactive filter bitness must be 32 or 64");
        out.bitness = static_cast<uint32_t>(*bitness);
    }
    if (json_object* hm = get(filter, "has_modules")) {
        for (auto& item : parse_string_or_list(hm, hook_id + ": has_modules")) {
            if (item.empty()) throw CompileError(hook_id + ": has_modules entries must not be empty");
            out.has_modules.push_back(lower(item));
        }
    }
    if (json_object* cl = get(filter, "commandline_contains")) {
        for (auto& item : parse_string_or_list(cl, hook_id + ": commandline_contains")) {
            if (item.empty()) throw CompileError(hook_id + ": commandline_contains entries must not be empty");
            out.commandline_contains.push_back(lower(item));
        }
    }

    if (!out.image && !out.pid && !out.ppid && !out.bitness &&
        out.has_modules.empty() && out.commandline_contains.empty())
    {
        throw CompileError(hook_id + ": retroactive filter must not be empty");
    }

    static const std::unordered_set<std::string> shared_hosts = {
        "svchost.exe", "dllhost.exe", "rundll32.exe",
    };
    if (out.image && shared_hosts.count(*out.image) &&
        !out.pid && out.has_modules.empty() && out.commandline_contains.empty())
    {
        throw CompileError(hook_id + ": shared host image requires has_modules, commandline_contains, or pid in retroactive filter");
    }

    return out;
}

const std::unordered_set<std::string>& allowed_types() {
    static const std::unordered_set<std::string> types = {
        "u8", "u16", "u32", "u64", "ptr", "pid", "tid", "handle", "bool", "string", "map",
    };
    return types;
}

const std::unordered_map<std::string, bool>& allowed_resolvers() {
    // name -> returns string
    static const std::unordered_map<std::string, bool> resolvers = {
        {"pid_from_handle", false},
        {"tid_from_handle", false},
        {"pid_from_thread_handle", false},
        {"ascii_string", true},
        {"unicode_string", true},
        {"filename_from_handle", true},
        {"filename_from_object_attributes", true},
    };
    return resolvers;
}

void note_expr(const CompiledExpr& expr, int64_t& max_arg) {
    if (expr.max_arg > max_arg) max_arg = expr.max_arg;
}

uint8_t infer_arg_width(const std::string& type) {
    std::string t = lower(type);
    if (t.rfind("p", 0) == 0 || t.find('*') != std::string::npos ||
        t == "ptr" || t == "handle" || t == "u64" || t == "uint64" ||
        t == "int64" || t == "size_t" || t == "ulonglong")
    {
        return 0;
    }
    if (t == "u8" || t == "int8" || t == "uint8" || t == "byte" || t == "char" || t == "bool")
        return 1;
    if (t == "u16" || t == "int16" || t == "uint16" || t == "wchar" || t == "short")
        return 2;
    if (t == "u32" || t == "int32" || t == "uint32" || t == "ulong" || t == "long" || t == "unsigned")
        return 4;
    return 0;
}

uint8_t parse_width(json_object* raw, const std::string& type, const std::string& what) {
    if (auto width = get_opt_u64(raw, "width")) {
        if (*width != 1 && *width != 2 && *width != 4 && *width != 8)
            throw CompileError(what + ": width must be 1, 2, 4, or 8 bytes");
        return static_cast<uint8_t>(*width);
    }
    return infer_arg_width(type);
}

AutoType::Kind parse_auto_kind(const std::string& kind, const std::string& what) {
    static const std::unordered_map<std::string, AutoType::Kind> kinds = {
        {"u8", AutoType::Kind::U8},
        {"u16", AutoType::Kind::U16},
        {"u32", AutoType::Kind::U32},
        {"u64", AutoType::Kind::U64},
        {"i8", AutoType::Kind::I8},
        {"i16", AutoType::Kind::I16},
        {"i32", AutoType::Kind::I32},
        {"i64", AutoType::Kind::I64},
        {"bool", AutoType::Kind::Bool},
        {"ptr", AutoType::Kind::Ptr},
        {"handle", AutoType::Kind::Handle},
        {"guid", AutoType::Kind::Guid},
        {"ascii", AutoType::Kind::Ascii},
        {"utf16", AutoType::Kind::Utf16},
        {"struct", AutoType::Kind::Struct},
        {"array", AutoType::Kind::Array},
    };
    auto it = kinds.find(kind);
    if (it == kinds.end())
        throw CompileError(what + ": unsupported auto kind '" + kind + "'");
    return it->second;
}

bool auto_kind_is_string(AutoType::Kind kind) {
    return kind == AutoType::Kind::Ascii || kind == AutoType::Kind::Utf16 ||
           kind == AutoType::Kind::Guid;
}

bool auto_kind_is_map(AutoType::Kind kind) {
    return kind == AutoType::Kind::Struct || kind == AutoType::Kind::Array;
}

std::string auto_output_type(const AutoType& type) {
    if (auto_kind_is_string(type.kind)) return "string";
    if (type.kind == AutoType::Kind::Array && type.elem &&
        type.elem->kind == AutoType::Kind::U8)
        return "string";
    if (auto_kind_is_map(type.kind)) return "map";
    return "u64";
}

std::shared_ptr<AutoType> parse_auto_type(json_object* raw,
                                          const std::string& what,
                                          const std::unordered_map<std::string, uint64_t>& layouts,
                                          const std::unordered_set<std::string>& saved_names,
                                          bool allow_ret,
                                          const ExprCompileOptions& options,
                                          int64_t& max_arg);

std::shared_ptr<AutoType> parse_auto_type(json_object* raw,
                                          const std::string& what,
                                          const std::unordered_map<std::string, uint64_t>& layouts,
                                          const std::unordered_set<std::string>& saved_names,
                                          bool allow_ret,
                                          const ExprCompileOptions& options,
                                          int64_t& max_arg) {
    if (!raw || json_object_get_type(raw) != json_type_object)
        throw CompileError(what + ": auto must be an object");

    auto out = std::make_shared<AutoType>();
    out->kind = parse_auto_kind(get_str(raw, "kind"), what);
    out->deref = get_bool(raw, "deref", false);

    if (auto v = get_opt_u64(raw, "size")) out->size = *v;
    if (auto v = get_opt_u64(raw, "count")) out->count = *v;

    if (auto v = get_opt_u64(raw, "max_depth")) {
        if (*v > 8) throw CompileError(what + ": max_depth must be <= 8");
        out->max_depth = static_cast<size_t>(*v);
    }
    if (auto v = get_opt_u64(raw, "max_elements")) {
        if (*v == 0 || *v > 65536)
            throw CompileError(what + ": max_elements must be between 1 and 65536");
        out->max_elements = static_cast<size_t>(*v);
    }
    if (auto v = get_opt_u64(raw, "max_bytes")) {
        if (*v == 0 || *v > (1u << 20))
            throw CompileError(what + ": max_bytes must be between 1 and 1048576");
        out->max_bytes = static_cast<size_t>(*v);
    }
    if (auto v = get_opt_u64(raw, "max_string")) {
        if (*v == 0 || *v > (1u << 20))
            throw CompileError(what + ": max_string must be between 1 and 1048576");
        out->max_string = static_cast<size_t>(*v);
    }

    if (auto ce = get_opt_str(raw, "count_expr")) {
        out->count_expr_src = *ce;
        out->count_expr = compile_expr(*ce, layouts, saved_names, allow_ret, options);
        note_expr(*out->count_expr, max_arg);
    }
    if (auto be = get_opt_str(raw, "bytes_expr")) {
        out->bytes_expr_src = *be;
        out->bytes_expr = compile_expr(*be, layouts, saved_names, allow_ret, options);
        note_expr(*out->bytes_expr, max_arg);
    }
    if (out->count_expr && out->bytes_expr)
        throw CompileError(what + ": use either count_expr or bytes_expr, not both");
    if (get(raw, "bytes")) throw CompileError(what + ": unsupported 'bytes' key; use bytes_expr");

    if (out->kind == AutoType::Kind::Array) {
        json_object* elem = get(raw, "elem");
        if (!elem) throw CompileError(what + ": array requires elem");
        out->elem = parse_auto_type(elem, what + ".elem", layouts, saved_names, allow_ret, options, max_arg);
        if (!out->count && !out->count_expr && !out->bytes_expr)
            throw CompileError(what + ": array requires count, count_expr, or bytes_expr");
    } else if (get(raw, "elem")) {
        throw CompileError(what + ": elem is only valid for array");
    }

    if (out->kind == AutoType::Kind::Struct) {
        json_object* fields = get(raw, "fields");
        if (!fields || json_object_get_type(fields) != json_type_array)
            throw CompileError(what + ": struct requires fields array");
        std::unordered_set<std::string> seen;
        for (size_t i = 0; i < json_object_array_length(fields); ++i) {
            json_object* fj = json_object_array_get_idx(fields, i);
            if (!fj || json_object_get_type(fj) != json_type_object)
                throw CompileError(what + ": struct field must be an object");
            AutoField field;
            field.name = get_str(fj, "name");
            if (field.name.empty() || !seen.insert(field.name).second)
                throw CompileError(what + ": missing or duplicate struct field name");
            field.offset = parse_u64(get(fj, "offset"), "struct field offset");
            field.optional = get_bool(fj, "optional", false);
            json_object* inline_auto = get(fj, "auto");
            json_object* ptr_to = get(fj, "ptr_to");
            if (!!inline_auto == !!ptr_to)
                throw CompileError(what + ": struct field '" + field.name +
                                   "' requires exactly one of auto or ptr_to");
            std::string fwhat = what + ".field." + field.name;
            if (ptr_to)
                field.ptr_to = parse_auto_type(ptr_to, fwhat, layouts, saved_names,
                                               allow_ret, options, max_arg);
            else
                field.type = parse_auto_type(inline_auto, fwhat, layouts, saved_names,
                                             allow_ret, options, max_arg);
            out->fields.push_back(std::move(field));
        }
    } else if (get(raw, "fields")) {
        throw CompileError(what + ": fields is only valid for struct");
    }

    return out;
}

std::vector<FieldSpec> parse_fields(json_object* arr,
                                    const std::unordered_map<std::string, uint64_t>& layouts,
                                    const std::unordered_set<std::string>& saved_names,
                                    bool allow_ret,
                                    bool allow_parent,
                                    const ExprCompileOptions& base_options,
                                    int64_t& max_arg) {
    std::vector<FieldSpec> out;
    if (!arr || json_object_get_type(arr) == json_type_null) return out;
    if (json_object_get_type(arr) != json_type_array) throw CompileError("fields must be an array");

    ExprCompileOptions options = base_options;
    options.allow_parent = allow_parent;

    size_t n = json_object_array_length(arr);
    for (size_t i = 0; i < n; ++i) {
        json_object* raw = json_object_array_get_idx(arr, i);
        if (!raw || json_object_get_type(raw) != json_type_object) {
            throw CompileError("field must be an object");
        }
        FieldSpec f;
        f.name = get_str(raw, "name");
        if (f.name.empty()) throw CompileError("field name must not be empty");
        std::optional<std::string> declared_type = get_opt_str(raw, "type");
        f.optional = get_bool(raw, "optional", false);

        if (json_object* auto_obj = get(raw, "auto")) {
            if (get(raw, "resolve"))
                throw CompileError("field '" + f.name + "' cannot combine auto and resolve");
            if (get(raw, "fields"))
                throw CompileError("field '" + f.name + "' cannot combine auto and nested fields");
            f.auto_type = *parse_auto_type(auto_obj, "field '" + f.name + "'", layouts,
                                           saved_names, allow_ret, options, max_arg);
            if (declared_type) {
                f.type = *declared_type;
                if (!allowed_types().count(f.type))
                    throw CompileError("unsupported field type '" + f.type + "'");
                const std::string expected = auto_output_type(*f.auto_type);
                if (expected == "string" && f.type != "string")
                    throw CompileError("auto field '" + f.name + "' returns a string; type must be string");
                if (expected == "map" && f.type != "map")
                    throw CompileError("auto field '" + f.name + "' returns a map; type must be map");
                if (expected == "u64" && (f.type == "string" || f.type == "map"))
                    throw CompileError("auto field '" + f.name + "' returns a numeric value");
            } else {
                f.type = auto_output_type(*f.auto_type);
            }
            f.expr = get_str(raw, "expr");
            f.program = compile_expr(f.expr, layouts, saved_names, allow_ret, options);
            note_expr(f.program, max_arg);
        } else {
            f.type = declared_type.value_or("u64");
            if (!allowed_types().count(f.type)) throw CompileError("unsupported field type '" + f.type + "'");
            if (auto resolve = get_opt_str(raw, "resolve")) {
                if (resolve->empty()) throw CompileError("field resolver must not be empty");
                auto rit = allowed_resolvers().find(*resolve);
                if (rit == allowed_resolvers().end())
                    throw CompileError("unsupported field resolver '" + *resolve + "'");
                if ((f.type == "string") != rit->second)
                    throw CompileError("field type '" + f.type + "' is incompatible with resolver '" + *resolve + "'");
                if (f.type == "map")
                    throw CompileError("map field cannot use a resolver");
                f.resolve = *resolve;
            }
            if (f.type == "map") {
                json_object* children = get(raw, "fields");
                if (!children || json_object_get_type(children) != json_type_array)
                    throw CompileError("map field '" + f.name + "' requires a fields array");
                f.expr = get_opt_str(raw, "expr").value_or("0");
                f.program = compile_expr(f.expr, layouts, saved_names, allow_ret, options);
                note_expr(f.program, max_arg);
                f.fields = parse_fields(children, layouts, saved_names, allow_ret, true, base_options, max_arg);
            } else {
                if (get(raw, "fields"))
                    throw CompileError("non-map field '" + f.name + "' cannot have nested fields");
                f.expr = get_str(raw, "expr");
                if (f.type == "string" && f.resolve.empty())
                    throw CompileError("string field '" + f.name + "' requires a string resolver");
                if (f.type != "string" && !f.resolve.empty() && allowed_resolvers().at(f.resolve))
                    throw CompileError("field type '" + f.type + "' is incompatible with resolver '" + f.resolve + "'");
                f.program = compile_expr(f.expr, layouts, saved_names, allow_ret, options);
                note_expr(f.program, max_arg);
            }
        }
        if (auto replaces = get_opt_str(raw, "replaces")) {
            if (replaces->empty()) throw CompileError("field replaces must not be empty");
            f.replaces = *replaces;
        }
        if (auto when = get_opt_str(raw, "when")) {
            f.when_expr = *when;
            f.when = compile_expr(*when, layouts, saved_names, allow_ret, options);
            note_expr(*f.when, max_arg);
        }
        out.push_back(std::move(f));
    }
    return out;
}

} // namespace

HookProgram compile_program_from_json(const std::string& json_text) {
    json_tokener* tok = json_tokener_new();
    if (!tok) throw CompileError("json_tokener_new failed");
    json_object* root = json_tokener_parse_ex(tok, json_text.c_str(), static_cast<int>(json_text.size()));
    json_tokener_free(tok);
    JsonGuard guard{root};
    if (!root || json_object_get_type(root) != json_type_object) {
        throw CompileError("config root must be an object");
    }
    json_object* ver = get(root, "version");
    if (!ver || json_object_get_int(ver) != 2) throw CompileError("config version must be 2");

    HookProgram program;
    program.profile = get_opt_str(root, "profile").value_or("default");

    if (json_object* layouts = get(root, "layouts")) {
        if (json_object_get_type(layouts) != json_type_object) throw CompileError("layouts must be an object");
        json_object_object_foreach(layouts, key, val) {
            program.layouts[key] = parse_u64(val, "layout value");
        }
    }

    if (json_object* mods = get(root, "modules")) {
        if (json_object_get_type(mods) != json_type_object) throw CompileError("modules must be an object");
        json_object_object_foreach(mods, mkey, mval) {
            if (json_object_get_type(mval) != json_type_object) throw CompileError("module must be an object");
            ModuleSpec mod;
            json_object* syms = get(mval, "symbols");
            if (syms && json_object_get_type(syms) == json_type_object) {
                json_object_object_foreach(syms, skey, sval) {
                    mod.symbols[skey] = parse_u64(sval, "symbol rva");
                }
            }
            program.modules[lower(mkey)] = std::move(mod);
        }
    }

    if (json_object* syscalls = get(root, "syscalls")) {
        if (json_object_get_type(syscalls) != json_type_object) throw CompileError("syscalls must be an object");
        json_object_object_foreach(syscalls, key, val) {
            SyscallSpec spec;
            if (val && json_object_get_type(val) == json_type_object) {
                spec.argc = get_opt_u64(val, "argc").value_or(0);
                if (json_object* args = get(val, "args")) {
                    if (json_object_get_type(args) != json_type_array)
                        throw CompileError("syscall '" + std::string(key) + "' args must be an array");
                    for (size_t i = 0; i < json_object_array_length(args); ++i) {
                        json_object* arg = json_object_array_get_idx(args, i);
                        if (!arg || json_object_get_type(arg) != json_type_object)
                            throw CompileError("syscall '" + std::string(key) + "' arg must be an object");
                        ArgSpec as;
                        as.name = get_str(arg, "name");
                        if (as.name.empty()) throw CompileError("syscall arg name must not be empty");
                        as.type = get_opt_str(arg, "type").value_or("");
                        as.dir = lower(get_opt_str(arg, "dir").value_or("in"));
                        if (as.dir != "in" && as.dir != "out" && as.dir != "inout")
                            throw CompileError("syscall arg dir must be in, out, or inout");
                        as.width = parse_width(arg, as.type, "syscall '" + std::string(key) + "' arg '" + as.name + "'");
                        spec.args.push_back(std::move(as));
                    }
                }
            } else if (val && json_object_get_type(val) != json_type_null) {
                spec.argc = parse_u64(val, "syscall argc");
            }
            if (spec.argc < spec.args.size()) spec.argc = spec.args.size();
            program.syscall_argc[key] = spec.argc;
            program.syscalls[key] = std::move(spec);
        }
    }

    json_object* hooks = get(root, "hooks");
    if (!hooks || json_object_get_type(hooks) != json_type_array) throw CompileError("hooks must be an array");
    size_t nhooks = json_object_array_length(hooks);
    for (size_t hi = 0; hi < nhooks; ++hi) {
        json_object* raw = json_object_array_get_idx(hooks, hi);
        if (!raw || json_object_get_type(raw) != json_type_object) throw CompileError("hook must be an object");
        HookSpec hook;
        hook.id = get_str(raw, "id");
        if (hook.id.empty() || program.by_id.count(hook.id)) {
            throw CompileError("missing or duplicate hook id '" + hook.id + "'");
        }
        std::string kind = get_str(raw, "kind");
        hook.emit = get_str(raw, "emit");
        hook.auto_args = get_bool(raw, "auto_args", false);
        if (hook.auto_args && kind != "syscall")
            throw CompileError(hook.id + ": auto_args is only valid on syscall hooks");
        if (json_object* proc = get(raw, "process")) {
            if (auto img = get_opt_str(proc, "image")) hook.process_image = lower(*img);
        }

        int64_t max_arg = -1;
        std::optional<uint64_t> explicit_argc = get_opt_u64(raw, "argc");

        if (kind == "usermode") {
            hook.kind = HookKind::Usermode;
            hook.image = lower(get_str(raw, "image"));
            if (auto prof = get_opt_str(raw, "profile"); prof && *prof != program.profile) {
                throw CompileError(hook.id + ": profile mismatch");
            }
            if (auto exp = get_opt_str(raw, "export")) {
                if (exp->empty()) throw CompileError(hook.id + ": export must not be empty");
                if (hook.image->empty()) throw CompileError(hook.id + ": image must not be empty");
                if (get(raw, "symbol") || get(raw, "rva"))
                    throw CompileError(hook.id + ": export cannot be combined with symbol or rva");
                hook.export_name = *exp;
                hook.target_label = *hook.image + "!" + *exp;
            } else {
                auto mit = program.modules.find(*hook.image);
                if (mit == program.modules.end()) {
                    throw CompileError(hook.id + ": module '" + *hook.image + "' not in profile");
                }
                hook.symbol = get_opt_str(raw, "symbol");
                if (json_object* rv = get(raw, "rva")) hook.rva = parse_u64(rv, "rva");
                if (hook.symbol) {
                    auto sit = mit->second.symbols.find(*hook.symbol);
                    if (sit == mit->second.symbols.end()) {
                        throw CompileError(hook.id + ": symbol '" + *hook.symbol + "' not in module");
                    }
                    if (hook.rva && *hook.rva != sit->second) {
                        throw CompileError(hook.id + ": rva conflicts with symbol");
                    }
                    hook.rva = sit->second;
                }
                if (!hook.rva) throw CompileError(hook.id + ": usermode hook needs export, symbol, or rva");
                std::ostringstream label;
                label << *hook.image << "!" << hook.symbol.value_or("rva") << "@0x" << std::hex << *hook.rva;
                hook.target_label = label.str();
            }
        } else if (kind == "syscall") {
            hook.kind = HookKind::Syscall;
            std::string sc = get_str(raw, "syscall");
            if (!program.syscall_argc.count(sc) && !hook.auto_args)
                throw CompileError(hook.id + ": unknown syscall '" + sc + "'");
            hook.syscall = sc;
            hook.target_label = "syscall:" + sc;
        } else {
            throw CompileError(hook.id + ": kind must be usermode or syscall");
        }

        if (json_object* retro = get(raw, "retroactive")) {
            if (json_object_get_type(retro) != json_type_object)
                throw CompileError(hook.id + ": retroactive must be an object");
            hook.retroactive.enabled = get_bool(retro, "enabled", true);
            if (hook.retroactive.enabled) {
                if (hook.kind != HookKind::Usermode)
                    throw CompileError(hook.id + ": retroactive hooks must be usermode hooks");
                if (hook.export_name)
                    throw CompileError(hook.id + ": retroactive hooks require symbol or rva");
                hook.retroactive.filter = parse_retroactive_filter(get(retro, "filter"), hook.id);
            }
        }

        std::unordered_map<std::string, uint64_t> arg_names;
        std::unordered_map<uint64_t, uint8_t> arg_widths;
        ExprCompileOptions expr_opts;
        if (hook.kind == HookKind::Syscall)
        {
            auto sit = program.syscalls.find(*hook.syscall);
            if (sit != program.syscalls.end())
            {
                for (size_t i = 0; i < sit->second.args.size(); ++i)
                {
                    arg_names[sit->second.args[i].name] = i;
                    if (sit->second.args[i].width)
                        arg_widths[i] = sit->second.args[i].width;
                }
            }
        }
        expr_opts.arg_names = &arg_names;
        expr_opts.arg_widths = &arg_widths;

        std::unordered_set<std::string> saved_names;
        if (json_object* saves = get(raw, "save")) {
            if (json_object_get_type(saves) != json_type_object) throw CompileError(hook.id + ": save must be an object");
            json_object_object_foreach(saves, key, val) {
                if (json_object_get_type(val) != json_type_string) {
                    throw CompileError(hook.id + ": save expression must be a string");
                }
                auto expr = compile_expr(json_object_get_string(val), program.layouts, {}, false, expr_opts);
                note_expr(expr, max_arg);
                hook.save.emplace(key, std::move(expr));
                saved_names.insert(key);
            }
        }

        json_object* raw_fields = get(raw, "fields");
        json_object* on_return = get(raw, "on_return");
        if (raw_fields && on_return) {
            throw CompileError(hook.id + ": use either fields or on_return.fields, not both");
        }
        std::set<std::string> phases;
        bool has_phases = false;
        if (json_object* ph = get(raw, "phases")) {
            if (json_object_get_type(ph) != json_type_array) throw CompileError(hook.id + ": phases must be an array");
            for (size_t i = 0; i < json_object_array_length(ph); ++i) {
                phases.insert(json_object_get_string(json_object_array_get_idx(ph, i)));
            }
            has_phases = true;
        } else if (on_return) {
            phases = {"entry", "return"};
        } else if (hook.auto_args) {
            phases = {"entry", "return"};
        } else {
            phases = {"entry"};
        }
        if (on_return && (!phases.count("entry") || !phases.count("return"))) {
            throw CompileError(hook.id + ": on_return requires entry and return phases");
        }
        if (!has_phases && phases.empty()) phases = {"entry"};
        for (const auto& phase : phases) {
            if (phase != "entry" && phase != "return")
                throw CompileError(hook.id + ": unknown phase '" + phase + "'");
        }
        hook.entry_phase = phases.count("entry") != 0;
        hook.has_return = phases.count("return") != 0;
        if (!hook.entry_phase && !hook.has_return) {
            throw CompileError(hook.id + ": at least one phase is required");
        }
        if (hook.has_return && !on_return && !hook.auto_args) {
            throw CompileError(hook.id + ": return phase requires on_return");
        }
        if (raw_fields && hook.has_return && !hook.auto_args) {
            throw CompileError(hook.id + ": fields are not allowed on hooks with a return phase");
        }
        if (raw_fields && !hook.entry_phase) {
            throw CompileError(hook.id + ": fields require the entry phase");
        }

        if (auto when = get_opt_str(raw, "when")) {
            hook.entry_when = compile_expr(*when, program.layouts, saved_names, false, expr_opts);
            note_expr(*hook.entry_when, max_arg);
        }
        hook.entry_fields = parse_fields(raw_fields, program.layouts, saved_names, false, false, expr_opts, max_arg);
        if (on_return) {
            if (json_object_get_type(on_return) != json_type_object) throw CompileError(hook.id + ": on_return must be an object");
            if (auto when = get_opt_str(on_return, "when")) {
                hook.return_when = compile_expr(*when, program.layouts, saved_names, true, expr_opts);
                note_expr(*hook.return_when, max_arg);
            }
            hook.return_fields = parse_fields(get(on_return, "fields"), program.layouts, saved_names, true, false, expr_opts, max_arg);
        }

        size_t computed_argc = max_arg >= 0 ? static_cast<size_t>(max_arg + 1) : 0;
        if (explicit_argc && *explicit_argc > computed_argc) computed_argc = static_cast<size_t>(*explicit_argc);
        if (hook.kind == HookKind::Syscall) {
            auto ait = program.syscall_argc.find(*hook.syscall);
            if (ait != program.syscall_argc.end() && ait->second > computed_argc) {
                computed_argc = static_cast<size_t>(ait->second);
            }
        }
        hook.argc = computed_argc;

        program.by_id[hook.id] = program.hooks.size();
        program.hooks.push_back(std::move(hook));
    }
    return program;
}

HookProgram compile_config(const std::string& path) {
    std::ifstream f(path);
    if (!f) throw CompileError("cannot open config: " + path);
    std::ostringstream ss;
    ss << f.rdbuf();
    return compile_program_from_json(ss.str());
}

} // namespace hookdsl
