#include "hookdsl.hpp"

#include <algorithm>
#include <cctype>
#include <exception>

namespace hookdsl {
namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

EvalContext make_eval_context(const HookContext& ctx) {
    EvalContext ectx;
    ectx.pid = ctx.pid;
    ectx.tid = ctx.tid;
    ectx.args = ctx.args;
    ectx.ret = ctx.ret;
    ectx.teb = ctx.teb;
    ectx.address_space = ctx.address_space;
    ectx.memory = ctx.memory;
    ectx.ptr_size = ctx.ptr_size;
    return ectx;
}

void accumulate_expr_requirements(const CompiledExpr& expr, HookRequirements& req) {
    if (expr.max_arg >= 0)
        req.argc = std::max(req.argc, static_cast<size_t>(expr.max_arg + 1));
    req.uses_teb = req.uses_teb || expr.uses_teb;
}

void accumulate_auto_requirements(const AutoType& type, HookRequirements& req) {
    if (type.count_expr) accumulate_expr_requirements(*type.count_expr, req);
    if (type.bytes_expr) accumulate_expr_requirements(*type.bytes_expr, req);
    if (type.elem) accumulate_auto_requirements(*type.elem, req);
    for (const auto& field : type.fields) {
        if (field.type) accumulate_auto_requirements(*field.type, req);
        if (field.ptr_to) accumulate_auto_requirements(*field.ptr_to, req);
    }
}

void accumulate_fields_requirements(const std::vector<FieldSpec>& fields, HookRequirements& req) {
    for (const auto& field : fields) {
        accumulate_expr_requirements(field.program, req);
        if (field.auto_type) accumulate_auto_requirements(*field.auto_type, req);
        if (field.when)
            accumulate_expr_requirements(*field.when, req);
        accumulate_fields_requirements(field.fields, req);
    }
}

void accumulate_hook_requirements(const HookSpec& hook, HookRequirements& req) {
    req.argc = std::max(req.argc, hook.argc);
    req.auto_args = req.auto_args || hook.auto_args;
    for (const auto& entry : hook.save)
        accumulate_expr_requirements(entry.second, req);
    if (hook.entry_when)
        accumulate_expr_requirements(*hook.entry_when, req);
    accumulate_fields_requirements(hook.entry_fields, req);
    if (hook.return_when)
        accumulate_expr_requirements(*hook.return_when, req);
    accumulate_fields_requirements(hook.return_fields, req);
}

} // namespace

FieldValue FieldValue::make_uint(uint64_t value, bool hex) {
    FieldValue out;
    out.kind = Kind::UInt;
    out.u64 = value;
    out.hex = hex;
    return out;
}

FieldValue FieldValue::make_string(std::string value) {
    FieldValue out;
    out.kind = Kind::String;
    out.str = std::move(value);
    return out;
}

FieldValue FieldValue::make_map(std::shared_ptr<FieldMap> value) {
    FieldValue out;
    out.kind = Kind::Map;
    out.map = std::move(value);
    return out;
}

HookRuntime::HookRuntime(const HookProgram& program) : program_(&program) {
    for (const auto& hook : program_->hooks) {
        if (hook.kind == HookKind::Syscall) {
            by_syscall_[*hook.syscall].push_back(&hook);
        } else if (hook.export_name) {
            by_export_[lower(*hook.export_name)].push_back(&hook);
        } else {
            by_usermode_[{*hook.image, *hook.rva}].push_back(&hook);
        }
    }
}

std::optional<uint64_t> HookRuntime::resolve_usermode_symbol(const std::string& image,
                                                             const std::string& symbol) const {
    auto mit = program_->modules.find(lower(image));
    if (mit == program_->modules.end()) return std::nullopt;
    auto sit = mit->second.symbols.find(symbol);
    if (sit == mit->second.symbols.end()) return std::nullopt;
    return sit->second;
}

bool HookRuntime::has_syscall(const std::string& syscall) const {
    return by_syscall_.find(syscall) != by_syscall_.end();
}

std::optional<HookRequirements> HookRuntime::syscall_requirements(
    const std::string& syscall, const std::string& process_image) const {
    auto it = by_syscall_.find(syscall);
    if (it == by_syscall_.end()) return std::nullopt;
    return requirements_for_hooks(it->second, process_image);
}

std::optional<HookRequirements> HookRuntime::usermode_requirements(
    const std::string& image, uint64_t rva, const std::string& process_image) const {
    auto it = by_usermode_.find({lower(image), rva});
    if (it == by_usermode_.end()) return std::nullopt;
    return requirements_for_hooks(it->second, process_image);
}

std::optional<HookRequirements> HookRuntime::usermode_requirements_symbol(
    const std::string& symbol, const std::string& process_image) const {
    auto it = by_export_.find(lower(symbol));
    if (it == by_export_.end()) return std::nullopt;
    return requirements_for_hooks(it->second, process_image);
}

std::optional<HookRequirements> HookRuntime::requirements_for_hooks(
    const std::vector<const HookSpec*>& hooks, const std::string& process_image) const {
    bool found = false;
    HookRequirements req;
    const std::string image = lower(process_image);
    for (const HookSpec* hook : hooks) {
        if (hook->process_image && image != *hook->process_image) continue;
        found = true;
        accumulate_hook_requirements(*hook, req);
    }
    if (!found) return std::nullopt;
    return req;
}

std::vector<PendingInvocation> HookRuntime::invoke_syscall(const std::string& syscall,
                                                           const HookContext& ctx) {
    auto it = by_syscall_.find(syscall);
    if (it == by_syscall_.end()) return {};
    return invoke_hooks(it->second, ctx);
}

std::vector<PendingInvocation> HookRuntime::invoke_usermode(const std::string& image,
                                                            uint64_t rva,
                                                            const HookContext& ctx) {
    auto it = by_usermode_.find({lower(image), rva});
    if (it == by_usermode_.end()) return {};
    return invoke_hooks(it->second, ctx);
}

std::vector<PendingInvocation> HookRuntime::invoke_usermode_symbol(const std::string& image,
                                                                   const std::string& symbol,
                                                                   const HookContext& ctx) {
    auto rva = resolve_usermode_symbol(image, symbol);
    if (!rva) return {};
    return invoke_usermode(image, *rva, ctx);
}

std::vector<PendingInvocation> HookRuntime::invoke_usermode_export(
    const std::string& symbol, const HookContext& ctx) {
    auto it = by_export_.find(lower(symbol));
    if (it == by_export_.end()) return {};
    return invoke_hooks(it->second, ctx);
}

std::vector<PendingInvocation> HookRuntime::invoke_hooks(const std::vector<const HookSpec*>& hooks,
                                                         const HookContext& ctx) {
    std::vector<PendingInvocation> pending;
    for (const HookSpec* hook : hooks) {
        if (hook->process_image && lower(ctx.process_image) != *hook->process_image) continue;
        try {
            auto p = run_entry(*hook, ctx);
            if (p) pending.push_back(std::move(*p));
        } catch (const std::exception& e) {
            add_error(*hook, ctx.pid, ctx.tid, "", std::string("runtime exception: ") + e.what());
        }
    }
    return pending;
}

std::optional<PendingInvocation> HookRuntime::run_entry(const HookSpec& hook,
                                                        const HookContext& ctx) {
    EvalContext ectx = make_eval_context(ctx);
    ectx.ret = std::nullopt;

    std::unordered_map<std::string, uint64_t> saved;
    for (const auto& [name, expr] : hook.save) {
        EvalResult r = expr.run(ectx);
        if (!r.ok()) {
            add_error(hook, ctx.pid, ctx.tid, "save:" + name, r);
            return std::nullopt;
        }
        saved[name] = r.value;
    }
    ectx.saved = saved;

    if (hook.entry_when) {
        EvalResult r = hook.entry_when->run(ectx);
        if (!r.ok()) {
            add_error(hook, ctx.pid, ctx.tid, "when", r);
            return std::nullopt;
        }
        if (r.value == 0) return std::nullopt;
    }

    const bool emit_entry = hook.entry_phase && !hook.has_return;

    FieldMap entry_fields;
    FieldMap entry_replacements;
    if (emit_entry && hook.auto_args) {
        if (!ctx.auto_syscall_args) {
            add_error(hook, ctx.pid, ctx.tid, "auto_args", "auto syscall argument parser unavailable");
            return std::nullopt;
        }
        auto auto_fields = ctx.auto_syscall_args(false);
        if (!auto_fields) {
            add_error(hook, ctx.pid, ctx.tid, "auto_args", "auto syscall argument parser failed");
            return std::nullopt;
        }
        entry_fields = std::move(*auto_fields);
    }
    if (emit_entry && !hook.entry_fields.empty()) {
        if (!eval_fields(hook.entry_fields, ectx, hook, ctx, entry_fields, &entry_replacements))
            return std::nullopt;
    }

    if (emit_entry)
    {
        emit_event(hook, ctx.pid, ctx.tid, ctx.process_image, "entry",
                   entry_fields, entry_replacements);
    }

    if (hook.has_return) {
        PendingInvocation p;
        p.hook = &hook;
        p.saved = std::move(saved);
        p.args = ctx.args;
        p.server_pid = ctx.pid;
        p.server_tid = ctx.tid;
        p.process_image = ctx.process_image;
        return p;
    }

    return std::nullopt;
}

std::optional<Event> HookRuntime::complete_return(const PendingInvocation& pending,
                                                   const HookContext& ctx) {
    if (!pending.hook) return std::nullopt;
    const HookSpec& hook = *pending.hook;

    EvalContext ectx;
    ectx.pid = pending.server_pid;
    ectx.tid = pending.server_tid;
    ectx.args = pending.args;
    ectx.saved = pending.saved;
    ectx.ret = ctx.ret;
    ectx.teb = ctx.teb;
    ectx.address_space = ctx.address_space;
    if (ectx.address_space.pid == 0) ectx.address_space.pid = pending.server_pid;
    ectx.memory = ctx.memory;
    ectx.ptr_size = ctx.ptr_size;

    HookContext err_ctx = ctx;
    err_ctx.pid = pending.server_pid;
    err_ctx.tid = pending.server_tid;
    err_ctx.process_image = pending.process_image;

    if (hook.return_when) {
        EvalResult r = hook.return_when->run(ectx);
        if (!r.ok()) {
            add_error(hook, pending.server_pid, pending.server_tid, "on_return.when", r);
            return std::nullopt;
        }
        if (r.value == 0) return std::nullopt;
    }

    FieldMap fields;
    FieldMap replacements;
    if (hook.auto_args) {
        if (!ctx.auto_syscall_args) {
            add_error(hook, pending.server_pid, pending.server_tid, "auto_args",
                      "auto syscall argument parser unavailable");
            return std::nullopt;
        }
        auto auto_fields = ctx.auto_syscall_args(true);
        if (!auto_fields) {
            add_error(hook, pending.server_pid, pending.server_tid, "auto_args",
                      "auto syscall argument parser failed");
            return std::nullopt;
        }
        fields = std::move(*auto_fields);
    }
    if (!eval_fields(hook.return_fields, ectx, hook, err_ctx, fields, &replacements)) return std::nullopt;
    return emit_event(hook, pending.server_pid, pending.server_tid,
                      pending.process_image, "return", fields, replacements);
}

bool HookRuntime::eval_fields(const std::vector<FieldSpec>& fields,
                              const EvalContext& ctx,
                              const HookSpec& hook,
                              const HookContext& hook_ctx,
                              FieldMap& out,
                              FieldMap* replacements) {
    for (const auto& f : fields) {
        if (f.when) {
            EvalResult wr = f.when->run(ctx);
            if (!wr.ok()) {
                if (f.optional) continue;
                add_error(hook, hook_ctx.pid, hook_ctx.tid, f.name + ".when", wr);
                return false;
            }
            if (wr.value == 0) continue;
        }

        EvalResult r = f.program.run(ctx);
        if (!r.ok()) {
            if (f.optional) continue;
            add_error(hook, hook_ctx.pid, hook_ctx.tid, f.name, r);
            return false;
        }

        FieldValue value;
        if (f.auto_type) {
            AutoEvalError aerr;
            if (!eval_auto_field(*f.auto_type, ctx, r.value, value, aerr)) {
                if (f.optional) continue;
                EvalResult er;
                er.status = aerr.status;
                er.error = aerr.error;
                er.read_status = aerr.read_status;
                er.address = aerr.address;
                add_error(hook, hook_ctx.pid, hook_ctx.tid, f.name, er);
                return false;
            }
            if ((f.type == "string" && !value.is_string()) ||
                (f.type == "map" && !value.is_map()) ||
                (f.type != "string" && f.type != "map" && !value.is_uint()))
            {
                if (f.optional) continue;
                add_error(hook, hook_ctx.pid, hook_ctx.tid, f.name,
                          "auto field parser returned an unexpected value kind");
                return false;
            }
        } else if (f.type == "map") {
            auto child = std::make_shared<FieldMap>();
            EvalContext child_ctx = ctx;
            child_ctx.parent = r.value;
            if (!eval_fields(f.fields, child_ctx, hook, hook_ctx, *child, replacements))
                return false;
            if (f.optional && child->empty()) continue;
            value = FieldValue::make_map(std::move(child));
        } else if (!f.resolve.empty()) {
            FieldValue resolved;
            if (!hook_ctx.field_resolver || !hook_ctx.field_resolver(f.resolve, r.value, resolved)) {
                if (f.optional) continue;
                EvalResult er;
                er.status = EvalStatus::ResolveFailed;
                er.error = "field resolver '" + f.resolve + "' failed";
                add_error(hook, hook_ctx.pid, hook_ctx.tid, f.name, er);
                return false;
            }
            if (f.type == "string" && !resolved.is_string()) {
                if (f.optional) continue;
                add_error(hook, hook_ctx.pid, hook_ctx.tid, f.name,
                          "resolver '" + f.resolve + "' did not return a string");
                return false;
            }
            if (f.type != "string" && !resolved.is_uint()) {
                if (f.optional) continue;
                add_error(hook, hook_ctx.pid, hook_ctx.tid, f.name,
                          "resolver '" + f.resolve + "' did not return a numeric value");
                return false;
            }
            value = std::move(resolved);
        } else {
            if (f.type == "string") {
                if (f.optional) continue;
                add_error(hook, hook_ctx.pid, hook_ctx.tid, f.name,
                          "string field requires a string resolver");
                return false;
            }
            const bool hex = f.type == "ptr" || f.type == "handle";
            value = FieldValue::make_uint(r.value, hex);
        }

        out[f.name] = value;
        if (f.replaces && replacements)
            (*replacements)[*f.replaces] = value;
    }
    return true;
}

Event HookRuntime::emit_event(const HookSpec& hook, uint32_t pid, uint32_t tid,
                              const std::string& process, const std::string& phase,
                              const FieldMap& fields, const FieldMap& replacements) {
    Event ev;
    ev.event = hook.emit;
    ev.hook = hook.id;
    ev.pid = pid;
    ev.tid = tid;
    ev.process = process;
    ev.phase = phase;
    ev.fields = fields;
    ev.arg_replacements = replacements;
    events.push_back(ev);
    return ev;
}

void HookRuntime::add_error(const HookSpec& hook, uint32_t pid, uint32_t tid,
                            const std::string& field, const EvalResult& result) {
    RuntimeError err;
    err.hook = hook.id;
    err.pid = pid;
    err.tid = tid;
    err.field = field;
    err.status = result.status;
    err.error = result.error;
    err.read_status = result.read_status;
    err.address = result.address;
    errors.push_back(std::move(err));
}

void HookRuntime::add_error(const HookSpec& hook, uint32_t pid, uint32_t tid,
                            const std::string& field, const std::string& msg) {
    RuntimeError err;
    err.hook = hook.id;
    err.pid = pid;
    err.tid = tid;
    err.field = field;
    err.status = EvalStatus::InvalidExpression;
    err.error = msg;
    errors.push_back(std::move(err));
}

std::vector<Event> HookRuntime::take_events() {
    std::vector<Event> out;
    out.swap(events);
    return out;
}

std::vector<RuntimeError> HookRuntime::take_errors() {
    std::vector<RuntimeError> out;
    out.swap(errors);
    return out;
}

} // namespace hookdsl
