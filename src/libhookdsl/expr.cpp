#include "hookdsl.hpp"

#include <cctype>
#include <memory>
#include <sstream>
#include <utility>

namespace hookdsl {
namespace {

const char* read_status_name_impl(ReadStatus status) {
    switch (status) {
        case ReadStatus::Ok: return "ok";
        case ReadStatus::Unmapped: return "unmapped";
        case ReadStatus::InvalidAddress: return "invalid_address";
        case ReadStatus::ShortRead: return "short_read";
        case ReadStatus::IoError: return "io_error";
    }
    return "unknown";
}

struct Token {
    enum Kind { Num, Id, Op, End } kind;
    std::string text;
    uint64_t num = 0;
};

std::vector<Token> tokenize(const std::string& s) {
    std::vector<Token> out;
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (std::isspace(c)) {
            ++i;
            continue;
        }
        static const char* two_ops[] = {"==", "!=", "<=", ">="};
        bool matched = false;
        for (const char* op : two_ops) {
            if (i + 1 < s.size() && s.compare(i, 2, op) == 0) {
                out.push_back({Token::Op, op, 0});
                i += 2;
                matched = true;
                break;
            }
        }
        if (matched) continue;
        if (s[i] == '+' || s[i] == '-' || s[i] == '*' || s[i] == '&' ||
            s[i] == '|' || s[i] == '<' || s[i] == '>' || s[i] == '~' ||
            s[i] == '(' || s[i] == ')' || s[i] == ',') {
            out.push_back({Token::Op, std::string(1, s[i]), 0});
            ++i;
            continue;
        }
        if (std::isdigit(c)) {
            size_t j = i;
            uint64_t value = 0;
            if (j + 1 < s.size() && s[j] == '0' && (s[j + 1] == 'x' || s[j + 1] == 'X')) {
                j += 2;
                size_t start = j;
                while (j < s.size() && std::isxdigit(static_cast<unsigned char>(s[j]))) {
                    char h = s[j++];
                    value = value * 16 + (h <= '9' ? h - '0' : (std::tolower(h) - 'a' + 10));
                }
                if (j == start) throw CompileError("bad hex number in '" + s + "'");
            } else {
                while (j < s.size() && std::isdigit(static_cast<unsigned char>(s[j]))) {
                    value = value * 10 + (s[j++] - '0');
                }
            }
            out.push_back({Token::Num, s.substr(i, j - i), value});
            i = j;
            continue;
        }
        if (std::isalpha(c) || s[i] == '_') {
            size_t j = i + 1;
            while (j < s.size()) {
                unsigned char d = static_cast<unsigned char>(s[j]);
                if (!(std::isalnum(d) || s[j] == '_' || s[j] == '.')) break;
                ++j;
            }
            std::string word = s.substr(i, j - i);
            if (word == "and" || word == "or") {
                out.push_back({Token::Op, word, 0});
            } else {
                out.push_back({Token::Id, word, 0});
            }
            i = j;
            continue;
        }
        throw CompileError(std::string("unexpected character '") + s[i] + "' in '" + s + "'");
    }
    out.push_back({Token::End, "", 0});
    return out;
}

struct Ast {
    enum Kind { Num, Id, Call, Bin } kind;
    uint64_t num = 0;
    std::string name;
    std::unique_ptr<Ast> left;
    std::unique_ptr<Ast> right;
    std::vector<std::unique_ptr<Ast>> args;
};

class Parser {
public:
    Parser(std::vector<Token> tokens, std::string source)
        : toks_(std::move(tokens)), source_(std::move(source)) {}

    std::unique_ptr<Ast> parse() {
        auto node = parse_or();
        if (peek().kind != Token::End) {
            throw CompileError("unexpected trailing token in '" + source_ + "'");
        }
        return node;
    }

private:
    std::vector<Token> toks_;
    std::string source_;
    size_t pos_ = 0;

    const Token& peek() const { return toks_[pos_]; }
    const Token& take() { return toks_[pos_++]; }
    bool is_op(const char* v) const {
        return peek().kind == Token::Op && peek().text == v;
    }
    void expect_op(const char* v) {
        if (!is_op(v)) throw CompileError(std::string("expected '") + v + "' in '" + source_ + "'");
        take();
    }
    std::unique_ptr<Ast> make_bin(const std::string& op, std::unique_ptr<Ast> a, std::unique_ptr<Ast> b) {
        auto n = std::make_unique<Ast>();
        n->kind = Ast::Bin;
        n->name = op;
        n->left = std::move(a);
        n->right = std::move(b);
        return n;
    }

    std::unique_ptr<Ast> parse_or() {
        auto node = parse_and();
        while (is_op("or")) {
            take();
            node = make_bin("or", std::move(node), parse_and());
        }
        return node;
    }
    std::unique_ptr<Ast> parse_and() {
        auto node = parse_cmp();
        while (is_op("and")) {
            take();
            node = make_bin("and", std::move(node), parse_cmp());
        }
        return node;
    }
    std::unique_ptr<Ast> parse_cmp() {
        auto node = parse_bitor();
        while (is_op("==") || is_op("!=") || is_op("<") || is_op("<=") || is_op(">") || is_op(">=")) {
            std::string op = take().text;
            node = make_bin(op, std::move(node), parse_bitor());
        }
        return node;
    }
    std::unique_ptr<Ast> parse_bitor() {
        auto node = parse_bitand();
        while (is_op("|")) {
            take();
            node = make_bin("|", std::move(node), parse_bitand());
        }
        return node;
    }
    std::unique_ptr<Ast> parse_bitand() {
        auto node = parse_add();
        while (is_op("&")) {
            take();
            node = make_bin("&", std::move(node), parse_add());
        }
        return node;
    }
    std::unique_ptr<Ast> parse_add() {
        auto node = parse_mul();
        while (is_op("+") || is_op("-")) {
            std::string op = take().text;
            node = make_bin(op, std::move(node), parse_mul());
        }
        return node;
    }
    std::unique_ptr<Ast> parse_mul() {
        auto node = parse_primary();
        while (is_op("*")) {
            std::string op = take().text;
            node = make_bin(op, std::move(node), parse_primary());
        }
        return node;
    }
    std::unique_ptr<Ast> parse_primary() {
        const Token tok = take();
        if (tok.kind == Token::Num) {
            auto n = std::make_unique<Ast>();
            n->kind = Ast::Num;
            n->num = tok.num;
            return n;
        }
        if (tok.kind == Token::Id) {
            if (is_op("(")) {
                take();
                auto n = std::make_unique<Ast>();
                n->kind = Ast::Call;
                n->name = tok.text;
                if (!is_op(")")) {
                    n->args.push_back(parse_or());
                    while (is_op(",")) {
                        take();
                        n->args.push_back(parse_or());
                    }
                }
                expect_op(")");
                return n;
            }
            auto n = std::make_unique<Ast>();
            n->kind = Ast::Id;
            n->name = tok.text;
            return n;
        }
        if (tok.kind == Token::Op && tok.text == "(") {
            auto node = parse_or();
            expect_op(")");
            return node;
        }
        throw CompileError("unexpected token in '" + source_ + "'");
    }
};

bool parse_arg_index(const std::string& name, uint64_t& idx) {
    if (name.rfind("arg", 0) != 0 || name.size() <= 3) return false;
    uint64_t v = 0;
    for (size_t i = 3; i < name.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(name[i]))) return false;
        v = v * 10 + (name[i] - '0');
    }
    idx = v;
    return true;
}

Op bin_op(const std::string& op) {
    if (op == "+") return Op::Add;
    if (op == "-") return Op::Sub;
    if (op == "*") return Op::Mul;
    if (op == "&") return Op::BitAnd;
    if (op == "|") return Op::BitOr;
    if (op == "==") return Op::Eq;
    if (op == "!=") return Op::Ne;
    if (op == "<") return Op::Lt;
    if (op == "<=") return Op::Le;
    if (op == ">") return Op::Gt;
    if (op == ">=") return Op::Ge;
    if (op == "and") return Op::And;
    if (op == "or") return Op::Or;
    throw CompileError("unsupported operator '" + op + "'");
}

void push_load_arg(std::vector<Instr>& ops, uint64_t idx, const ExprCompileOptions& options) {
    Instr ins;
    ins.op = Op::LoadArg;
    ins.imm = idx;
    if (options.arg_widths) {
        auto it = options.arg_widths->find(idx);
        if (it != options.arg_widths->end()) ins.width = it->second;
    }
    ops.push_back(std::move(ins));
}

void compile_ast(const Ast& node,
                 const std::unordered_map<std::string, uint64_t>& layouts,
                 const std::unordered_set<std::string>& saved_names,
                 bool allow_ret,
                 const ExprCompileOptions& options,
                 std::vector<Instr>& ops) {
    if (node.kind == Ast::Num) {
        ops.push_back({Op::Const, node.num, {}, 0});
        return;
    }
    if (node.kind == Ast::Id) {
        uint64_t idx = 0;
        if (parse_arg_index(node.name, idx)) {
            push_load_arg(ops, idx, options);
        } else if (node.name.rfind("arg.", 0) == 0) {
            std::string arg_name = node.name.substr(4);
            if (!options.arg_names) throw CompileError("named argument '" + node.name + "' is not available");
            auto it = options.arg_names->find(arg_name);
            if (it == options.arg_names->end())
                throw CompileError("unknown named argument '" + node.name + "'");
            push_load_arg(ops, it->second, options);
        } else if (node.name == "ret") {
            if (!allow_ret) throw CompileError("'ret' is only allowed in return-phase expressions");
            ops.push_back({Op::LoadRet, 0, {}, 0});
        } else if (node.name == "parent") {
            if (!options.allow_parent) throw CompileError("'parent' is only allowed in nested field expressions");
            ops.push_back({Op::LoadParent, 0, {}, 0});
        } else if (node.name == "pid") {
            ops.push_back({Op::LoadPid, 0, {}, 0});
        } else if (node.name == "tid") {
            ops.push_back({Op::LoadTid, 0, {}, 0});
        } else if (node.name == "teb") {
            ops.push_back({Op::LoadTeb, 0, {}, 0});
        } else if (node.name == "true") {
            ops.push_back({Op::Const, 1, {}, 0});
        } else if (node.name == "false") {
            ops.push_back({Op::Const, 0, {}, 0});
        } else if (node.name.rfind("layout.", 0) == 0) {
            std::string key = node.name.substr(7);
            auto it = layouts.find(key);
            if (it == layouts.end()) throw CompileError("unknown layout offset '" + key + "'");
            ops.push_back({Op::Const, it->second, {}, 0});
        } else if (saved_names.count(node.name)) {
            ops.push_back({Op::LoadSaved, 0, node.name, 0});
        } else {
            throw CompileError("unknown identifier '" + node.name + "'");
        }
        return;
    }
    if (node.kind == Ast::Call) {
        if (node.args.size() != 1) throw CompileError("call '" + node.name + "' expects one argument");
        Op op;
        if (node.name == "deref_u8") op = Op::DerefU8;
        else if (node.name == "deref_u16") op = Op::DerefU16;
        else if (node.name == "deref_u32") op = Op::DerefU32;
        else if (node.name == "deref_u64") op = Op::DerefU64;
        else if (node.name == "deref_ptr") op = Op::DerefPtr;
        else if (node.name == "u8") op = Op::CastU8;
        else if (node.name == "u16") op = Op::CastU16;
        else if (node.name == "u32") op = Op::CastU32;
        else if (node.name == "u64") op = Op::CastU64;
        else if (node.name == "s32") op = Op::CastS32;
        else if (node.name == "s64") op = Op::CastS64;
        else if (node.name == "nt_success") op = Op::NtSuccess;
        else throw CompileError("unsupported call '" + node.name + "'");
        compile_ast(*node.args[0], layouts, saved_names, allow_ret, options, ops);
        ops.push_back({op, 0, {}, 0});
        return;
    }
    if (node.kind == Ast::Bin) {
        compile_ast(*node.left, layouts, saved_names, allow_ret, options, ops);
        compile_ast(*node.right, layouts, saved_names, allow_ret, options, ops);
        ops.push_back({bin_op(node.name), 0, {}, 0});
        return;
    }
    throw CompileError("bad AST node");
}

EvalResult fail(EvalStatus status, const std::string& error,
                ReadStatus read_status = ReadStatus::Ok, uint64_t address = 0) {
    EvalResult out;
    out.status = status;
    out.error = error;
    out.read_status = read_status;
    out.address = address;
    return out;
}

} // namespace

const char* read_status_name(ReadStatus status) {
    return read_status_name_impl(status);
}

const char* eval_status_name(EvalStatus status) {
    switch (status) {
        case EvalStatus::Ok: return "ok";
        case EvalStatus::MissingArg: return "missing_arg";
        case EvalStatus::MissingSaved: return "missing_saved";
        case EvalStatus::MissingRet: return "missing_ret";
        case EvalStatus::MissingParent: return "missing_parent";
        case EvalStatus::NullPointer: return "null_pointer";
        case EvalStatus::MemoryError: return "memory_error";
        case EvalStatus::ResolveFailed: return "resolve_failed";
        case EvalStatus::InvalidExpression: return "invalid_expression";
    }
    return "unknown";
}

CompiledExpr compile_expr(
    const std::string& source,
    const std::unordered_map<std::string, uint64_t>& layouts,
    const std::unordered_set<std::string>& saved_names,
    bool allow_ret,
    const ExprCompileOptions& options) {
    Parser parser(tokenize(source), source);
    auto ast = parser.parse();
    CompiledExpr result;
    result.source = source;
    compile_ast(*ast, layouts, saved_names, allow_ret, options, result.ops);
    for (const auto& ins : result.ops) {
        if (ins.op == Op::LoadArg && static_cast<int64_t>(ins.imm) > result.max_arg) {
            result.max_arg = static_cast<int64_t>(ins.imm);
        }
        if (ins.op == Op::LoadTeb) result.uses_teb = true;
        if (ins.op == Op::LoadParent) result.uses_parent = true;
    }
    return result;
}

EvalResult CompiledExpr::run(const EvalContext& ctx) const {
    std::vector<uint64_t> stack;
    stack.reserve(8);
    for (const auto& ins : ops) {
        switch (ins.op) {
            case Op::Const:
                stack.push_back(ins.imm);
                break;
            case Op::LoadArg: {
                if (ins.imm >= ctx.args.size()) {
                    return fail(EvalStatus::MissingArg,
                                "arg" + std::to_string(ins.imm) + " unavailable");
                }
                uint64_t value = ctx.args[static_cast<size_t>(ins.imm)];
                if (ins.width > 0 && ins.width < 8) {
                    uint64_t mask = (uint64_t(1) << (ins.width * 8)) - 1;
                    value &= mask;
                }
                stack.push_back(value);
                break;
            }
            case Op::LoadSaved: {
                auto it = ctx.saved.find(ins.name);
                if (it == ctx.saved.end()) {
                    return fail(EvalStatus::MissingSaved,
                                "saved value '" + ins.name + "' unavailable");
                }
                stack.push_back(it->second);
                break;
            }
            case Op::LoadPid:
                stack.push_back(ctx.pid);
                break;
            case Op::LoadTid:
                stack.push_back(ctx.tid);
                break;
            case Op::LoadTeb:
                stack.push_back(ctx.teb);
                break;
            case Op::LoadRet:
                if (!ctx.ret) return fail(EvalStatus::MissingRet, "ret unavailable");
                stack.push_back(*ctx.ret);
                break;
            case Op::LoadParent:
                if (!ctx.parent) return fail(EvalStatus::MissingParent, "parent value unavailable");
                stack.push_back(*ctx.parent);
                break;
            case Op::Add:
            case Op::Sub:
            case Op::Mul:
            case Op::BitAnd:
            case Op::BitOr:
            case Op::Eq:
            case Op::Ne:
            case Op::Gt:
            case Op::Ge:
            case Op::Lt:
            case Op::Le:
            case Op::And:
            case Op::Or: {
                if (stack.size() < 2) return fail(EvalStatus::InvalidExpression, "stack underflow");
                uint64_t b = stack.back();
                stack.pop_back();
                uint64_t a = stack.back();
                stack.pop_back();
                if (ins.op == Op::Add) stack.push_back(a + b);
                else if (ins.op == Op::Sub) stack.push_back(a - b);
                else if (ins.op == Op::Mul) stack.push_back(a * b);
                else if (ins.op == Op::BitAnd) stack.push_back(a & b);
                else if (ins.op == Op::BitOr) stack.push_back(a | b);
                else if (ins.op == Op::Eq) stack.push_back(a == b ? 1 : 0);
                else if (ins.op == Op::Ne) stack.push_back(a != b ? 1 : 0);
                // Comparisons are signed 64-bit. Use nt_success(ret) for NTSTATUS checks;
                // pointer/range comparisons are signed and must not be used for high-bit-set addresses.
                else if (ins.op == Op::Gt) stack.push_back(static_cast<int64_t>(a) > static_cast<int64_t>(b) ? 1 : 0);
                else if (ins.op == Op::Ge) stack.push_back(static_cast<int64_t>(a) >= static_cast<int64_t>(b) ? 1 : 0);
                else if (ins.op == Op::Lt) stack.push_back(static_cast<int64_t>(a) < static_cast<int64_t>(b) ? 1 : 0);
                else if (ins.op == Op::Le) stack.push_back(static_cast<int64_t>(a) <= static_cast<int64_t>(b) ? 1 : 0);
                else if (ins.op == Op::And) stack.push_back((a && b) ? 1 : 0);
                else stack.push_back((a || b) ? 1 : 0);
                break;
            }
            case Op::DerefU8:
            case Op::DerefU16:
            case Op::DerefU32:
            case Op::DerefU64:
            case Op::DerefPtr: {
                if (stack.empty()) return fail(EvalStatus::InvalidExpression, "stack underflow");
                uint64_t addr = stack.back();
                stack.pop_back();
                if (addr == 0) return fail(EvalStatus::NullPointer, "null dereference");
                if (!ctx.memory) return fail(EvalStatus::MemoryError, "no memory reader");
                size_t size = ctx.ptr_size;
                if (ins.op == Op::DerefU8) size = 1;
                else if (ins.op == Op::DerefU16) size = 2;
                else if (ins.op == Op::DerefU32) size = 4;
                else if (ins.op == Op::DerefU64) size = 8;
                ReadResult rr = ctx.memory->read(ctx.address_space, addr, size);
                if (rr.status != ReadStatus::Ok) {
                    return fail(EvalStatus::MemoryError,
                                std::string("memory read failed: ") + read_status_name_impl(rr.status),
                                rr.status, addr);
                }
                if (rr.bytes.size() != size) {
                    return fail(EvalStatus::MemoryError, "short memory read",
                                ReadStatus::ShortRead, addr);
                }
                uint64_t value = 0;
                for (size_t i = 0; i < size; ++i) value |= uint64_t(rr.bytes[i]) << (8 * i);
                stack.push_back(value);
                break;
            }
            case Op::CastU8:
            case Op::CastU16:
            case Op::CastU32:
            case Op::CastU64:
            case Op::CastS32:
            case Op::CastS64:
            case Op::NtSuccess: {
                if (stack.empty()) return fail(EvalStatus::InvalidExpression, "stack underflow");
                uint64_t value = stack.back();
                stack.pop_back();
                if (ins.op == Op::CastU8) value &= 0xffULL;
                else if (ins.op == Op::CastU16) value &= 0xffffULL;
                else if (ins.op == Op::CastU32) value &= 0xffffffffULL;
                else if (ins.op == Op::CastS32) value = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(static_cast<uint32_t>(value))));
                else if (ins.op == Op::NtSuccess) value = static_cast<int32_t>(static_cast<uint32_t>(value)) >= 0 ? 1 : 0;
                stack.push_back(value);
                break;
            }
        }
    }
    if (stack.size() != 1) {
        return fail(EvalStatus::InvalidExpression,
                    "expression left " + std::to_string(stack.size()) + " values");
    }
    EvalResult out;
    out.value = stack.back();
    return out;
}

} // namespace hookdsl
