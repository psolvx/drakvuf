#include "hookdsl.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <sstream>
#include <vector>

namespace hookdsl {
namespace {

constexpr size_t kChunkSize = 256;
constexpr uint64_t kPageSize = 4096;
constexpr uint64_t kUserDerivedArrayMaxBytes = 256;

struct AutoBudget {
    size_t bytes_left = 0;
};

uint64_t read_le(const std::vector<uint8_t>& bytes, size_t off, size_t width) {
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i)
        value |= static_cast<uint64_t>(bytes[off + i]) << (8 * i);
    return value;
}

size_t scalar_kind_size(AutoType::Kind kind, size_t ptr_size) {
    switch (kind) {
        case AutoType::Kind::U8:
        case AutoType::Kind::I8:
        case AutoType::Kind::Bool:
            return 1;
        case AutoType::Kind::U16:
        case AutoType::Kind::I16:
            return 2;
        case AutoType::Kind::U32:
        case AutoType::Kind::I32:
            return 4;
        case AutoType::Kind::U64:
        case AutoType::Kind::I64:
            return 8;
        case AutoType::Kind::Ptr:
        case AutoType::Kind::Handle:
            return ptr_size;
        default:
            return 0;
    }
}

bool is_scalar_kind(AutoType::Kind kind) {
    switch (kind) {
        case AutoType::Kind::U8:
        case AutoType::Kind::U16:
        case AutoType::Kind::U32:
        case AutoType::Kind::U64:
        case AutoType::Kind::I8:
        case AutoType::Kind::I16:
        case AutoType::Kind::I32:
        case AutoType::Kind::I64:
        case AutoType::Kind::Bool:
        case AutoType::Kind::Ptr:
        case AutoType::Kind::Handle:
            return true;
        default:
            return false;
    }
}

uint64_t narrow_scalar(AutoType::Kind kind, uint64_t raw, size_t ptr_size) {
    switch (kind) {
        case AutoType::Kind::U8:
            return raw & 0xffu;
        case AutoType::Kind::I8:
            return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(raw)));
        case AutoType::Kind::U16:
            return raw & 0xffffu;
        case AutoType::Kind::I16:
            return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(raw)));
        case AutoType::Kind::U32:
            return static_cast<uint32_t>(raw);
        case AutoType::Kind::I32:
            return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(raw)));
        case AutoType::Kind::Bool:
            return raw ? 1 : 0;
        case AutoType::Kind::Ptr:
        case AutoType::Kind::Handle:
            if (ptr_size == 4)
                return static_cast<uint32_t>(raw);
            return raw;
        case AutoType::Kind::U64:
        case AutoType::Kind::I64:
            return raw;
        default:
            return raw;
    }
}

size_t auto_type_size(const AutoType& desc, size_t ptr_size, size_t depth = 0) {
    if (depth > 8) return 0;
    if (is_scalar_kind(desc.kind))
        return scalar_kind_size(desc.kind, ptr_size);
    if (desc.kind == AutoType::Kind::Guid)
        return 16;
    if (desc.kind == AutoType::Kind::Struct) {
        if (desc.size) return static_cast<size_t>(desc.size);
        uint64_t end = 0;
        for (const auto& field : desc.fields) {
            size_t sub = field.ptr_to ? ptr_size
                                      : (field.type ? auto_type_size(*field.type, ptr_size, depth + 1) : 0);
            if (!sub) return 0;
            end = std::max<uint64_t>(end, field.offset + sub);
        }
        return static_cast<size_t>(end);
    }
    if (desc.kind == AutoType::Kind::Array) {
        if (!desc.elem || !desc.count) return 0;
        size_t elem_size = auto_type_size(*desc.elem, ptr_size, depth + 1);
        if (!elem_size) return 0;
        if (desc.count > std::numeric_limits<size_t>::max() / elem_size) return 0;
        return static_cast<size_t>(desc.count) * elem_size;
    }
    return 0;
}

void set_error(AutoEvalError& err, EvalStatus status, const std::string& message,
               ReadStatus read_status = ReadStatus::Ok, uint64_t address = 0) {
    err.status = status;
    err.read_status = read_status;
    err.address = address;
    err.error = message;
}

bool read_bytes(const EvalContext& ctx, uint64_t addr, size_t size, AutoBudget& budget,
                std::vector<uint8_t>& out, AutoEvalError& err) {
    if (size == 0) {
        out.clear();
        return true;
    }
    if (!ctx.memory) {
        set_error(err, EvalStatus::MemoryError, "memory reader is not available");
        return false;
    }
    if (addr == 0) {
        set_error(err, EvalStatus::NullPointer, "null pointer");
        return false;
    }
    if (addr > std::numeric_limits<uint64_t>::max() - size) {
        set_error(err, EvalStatus::MemoryError, "address overflow", ReadStatus::InvalidAddress, addr);
        return false;
    }
    if (size > budget.bytes_left) {
        set_error(err, EvalStatus::MemoryError, "auto parse byte budget exceeded",
                  ReadStatus::InvalidAddress, addr);
        return false;
    }
    ReadResult rr = ctx.memory->read(ctx.address_space, addr, size);
    if (rr.status != ReadStatus::Ok || rr.bytes_read != size || rr.bytes.size() != size) {
        set_error(err, EvalStatus::MemoryError,
                  std::string("memory read failed: ") + read_status_name(rr.status),
                  rr.status, addr);
        return false;
    }
    budget.bytes_left -= size;
    out = std::move(rr.bytes);
    return true;
}

bool read_scalar(const EvalContext& ctx, uint64_t addr, AutoType::Kind kind, AutoBudget& budget,
                 FieldValue& out, AutoEvalError& err) {
    size_t width = scalar_kind_size(kind, ctx.ptr_size);
    std::vector<uint8_t> bytes;
    if (!read_bytes(ctx, addr, width, budget, bytes, err))
        return false;
    uint64_t raw = read_le(bytes, 0, width);
    out = FieldValue::make_uint(narrow_scalar(kind, raw, ctx.ptr_size), kind == AutoType::Kind::Ptr || kind == AutoType::Kind::Handle);
    return true;
}

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7f) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7ff) {
        out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else if (cp <= 0xffff) {
        out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else {
        out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
}

bool decode_utf16le(const std::vector<uint8_t>& bytes, std::string& out) {
    size_t units = bytes.size() / 2;
    for (size_t i = 0; i < units; ++i) {
        uint16_t unit = static_cast<uint16_t>(bytes[i * 2]) |
                        (static_cast<uint16_t>(bytes[i * 2 + 1]) << 8);
        if (unit == 0)
            break;
        uint32_t cp = unit;
        if (unit >= 0xd800 && unit <= 0xdbff && i + 1 < units) {
            uint16_t next = static_cast<uint16_t>(bytes[(i + 1) * 2]) |
                            (static_cast<uint16_t>(bytes[(i + 1) * 2 + 1]) << 8);
            if (next >= 0xdc00 && next <= 0xdfff) {
                cp = 0x10000u + ((static_cast<uint32_t>(unit - 0xd800) << 10) |
                                 static_cast<uint32_t>(next - 0xdc00));
                ++i;
            }
        }
        append_utf8(out, cp);
    }
    return true;
}

bool read_string(const EvalContext& ctx, uint64_t addr, bool utf16, size_t max_bytes,
                 AutoBudget& budget, FieldValue& out, AutoEvalError& err) {
    if (addr == 0) {
        set_error(err, EvalStatus::NullPointer, "null string pointer");
        return false;
    }
    const size_t limit = std::min(max_bytes, budget.bytes_left);
    std::vector<uint8_t> all;
    all.reserve(std::min<size_t>(limit, 1024));
    size_t offset = 0;
    bool found_nul = false;

    while (offset < limit) {
        uint64_t cur = addr + offset;
        if (cur < addr) {
            set_error(err, EvalStatus::MemoryError, "address overflow",
                      ReadStatus::InvalidAddress, cur);
            return false;
        }
        uint64_t page_rem = kPageSize - (cur & (kPageSize - 1));
        size_t chunk = std::min({kChunkSize, limit - offset, static_cast<size_t>(page_rem)});
        if (utf16) chunk &= ~static_cast<size_t>(1);
        if (chunk == 0) break;

        std::vector<uint8_t> bytes;
        if (!read_bytes(ctx, cur, chunk, budget, bytes, err))
            return false;
        all.insert(all.end(), bytes.begin(), bytes.end());

        if (!utf16) {
            for (size_t i = offset; i < all.size(); ++i) {
                if (all[i] == 0) {
                    all.resize(i);
                    found_nul = true;
                    break;
                }
            }
        } else {
            for (size_t i = offset; i + 1 < all.size(); i += 2) {
                if (all[i] == 0 && all[i + 1] == 0) {
                    all.resize(i);
                    found_nul = true;
                    break;
                }
            }
        }
        offset = all.size();
        if (found_nul) break;
    }

    if (!utf16) {
        std::string s;
        s.reserve(all.size());
        for (uint8_t c : all) s.push_back(static_cast<char>(c));
        out = FieldValue::make_string(std::move(s));
    } else {
        std::string s;
        decode_utf16le(all, s);
        out = FieldValue::make_string(std::move(s));
    }
    return true;
}

bool read_guid(const EvalContext& ctx, uint64_t addr, AutoBudget& budget,
               FieldValue& out, AutoEvalError& err) {
    std::vector<uint8_t> bytes;
    if (!read_bytes(ctx, addr, 16, budget, bytes, err))
        return false;
    uint32_t d1 = static_cast<uint32_t>(read_le(bytes, 0, 4));
    uint16_t d2 = static_cast<uint16_t>(read_le(bytes, 4, 2));
    uint16_t d3 = static_cast<uint16_t>(read_le(bytes, 6, 2));
    char buf[64];
    std::snprintf(buf, sizeof(buf),
                  "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  d1, d2, d3,
                  bytes[8], bytes[9],
                  bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
    out = FieldValue::make_string(buf);
    return true;
}

bool eval_auto_expr(const CompiledExpr& expr, const EvalContext& ctx, uint64_t& value,
                    AutoEvalError& err) {
    EvalResult r = expr.run(ctx);
    if (!r.ok()) {
        set_error(err, r.status, r.error, r.read_status, r.address);
        return false;
    }
    value = r.value;
    return true;
}

bool parse_auto_value(const AutoType& desc,
                      const EvalContext& ctx,
                      uint64_t raw,
                      bool from_memory,
                      size_t depth,
                      size_t max_depth,
                      AutoBudget& budget,
                      FieldValue& out,
                      AutoEvalError& err) {
    if (depth > max_depth) {
        set_error(err, EvalStatus::InvalidExpression, "auto parse max_depth exceeded");
        return false;
    }

    switch (desc.kind) {
        case AutoType::Kind::U8:
        case AutoType::Kind::U16:
        case AutoType::Kind::U32:
        case AutoType::Kind::U64:
        case AutoType::Kind::I8:
        case AutoType::Kind::I16:
        case AutoType::Kind::I32:
        case AutoType::Kind::I64:
        case AutoType::Kind::Bool:
        case AutoType::Kind::Ptr:
        case AutoType::Kind::Handle:
            if (from_memory || desc.deref)
                return read_scalar(ctx, raw, desc.kind, budget, out, err);
            out = FieldValue::make_uint(narrow_scalar(desc.kind, raw, ctx.ptr_size), desc.kind == AutoType::Kind::Ptr || desc.kind == AutoType::Kind::Handle);
            return true;

        case AutoType::Kind::Ascii:
            return read_string(ctx, raw, false, desc.max_string, budget, out, err);

        case AutoType::Kind::Utf16:
            return read_string(ctx, raw, true, desc.max_string, budget, out, err);

        case AutoType::Kind::Guid:
            return read_guid(ctx, raw, budget, out, err);

        case AutoType::Kind::Struct: {
            if (raw == 0) {
                set_error(err, EvalStatus::NullPointer, "null struct pointer");
                return false;
            }
            if (desc.fields.empty()) {
                out = FieldValue::make_map(std::make_shared<FieldMap>());
                return true;
            }
            auto map = std::make_shared<FieldMap>();
            for (const auto& field : desc.fields) {
                if (raw > std::numeric_limits<uint64_t>::max() - field.offset) {
                    set_error(err, EvalStatus::MemoryError, "struct field address overflow",
                              ReadStatus::InvalidAddress, raw);
                    return false;
                }
                uint64_t field_addr = raw + field.offset;
                FieldValue val;
                bool ok = false;
                if (field.ptr_to) {
                    if (field_addr == 0) {
                        if (field.optional) continue;
                        (*map)[field.name] = FieldValue::make_uint(0);
                        continue;
                    }
                    std::vector<uint8_t> ptr_bytes;
                    AutoEvalError ferr;
                    if (!read_bytes(ctx, field_addr, ctx.ptr_size, budget, ptr_bytes, ferr)) {
                        if (field.optional) continue;
                        err = ferr;
                        return false;
                    }
                    uint64_t ptr = read_le(ptr_bytes, 0, ctx.ptr_size);
                    if (ptr == 0) {
                        if (field.optional) continue;
                        (*map)[field.name] = FieldValue::make_uint(0);
                        continue;
                    }
                    ok = parse_auto_value(*field.ptr_to, ctx, ptr, true, depth + 1,
                                          max_depth, budget, val, err);
                } else if (field.type) {
                    ok = parse_auto_value(*field.type, ctx, field_addr, true, depth + 1,
                                          max_depth, budget, val, err);
                } else {
                    set_error(err, EvalStatus::InvalidExpression, "struct field has no parser");
                    return false;
                }
                if (!ok) {
                    if (field.optional) {
                        err = AutoEvalError{};
                        continue;
                    }
                    return false;
                }
                (*map)[field.name] = std::move(val);
            }
            out = FieldValue::make_map(std::move(map));
            return true;
        }

        case AutoType::Kind::Array: {
            if (raw == 0) {
                set_error(err, EvalStatus::NullPointer, "null array pointer");
                return false;
            }
            if (!desc.elem) {
                set_error(err, EvalStatus::InvalidExpression, "array has no element descriptor");
                return false;
            }
            size_t elem_size = auto_type_size(*desc.elem, ctx.ptr_size);
            if (!elem_size) {
                set_error(err, EvalStatus::InvalidExpression,
                          "array element has no fixed size (use count/bytes arrays of fixed types)");
                return false;
            }

            uint64_t count = desc.count;
            if (desc.bytes_expr) {
                uint64_t bytes = 0;
                if (!eval_auto_expr(*desc.bytes_expr, ctx, bytes, err)) return false;
                count = bytes / elem_size;
            } else if (desc.count_expr) {
                if (!eval_auto_expr(*desc.count_expr, ctx, count, err)) return false;
            }
            const bool is_byte_array = desc.elem->kind == AutoType::Kind::U8 && elem_size == 1;
            if (count == 0) {
                if (is_byte_array)
                    out = FieldValue::make_string("");
                else
                    out = FieldValue::make_map(std::make_shared<FieldMap>());
                return true;
            }

            uint64_t max_bytes = desc.max_bytes;
            if (desc.bytes_expr || desc.count_expr)
                max_bytes = std::min<uint64_t>(max_bytes, kUserDerivedArrayMaxBytes);
            uint64_t limit = std::min<uint64_t>(desc.max_elements, max_bytes / elem_size);
            limit = std::min<uint64_t>(limit, budget.bytes_left / elem_size);
            if (limit == 0) {
                set_error(err, EvalStatus::MemoryError, "array element budget exceeded",
                          ReadStatus::InvalidAddress, raw);
                return false;
            }
            if (count > limit) count = limit;

            if (is_byte_array) {
                std::vector<uint8_t> bytes;
                AutoEvalError rerr;
                if (!read_bytes(ctx, raw, static_cast<size_t>(count), budget, bytes, rerr)) {
                    err = rerr;
                    return false;
                }
                static const char hex_digits[] = "0123456789abcdef";
                std::string hex;
                hex.reserve(2 + bytes.size() * 2);
                hex += "0x";
                for (uint8_t b : bytes) {
                    hex.push_back(hex_digits[b >> 4]);
                    hex.push_back(hex_digits[b & 0x0f]);
                }
                out = FieldValue::make_string(std::move(hex));
                return true;
            }

            auto map = std::make_shared<FieldMap>();
            for (uint64_t i = 0; i < count; ++i) {
                uint64_t off = i * elem_size;
                if (raw > std::numeric_limits<uint64_t>::max() - off) {
                    set_error(err, EvalStatus::MemoryError, "array address overflow",
                              ReadStatus::InvalidAddress, raw);
                    return false;
                }
                FieldValue val;
                if (!parse_auto_value(*desc.elem, ctx, raw + off, true, depth + 1,
                                      max_depth, budget, val, err))
                    return false;
                (*map)[std::to_string(i)] = std::move(val);
            }
            out = FieldValue::make_map(std::move(map));
            return true;
        }
    }
    set_error(err, EvalStatus::InvalidExpression, "unsupported auto descriptor kind");
    return false;
}

} // namespace

bool eval_auto_field(const AutoType& desc,
                     const EvalContext& ctx,
                     uint64_t raw,
                     FieldValue& out,
                     AutoEvalError& err) {
    AutoBudget budget{std::min<size_t>(desc.max_bytes, 1u << 20)};
    return parse_auto_value(desc, ctx, raw, false, 0, desc.max_depth, budget, out, err);
}

} // namespace hookdsl
