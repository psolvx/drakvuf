#include "hookdsl.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace hookdsl;

namespace {

class TestMemory : public MemoryReader {
    struct Region {
        uint32_t pid;
        uint64_t base;
        std::vector<uint8_t> data;
    };
    std::vector<Region> regions;

public:
    void map(uint32_t pid, uint64_t base, size_t size) {
        regions.push_back({pid, base, std::vector<uint8_t>(size, 0)});
    }

    void write_u64(uint32_t pid, uint64_t addr, uint64_t value) {
        std::vector<uint8_t> bytes(8);
        for (size_t i = 0; i < 8; ++i)
            bytes[i] = static_cast<uint8_t>((value >> (8 * i)) & 0xff);
        write_bytes(pid, addr, bytes);
    }

    void write_bytes(uint32_t pid, uint64_t addr, const std::vector<uint8_t>& bytes) {
        for (auto& r : regions) {
            if (r.pid != pid || addr < r.base || addr + bytes.size() > r.base + r.data.size()) continue;
            size_t off = static_cast<size_t>(addr - r.base);
            for (size_t i = 0; i < bytes.size(); ++i)
                r.data[off + i] = bytes[i];
            return;
        }
        throw std::runtime_error("write to unmapped memory");
    }

    ReadResult read(const AddressSpace& as, uint64_t addr, size_t size) const override {
        if (size == 0 || addr + size < addr) return {ReadStatus::InvalidAddress, {}, 0};
        for (const auto& r : regions) {
            if (r.pid != as.pid || addr < r.base || addr + size > r.base + r.data.size()) continue;
            size_t off = static_cast<size_t>(addr - r.base);
            return {ReadStatus::Ok,
                    std::vector<uint8_t>(r.data.begin() + static_cast<ptrdiff_t>(off),
                                         r.data.begin() + static_cast<ptrdiff_t>(off + size)),
                    size};
        }
        return {ReadStatus::Unmapped, {}, 0};
    }
};

void check(bool cond, const std::string& msg) {
    if (!cond) throw std::runtime_error("CHECK FAILED: " + msg);
}

const char* kConfig = R"JSON({
  "version": 2,
  "profile": "test",
  "layouts": {"port_pid": 8, "port_tid": 16, "req_ns": 80},
  "modules": {
    "wbemcore.dll": {"symbols": {"CCoreQueue::Enqueue": 4352}}
  },
  "syscalls": {
    "NtAlpcSendWaitReceivePort": {"argc": 6},
    "NtClose": {"argc": 1}
  },
  "hooks": [
    {
      "id": "alpc_recv",
      "kind": "syscall",
      "syscall": "NtAlpcSendWaitReceivePort",
      "process": {"image": "svchost.exe"},
      "phases": ["entry", "return"],
      "save": {"receive_buffer": "arg4", "buffer_length": "arg5"},
      "on_return": {
        "when": "ret == 0 and receive_buffer != 0",
        "fields": [
          {"name": "peer_pid", "type": "pid", "expr": "deref_u64(receive_buffer + layout.port_pid)"},
          {"name": "peer_tid", "type": "tid", "expr": "deref_u64(receive_buffer + layout.port_tid)"}
        ]
      },
      "emit": "alpc_peer"
    },
    {
      "id": "wmi_enqueue",
      "kind": "usermode",
      "image": "wbemcore.dll",
      "symbol": "CCoreQueue::Enqueue",
      "process": {"image": "svchost.exe"},
      "fields": [
        {"name": "request", "type": "ptr", "expr": "arg1"},
        {"name": "namespace", "type": "ptr", "expr": "deref_ptr(arg1 + layout.req_ns)"}
      ],
      "emit": "wmi_enqueue"
    },
    {
      "id": "bad_read",
      "kind": "syscall",
      "syscall": "NtClose",
      "fields": [
        {"name": "value", "expr": "deref_u64(arg0)"}
      ],
      "emit": "bad_read"
    }
  ]
})JSON";

void test_expr() {
    std::unordered_map<std::string, uint64_t> layouts{{"client_pid", 8}};
    auto prog = compile_expr("deref_u64(receive_buffer + layout.client_pid)", layouts, {"receive_buffer"});
    check(prog.ops.size() == 4, "expr op count");
    check(prog.ops[0].op == Op::LoadSaved && prog.ops[0].name == "receive_buffer", "load saved");
    check(prog.ops[1].op == Op::Const && prog.ops[1].imm == 8, "layout const");
    check(prog.ops[2].op == Op::Add, "add");
    check(prog.ops[3].op == Op::DerefU64, "deref");

    TestMemory mem;
    mem.map(1, 0x1000, 0x20);
    mem.write_u64(1, 0x1008, 0x12345678);
    EvalContext ctx;
    ctx.pid = 1;
    ctx.address_space.pid = 1;
    ctx.saved["receive_buffer"] = 0x1000;
    ctx.memory = &mem;
    auto result = prog.run(ctx);
    check(result.ok() && result.value == 0x12345678, "expr result");
}

void test_invalid_config() {
    const std::string bad_symbol = R"({
      "version": 2, "profile": "p", "layouts": {},
      "modules": {"wbemcore.dll": {"symbols": {}}},
      "syscalls": {"NtAlpcSendWaitReceivePort": {"argc": 6}},
      "hooks": [{"id": "x", "kind": "usermode", "image": "wbemcore.dll",
                 "symbol": "missing", "emit": "x", "fields": []}]
    })";
    bool threw = false;
    try { (void)compile_program_from_json(bad_symbol); } catch (const CompileError&) { threw = true; }
    check(threw, "missing symbol rejected");

    const std::string bad_layout = R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtAlpcSendWaitReceivePort": {"argc": 6}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtAlpcSendWaitReceivePort",
                 "emit": "x", "fields": [{"name": "a", "expr": "arg0 + layout.nope"}]}]
    })";
    threw = false;
    try { (void)compile_program_from_json(bad_layout); } catch (const CompileError&) { threw = true; }
    check(threw, "missing layout rejected");
}

void test_syscall_return() {
    auto program = compile_program_from_json(kConfig);
    HookRuntime rt(program);
    TestMemory mem;
    mem.map(2408, 0x10000, 0x40);
    mem.write_u64(2408, 0x10008, 1001);
    mem.write_u64(2408, 0x10010, 2001);

    HookContext ctx;
    ctx.pid = 2408;
    ctx.tid = 3001;
    ctx.process_image = "svchost.exe";
    ctx.args = {1, 0, 0, 0, 0x10000, 0x40};
    ctx.address_space.pid = 2408;
    ctx.address_space.dtb = 0x1000;
    ctx.memory = &mem;

    auto pending = rt.invoke_syscall("NtAlpcSendWaitReceivePort", ctx);
    check(pending.size() == 1, "one pending");
    check(rt.events.empty(), "no event on entry");
    check(pending[0].hook->argc == 6, "syscall argc from config");

    HookContext ret_ctx = ctx;
    ret_ctx.ret = 1;
    check(!rt.complete_return(pending[0], ret_ctx).has_value(), "failed status skipped");
    check(rt.events.empty(), "no event on failure");

    pending = rt.invoke_syscall("NtAlpcSendWaitReceivePort", ctx);
    ret_ctx.ret = 0;
    auto ev = rt.complete_return(pending[0], ret_ctx);
    check(ev && ev->event == "alpc_peer", "alpc event emitted");
    check(ev->fields.at("peer_pid") == 1001 && ev->fields.at("peer_tid") == 2001, "peer pid/tid");
    check(rt.errors.empty(), "no runtime errors");
}

void test_process_filter_and_usermode() {
    auto program = compile_program_from_json(kConfig);
    HookRuntime rt(program);
    TestMemory mem;
    mem.map(2408, 0x20000, 0x100);
    mem.write_u64(2408, 0x20050, 0x12340000);

    HookContext bad;
    bad.pid = 999;
    bad.tid = 10;
    bad.process_image = "powershell.exe";
    bad.args = {0x100};
    bad.address_space.pid = 999;
    bad.memory = &mem;
    rt.invoke_usermode_symbol("wbemcore.dll", "CCoreQueue::Enqueue", bad);
    check(rt.events.empty(), "wrong process filtered");

    HookContext good;
    good.pid = 2408;
    good.tid = 10;
    good.process_image = "svchost.exe";
    good.args = {0, 0x20000};
    good.address_space.pid = 2408;
    good.address_space.dtb = 0x1000;
    good.memory = &mem;
    rt.invoke_usermode_symbol("wbemcore.dll", "CCoreQueue::Enqueue", good);
    check(rt.events.size() == 1 && rt.events[0].event == "wmi_enqueue", "matching process emits");
    check(rt.events[0].fields.at("namespace") == 0x12340000, "dereference field");
}

void test_read_failures() {
    auto program = compile_program_from_json(kConfig);
    HookRuntime rt(program);
    TestMemory mem;

    HookContext ctx;
    ctx.pid = 1;
    ctx.tid = 1;
    ctx.process_image = "test.exe";
    ctx.args = {0xdead0000};
    ctx.address_space.pid = 1;
    ctx.address_space.dtb = 0x1000;
    ctx.memory = &mem;
    rt.invoke_syscall("NtClose", ctx);
    check(rt.events.empty(), "no event on unmapped read");
    auto errors = rt.take_errors();
    check(errors.size() == 1, "one runtime error");
    check(errors[0].field == "value", "error field");
    check(errors[0].read_status == ReadStatus::Unmapped, "unmapped status");

    // Missing arg is reported, not treated as zero.
    HookContext no_arg = ctx;
    no_arg.args.clear();
    rt.invoke_syscall("NtClose", no_arg);
    errors = rt.take_errors();
    check(errors.size() == 1 && errors[0].status == EvalStatus::MissingArg, "missing arg error");

    // Null pointer is reported before touching the reader.
    HookContext null_ctx = ctx;
    null_ctx.args = {0};
    rt.invoke_syscall("NtClose", null_ctx);
    errors = rt.take_errors();
    check(errors.size() == 1 && errors[0].status == EvalStatus::NullPointer, "null pointer error");
}

void test_entry_save_before_when_and_phase_validation() {
    const std::string cfg = R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{
        "id": "saved_when", "kind": "syscall", "syscall": "NtClose", "emit": "saved_when",
        "save": {"h": "arg0"}, "when": "h != 0",
        "fields": [{"name": "value", "expr": "h"}]
      }]
    })";
    auto program = compile_program_from_json(cfg);
    HookRuntime rt(program);
    HookContext ctx;
    ctx.pid = 1; ctx.tid = 2; ctx.process_image = "test.exe";
    ctx.args = {0x1234};
    ctx.address_space.pid = 1;
    rt.invoke_syscall("NtClose", ctx);
    check(rt.errors.empty(), "saved value usable in entry when");
    check(rt.events.size() == 1 && rt.events[0].fields.at("value") == 0x1234, "saved when event");

    ctx.args = {0};
    rt.invoke_syscall("NtClose", ctx);
    check(rt.errors.empty(), "false saved when no error");
    check(rt.events.size() == 1, "false saved when no event");

    auto expect_throw = [](const std::string& json, const char* what) {
        bool threw = false;
        try { (void)compile_program_from_json(json); } catch (const CompileError&) { threw = true; }
        check(threw, what);
    };

    expect_throw(R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtClose", "emit": "x",
                 "when": "ret == 0"}]
    })", "ret rejected in entry when");

    expect_throw(R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtClose", "emit": "x",
                 "fields": [{"name": "v", "expr": "ret"}]}]
    })", "ret rejected in entry fields");

    expect_throw(R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtClose", "emit": "x",
                 "phases": ["entry", "return"], "fields": [{"name": "v", "expr": "arg0"}]}]
    })", "entry fields rejected on return hook");

    expect_throw(R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtClose", "emit": "x",
                 "fields": [{"name": "v", "type": "string", "expr": "arg0"}]}]
    })", "unsupported string field type rejected");
}

void test_field_resolver_and_requirements() {
    const std::string cfg = R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtCreateUserProcess": {"argc": 2}},
      "hooks": [{
        "id": "create", "kind": "syscall", "syscall": "NtCreateUserProcess",
        "process": {"image": "WmiPrvSE.exe"}, "emit": "create",
        "fields": [{"name": "child_pid", "type": "pid", "expr": "arg0",
                    "resolve": "pid_from_handle"}]
      }]
    })";
    auto program = compile_program_from_json(cfg);
    HookRuntime rt(program);
    HookContext ctx;
    ctx.pid = 1; ctx.tid = 2; ctx.process_image = "wmiprvse.exe";
    ctx.args = {0x44};
    ctx.address_space.pid = 1;
    ctx.field_resolver = [](const std::string& kind, uint64_t raw, FieldValue& out) {
        if (kind != "pid_from_handle" || raw != 0x44) return false;
        out = FieldValue::make_uint(1234);
        return true;
    };
    rt.invoke_syscall("NtCreateUserProcess", ctx);
    check(rt.errors.empty() && rt.events.size() == 1 &&
          rt.events[0].fields.at("child_pid") == 1234, "field resolver applied");

    check(!rt.syscall_requirements("NtCreateUserProcess", "powershell.exe"), "requirements prefilter image");
    auto req = rt.syscall_requirements("NtCreateUserProcess", "wmiprvse.exe");
    check(req && req->argc >= 1, "requirements matching image");

    ctx.field_resolver = [](const std::string&, uint64_t, FieldValue&) { return false; };
    rt.invoke_syscall("NtCreateUserProcess", ctx);
    auto errors = rt.take_errors();
    check(errors.size() == 1 && errors[0].status == EvalStatus::ResolveFailed, "resolver failure reported");
}

void test_typed_fields_and_arg_metadata() {
    const std::string cfg = R"JSON({
      "version": 2, "profile": "p",
      "layouts": {"context_rip": 248, "context_rcx": 128},
      "modules": {},
      "syscalls": {
        "NtSetInformationThread": {
          "argc": 4,
          "args": [
            {"name": "ThreadHandle", "type": "HANDLE", "dir": "in"},
            {"name": "ThreadInformationClass", "type": "u32", "dir": "in"},
            {"name": "ThreadInformation", "type": "ptr", "dir": "in"},
            {"name": "ThreadInformationLength", "type": "u8", "dir": "in"}
          ]
        }
      },
      "hooks": [{
        "id": "ctx", "kind": "syscall", "syscall": "NtSetInformationThread",
        "emit": "ctx",
        "when": "arg.ThreadInformationClass == 0x1d and arg.ThreadInformationLength == 0x7f",
        "fields": [
          {"name": "Context", "type": "map", "expr": "arg.ThreadInformation", "optional": true,
           "fields": [
             {"name": "rip", "expr": "deref_u64(parent + layout.context_rip)", "optional": true},
             {"name": "rcx", "expr": "deref_u64(parent + layout.context_rcx)", "optional": true}
           ]},
          {"name": "opt_missing", "expr": "deref_u64(0xdeadbeef)", "optional": true},
          {"name": "path", "type": "string", "expr": "arg.ThreadHandle", "resolve": "ascii_string",
           "replaces": "ThreadHandle"},
          {"name": "thread_pid", "type": "pid", "expr": "arg.ThreadHandle",
           "resolve": "pid_from_thread_handle"},
          {"name": "missing_handle", "type": "pid", "expr": "arg.ThreadHandle",
           "resolve": "pid_from_handle", "optional": true}
        ]
      }]
    })JSON";
    auto program = compile_program_from_json(cfg);
    auto spec = program.syscalls.at("NtSetInformationThread");
    check(spec.args.size() == 4 && spec.args[0].width == 0 && spec.args[1].width == 4 &&
          spec.args[3].width == 1, "arg widths inferred from type");
    const auto& hook = program.hooks.at(0);
    check(hook.entry_when && hook.entry_when->max_arg == 3, "named args compiled to indices");

    HookRuntime rt(program);
    TestMemory mem;
    mem.map(2408, 0x2000, 0x200);
    mem.write_u64(2408, 0x2000 + 0xf8, 0x11223344);
    std::vector<uint8_t> rcx{0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0};
    mem.write_bytes(2408, 0x2000 + 0x80, rcx);

    HookContext ctx;
    ctx.pid = 2408; ctx.tid = 77; ctx.process_image = "svchost.exe";
    ctx.args = {0x44, 0x1d, 0x2000, 0x17f}; // u8 arg 0x7f after metadata masking
    ctx.address_space.pid = 2408;
    ctx.address_space.dtb = 0x1000;
    ctx.memory = &mem;
    ctx.field_resolver = [](const std::string& kind, uint64_t raw, FieldValue& out) {
        if (kind == "ascii_string") {
            out = FieldValue::make_string(raw == 0x44 ? "\\\\Device\\\\test" : "");
            return true;
        }
        if (kind == "pid_from_thread_handle") {
            out = FieldValue::make_uint(raw + 1000);
            return true;
        }
        return false;
    };
    rt.invoke_syscall("NtSetInformationThread", ctx);
    check(rt.errors.empty(), "optional failures suppressed and metadata width used");
    check(rt.events.size() == 1, "typed event emitted");
    const auto& ev = rt.events[0];
    check(ev.fields.at("path").is_string() &&
          ev.fields.at("path").str == "\\\\Device\\\\test", "string resolver output");
    check(ev.fields.at("thread_pid") == 0x44 + 1000, "thread handle pid resolver");
    check(ev.fields.find("opt_missing") == ev.fields.end(), "optional failed field omitted");
    check(ev.fields.at("Context").is_map(), "nested map emitted");
    check(ev.fields.at("Context").map->at("rip") == 0x11223344, "nested parent rip");
    check(ev.fields.at("Context").map->at("rcx") == 0x12345678, "nested parent rcx");
    check(ev.fields.find("missing_handle") == ev.fields.end(), "optional resolver failure omitted");
    check(ev.arg_replacements.at("ThreadHandle").str == "\\\\Device\\\\test", "replaced arg recorded");

    auto expect_throw = [](const std::string& json, const char* what) {
        bool threw = false;
        try { (void)compile_program_from_json(json); } catch (const CompileError&) { threw = true; }
        check(threw, what);
    };
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtClose", "emit": "x",
                 "fields": [{"name": "p", "type": "string", "expr": "arg0", "resolve": "bogus"}]}]
    })JSON", "unknown resolver rejected");
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtClose", "emit": "x",
                 "fields": [{"name": "p", "type": "map", "expr": "arg0"}]}]
    })JSON", "map without fields rejected");
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtClose", "emit": "x",
                 "fields": [{"name": "p", "expr": "parent"}]}]
    })JSON", "parent outside nested map rejected");
}

void test_expr_extensions() {
    std::unordered_map<std::string, uint64_t> layouts;
    TestMemory mem;
    mem.map(1, 0x3000, 0x20);
    std::vector<uint8_t> bytes{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    mem.write_bytes(1, 0x3000, bytes);

    EvalContext ctx;
    ctx.pid = 1; ctx.address_space.pid = 1; ctx.memory = &mem; ctx.ret = 0xffffffffULL;
    check(compile_expr("deref_u8(0x3000)", layouts).run(ctx).value == 0x11, "deref_u8");
    check(compile_expr("deref_u16(0x3000)", layouts).run(ctx).value == 0x2211, "deref_u16");
    check(compile_expr("u8(0x1ff)", layouts).run(ctx).value == 0xff, "u8 cast");
    check(compile_expr("nt_success(ret)", layouts).run(ctx).value == 0, "nt_success failure");
    ctx.ret = 0;
    check(compile_expr("nt_success(ret)", layouts).run(ctx).value == 1, "nt_success success");
    check(compile_expr("s32(ret) >= 0", layouts).run(ctx).value == 1, "signed comparison");
    ctx.parent = 0x3000;
    check(compile_expr("deref_u8(parent)", layouts, {}, true, ExprCompileOptions{nullptr, nullptr, true}).run(ctx).value == 0x11, "parent expr");
}

void test_retroactive_config() {
    const std::string good = R"({
      "version": 2, "profile": "p", "layouts": {},
      "modules": {"wbemcore.dll": {"symbols": {"CCoreQueue::Enqueue": 4352}}},
      "syscalls": {},
      "hooks": [{
        "id": "x", "kind": "usermode", "image": "wbemcore.dll",
        "symbol": "CCoreQueue::Enqueue", "emit": "x", "fields": [],
        "retroactive": {
          "enabled": true,
          "filter": {
            "image": "SVCHOST.EXE",
            "pid": 123,
            "ppid": 4,
            "bitness": 64,
            "has_modules": ["WBEMCORE.DLL"],
            "commandline_contains": ["-s Winmgmt"]
          }
        }
      }]
    })";
    auto program = compile_program_from_json(good);
    const auto& retro = program.hooks.at(0).retroactive;
    check(retro.enabled, "retroactive enabled");
    check(retro.filter.image && *retro.filter.image == "svchost.exe", "retroactive image lowercased");
    check(retro.filter.pid && *retro.filter.pid == 123, "retroactive pid");
    check(retro.filter.ppid && *retro.filter.ppid == 4, "retroactive ppid");
    check(retro.filter.bitness && *retro.filter.bitness == 64, "retroactive bitness");
    check(retro.filter.has_modules.size() == 1 &&
          retro.filter.has_modules[0] == "wbemcore.dll", "retroactive module lowercased");
    check(retro.filter.commandline_contains.size() == 1 &&
          retro.filter.commandline_contains[0] == "-s winmgmt", "retroactive commandline lowercased");

    auto expect_throw = [](const std::string& json, const char* what) {
        bool threw = false;
        try { (void)compile_program_from_json(json); } catch (const CompileError&) { threw = true; }
        check(threw, what);
    };

    expect_throw(R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {"wbemcore.dll": {"symbols": {"x": 1}}},
      "syscalls": {"NtClose": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtClose", "emit": "x",
                 "retroactive": {"enabled": true, "filter": {"image": "svchost.exe", "has_modules": ["wbemcore.dll"]}}}]
    })", "retroactive syscall rejected");

    expect_throw(R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {"wbemcore.dll": {"symbols": {"x": 1}}},
      "syscalls": {},
      "hooks": [{"id": "x", "kind": "usermode", "image": "wbemcore.dll", "symbol": "x", "emit": "x",
                 "retroactive": {"enabled": true, "filter": {"image": "svchost.exe"}}}]
    })", "broad shared-host retroactive filter rejected");

    expect_throw(R"({
      "version": 2, "profile": "p", "layouts": {}, "modules": {"wbemcore.dll": {"symbols": {"x": 1}}},
      "syscalls": {},
      "hooks": [{"id": "x", "kind": "usermode", "image": "wbemcore.dll", "symbol": "x", "emit": "x",
                 "retroactive": {"enabled": true, "filter": {}}}]
    })", "empty retroactive filter rejected");
}

} // namespace

int main() {
    try {
        test_expr();
        test_invalid_config();
        test_syscall_return();
        test_process_filter_and_usermode();
        test_read_failures();
        test_entry_save_before_when_and_phase_validation();
        test_field_resolver_and_requirements();
        test_typed_fields_and_arg_metadata();
        test_expr_extensions();
        test_retroactive_config();
        std::cout << "HOOKDSL_CHECK_OK\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "HOOKDSL_CHECK_FAILED: " << e.what() << "\n";
        return 1;
    }
}
