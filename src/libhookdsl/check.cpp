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

void test_auto_parsing() {
    const std::string cfg = R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 8}},
      "hooks": [{
        "id": "auto", "kind": "syscall", "syscall": "NtTestAuto", "emit": "auto",
        "fields": [
          {"name": "raw", "expr": "arg0", "auto": {"kind": "u32"}},
          {"name": "deref", "expr": "arg1", "auto": {"kind": "u32", "deref": true}},
          {"name": "name", "expr": "arg2", "auto": {"kind": "utf16", "max_string": 32}},
          {"name": "path", "expr": "arg3", "auto": {"kind": "ascii", "max_string": 32}},
          {"name": "guid", "expr": "arg4", "auto": {"kind": "guid"}},
          {"name": "buf", "expr": "arg6", "auto": {
            "kind": "array", "elem": {"kind": "u16"},
            "count_expr": "arg5", "max_elements": 4, "max_bytes": 16
          }},
          {"name": "packet", "expr": "arg7", "auto": {
            "kind": "struct", "size": 24,
            "fields": [
              {"name": "a", "offset": 0, "auto": {"kind": "u32"}},
              {"name": "b", "offset": 8, "ptr_to": {"kind": "utf16", "max_string": 32}},
              {"name": "nested", "offset": 16, "auto": {
                "kind": "struct", "size": 8,
                "fields": [
                  {"name": "x", "offset": 0, "auto": {"kind": "u32"}},
                  {"name": "y", "offset": 4, "auto": {"kind": "u16"}}
                ]
              }}
            ]
          }},
          {"name": "opt_bad", "expr": "0xdeadbeef", "optional": true,
           "auto": {"kind": "u64", "deref": true}}
        ]
      }]
    })JSON";
    auto program = compile_program_from_json(cfg);
    HookRuntime rt(program);
    TestMemory mem;
    mem.map(1, 0x1000, 0x100);
    mem.map(1, 0x2000, 0x200);
    mem.map(1, 0x2100, 0x100);
    mem.map(1, 0x2200, 0x100);
    mem.map(1, 0x2300, 0x100);
    mem.map(1, 0x3000, 0x100);
    mem.map(1, 0x4000, 0x100);

    mem.write_bytes(1, 0x1000, {0xdd, 0xcc, 0xbb, 0xaa});
    auto write_utf16 = [&](uint64_t addr, const std::string& s) {
        std::vector<uint8_t> bytes;
        for (unsigned char c : s) { bytes.push_back(c); bytes.push_back(0); }
        bytes.push_back(0); bytes.push_back(0);
        mem.write_bytes(1, addr, bytes);
    };
    auto write_ascii = [&](uint64_t addr, const std::string& s) {
        std::vector<uint8_t> bytes(s.begin(), s.end());
        bytes.push_back(0);
        mem.write_bytes(1, addr, bytes);
    };
    write_utf16(0x2000, "C:\\temp\\x");
    write_ascii(0x2100, "hello");
    mem.write_bytes(1, 0x2200, {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10});
    mem.write_bytes(1, 0x3000, {0x11, 0x11, 0x22, 0x22, 0x33, 0x33});
    mem.write_bytes(1, 0x4000, {0x88, 0x77, 0x66, 0x55});
    mem.write_u64(1, 0x4008, 0x2300);
    mem.write_bytes(1, 0x4010, {0xef, 0xbe, 0xad, 0xde, 0x34, 0x12, 0x00, 0x00});
    write_utf16(0x2300, "inner");

    HookContext ctx;
    ctx.pid = 1; ctx.tid = 2; ctx.process_image = "test.exe";
    ctx.args = {0x123456789ULL, 0x1000, 0x2000, 0x2100, 0x2200, 3, 0x3000, 0x4000};
    ctx.address_space.pid = 1;
    ctx.address_space.dtb = 0x1000;
    ctx.memory = &mem;

    rt.invoke_syscall("NtTestAuto", ctx);
    check(rt.errors.empty(), "auto parsing produced no errors");
    check(rt.events.size() == 1, "auto hook emitted");
    const auto& f = rt.events[0].fields;
    check(f.at("raw") == 0x23456789ULL, "auto scalar from raw arg");
    check(f.at("deref") == 0xaabbccddULL, "auto scalar deref");
    check(f.at("name").is_string() && f.at("name").str == "C:\\temp\\x", "auto utf16 string");
    check(f.at("path").is_string() && f.at("path").str == "hello", "auto ascii string");
    check(f.at("guid").is_string() &&
          f.at("guid").str == "04030201-0605-0807-090a-0b0c0d0e0f10", "auto guid");
    check(f.at("buf").is_map() && f.at("buf").map->size() == 3 &&
          f.at("buf").map->at("0") == 0x1111ULL &&
          f.at("buf").map->at("2") == 0x3333ULL, "auto count_expr array");
    const auto& packet = *f.at("packet").map;
    check(packet.at("a") == 0x55667788ULL, "auto struct scalar field");
    check(packet.at("b").is_string() && packet.at("b").str == "inner", "auto struct ptr_to string");
    const auto& nested = *packet.at("nested").map;
    check(nested.at("x") == 0xdeadbeefULL && nested.at("y") == 0x1234ULL,
          "auto nested struct");
    check(f.find("opt_bad") == f.end(), "auto optional read failure omitted");

    // bytes_expr array sizing and max_elements cap.
    const std::string bytes_cfg = R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 2}},
      "hooks": [{
        "id": "bytes", "kind": "syscall", "syscall": "NtTestAuto", "emit": "bytes",
        "fields": [{"name": "b", "expr": "arg0", "auto": {
          "kind": "array", "elem": {"kind": "u8"},
          "bytes_expr": "arg1", "max_elements": 4, "max_bytes": 64
        }}]
      }]
    })JSON";
    auto bytes_program = compile_program_from_json(bytes_cfg);
    HookRuntime bytes_rt(bytes_program);
    TestMemory bmem;
    bmem.map(1, 0x5000, 0x20);
    bmem.write_bytes(1, 0x5000, {1, 2, 3, 4, 5, 6});
    HookContext bctx = ctx;
    bctx.memory = &bmem;
    bctx.args = {0x5000, 6};
    bytes_rt.invoke_syscall("NtTestAuto", bctx);
    check(bytes_rt.errors.empty() && bytes_rt.events.size() == 1, "bytes_expr array event");
    const auto& bval = bytes_rt.events[0].fields.at("b");
    check(bval.is_string() && bval.str == "0x01020304",
          "bytes_expr u8 array hex string capped by max_elements");

    // User-derived length is hard-capped even when config max_bytes is larger.
    const std::string cap_cfg = R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 2}},
      "hooks": [{
        "id": "cap", "kind": "syscall", "syscall": "NtTestAuto", "emit": "cap",
        "fields": [{"name": "b", "expr": "arg0", "auto": {
          "kind": "array", "elem": {"kind": "u8"},
          "bytes_expr": "arg1", "max_elements": 1024, "max_bytes": 65536
        }}]
      }]
    })JSON";
    auto cap_program = compile_program_from_json(cap_cfg);
    HookRuntime cap_rt(cap_program);
    TestMemory cmem;
    cmem.map(1, 0x6000, 0x400);
    std::vector<uint8_t> cbuf(0x400);
    for (size_t i = 0; i < cbuf.size(); ++i) cbuf[i] = static_cast<uint8_t>(i);
    cmem.write_bytes(1, 0x6000, cbuf);
    HookContext cctx = ctx;
    cctx.memory = &cmem;
    cctx.args = {0x6000, 1024};
    cap_rt.invoke_syscall("NtTestAuto", cctx);
    check(cap_rt.errors.empty() && cap_rt.events.size() == 1, "capped bytes event");
    const auto& cval = cap_rt.events[0].fields.at("b");
    check(cval.is_string() && cval.str.size() == 2 + 256 * 2,
          "user-derived array output capped at 256 bytes");

    // Non-optional read failure is an error and suppresses the event.
    const std::string bad_cfg = R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 1}},
      "hooks": [{
        "id": "bad", "kind": "syscall", "syscall": "NtTestAuto", "emit": "bad",
        "fields": [{"name": "v", "expr": "0xdeadbeef", "auto": {"kind": "u64", "deref": true}}]
      }]
    })JSON";
    auto bad_program = compile_program_from_json(bad_cfg);
    HookRuntime bad_rt(bad_program);
    bad_rt.invoke_syscall("NtTestAuto", bctx);
    auto errs = bad_rt.take_errors();
    check(bad_rt.events.empty(), "auto read failure suppresses event");
    check(errs.size() == 1 && errs[0].field == "v" &&
          errs[0].status == EvalStatus::MemoryError &&
          errs[0].read_status == ReadStatus::Unmapped &&
          errs[0].address == 0xdeadbeef, "auto read failure error details");

    // max_depth enforcement.
    const std::string depth_cfg = R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 1}},
      "hooks": [{
        "id": "depth", "kind": "syscall", "syscall": "NtTestAuto", "emit": "depth",
        "fields": [{"name": "p", "expr": "arg0", "auto": {
          "kind": "struct", "size": 4, "max_depth": 0,
          "fields": [{"name": "x", "offset": 0, "auto": {"kind": "u32"}}]
        }}]
      }]
    })JSON";
    auto depth_program = compile_program_from_json(depth_cfg);
    HookRuntime depth_rt(depth_program);
    HookContext dctx = ctx;
    dctx.memory = &bmem;
    dctx.args = {0x5000};
    depth_rt.invoke_syscall("NtTestAuto", dctx);
    errs = depth_rt.take_errors();
    check(depth_rt.events.empty() && errs.size() == 1 &&
          errs[0].error.find("max_depth") != std::string::npos, "auto max_depth enforced");

    auto expect_throw = [](const std::string& json, const char* what) {
        bool threw = false;
        try { (void)compile_program_from_json(json); } catch (const CompileError&) { threw = true; }
        check(threw, what);
    };
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtTestAuto", "emit": "x",
                 "fields": [{"name": "v", "expr": "arg0", "auto": {"kind": "bogus"}}]}]
    })JSON", "unknown auto kind rejected");
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtTestAuto", "emit": "x",
                 "fields": [{"name": "v", "expr": "arg0", "auto": {"kind": "array", "count": 2}}]}]
    })JSON", "array without elem rejected");
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtTestAuto", "emit": "x",
                 "fields": [{"name": "v", "expr": "arg0", "auto": {"kind": "array", "elem": {"kind": "u8"}}}]}]
    })JSON", "array without count/bytes rejected");
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtTestAuto", "emit": "x",
                 "fields": [{"name": "v", "type": "map", "expr": "arg0", "auto": {"kind": "u32"}}]}]
    })JSON", "auto numeric with map type rejected");
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {"NtTestAuto": {"argc": 1}},
      "hooks": [{"id": "x", "kind": "syscall", "syscall": "NtTestAuto", "emit": "x",
                 "fields": [{"name": "v", "expr": "arg0", "auto": {
                   "kind": "struct", "fields": [
                     {"name": "f", "offset": 0, "auto": {"kind": "u32"}, "ptr_to": {"kind": "ptr"}}
                   ]}}]}]
    })JSON", "struct field with both auto and ptr_to rejected");
}

void test_export_hooks() {
    const std::string cfg = R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {},
      "hooks": [{
        "id": "del", "kind": "usermode", "image": "kernel32.dll",
        "export": "DeleteFileW", "process": {"image": "test.exe"},
        "phases": ["entry"],
        "fields": [
          {"name": "path", "expr": "arg0", "optional": true,
           "auto": {"kind": "utf16", "max_string": 64}}
        ],
        "emit": "api"
      }]
    })JSON";
    auto program = compile_program_from_json(cfg);
    check(program.hooks.at(0).export_name &&
          *program.hooks.at(0).export_name == "DeleteFileW" &&
          !program.hooks.at(0).rva, "export hook compiled without rva");
    HookRuntime rt(program);
    TestMemory mem;
    mem.map(1, 0x7000, 0x40);
    std::string s = "C:\\x";
    std::vector<uint8_t> bytes;
    for (unsigned char c : s) { bytes.push_back(c); bytes.push_back(0); }
    bytes.push_back(0); bytes.push_back(0);
    mem.write_bytes(1, 0x7000, bytes);

    HookContext ctx;
    ctx.pid = 1; ctx.tid = 2; ctx.process_image = "test.exe";
    ctx.args = {0x7000};
    ctx.address_space.pid = 1;
    ctx.address_space.dtb = 0x1000;
    ctx.memory = &mem;

    check(!rt.usermode_requirements_symbol("DeleteFileW", "other.exe"),
          "export requirements filtered by process image");
    auto req = rt.usermode_requirements_symbol("DeleteFileW", "test.exe");
    check(req && req->argc == 1, "export requirements symbol");
    rt.invoke_usermode_export("DeleteFileW", ctx);
    check(rt.errors.empty() && rt.events.size() == 1 &&
          rt.events[0].event == "api" &&
          rt.events[0].fields.at("path").is_string() &&
          rt.events[0].fields.at("path").str == "C:\\x", "export hook auto parsed");

    auto expect_throw = [](const std::string& json, const char* what) {
        bool threw = false;
        try { (void)compile_program_from_json(json); } catch (const CompileError&) { threw = true; }
        check(threw, what);
    };
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {},
      "hooks": [{"id": "x", "kind": "usermode", "image": "kernel32.dll",
                 "export": "DeleteFileW", "rva": 1, "emit": "x"}]
    })JSON", "export with rva rejected");
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {},
      "hooks": [{"id": "x", "kind": "usermode", "image": "kernel32.dll",
                 "export": "DeleteFileW", "emit": "x",
                 "retroactive": {"enabled": true, "filter": {"image": "test.exe"}}}]
    })JSON", "export retroactive rejected");
}

void test_auto_syscall_args() {
    const std::string cfg = R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {},
      "hooks": [{
        "id": "auto", "kind": "syscall", "syscall": "NtAutoTest",
        "auto_args": true, "emit": "auto_args"
      }]
    })JSON";
    auto program = compile_program_from_json(cfg);
    check(program.hooks.at(0).auto_args, "auto_args compiled");
    check(program.hooks.at(0).entry_phase && program.hooks.at(0).has_return,
          "auto_args defaults to entry and return phases");

    HookRuntime rt(program);
    HookContext ctx;
    ctx.pid = 1; ctx.tid = 2; ctx.process_image = "test.exe";
    bool saw_entry = false;
    bool saw_return = false;
    ctx.auto_syscall_args = [&saw_entry, &saw_return](bool is_return) -> std::optional<FieldMap> {
        if (is_return)
            saw_return = true;
        else
            saw_entry = true;
        FieldMap fields;
        fields["phase"] = FieldValue::make_string(is_return ? "return" : "entry");
        fields["value"] = FieldValue::make_uint(is_return ? 7 : 3);
        return fields;
    };
    auto pending = rt.invoke_syscall("NtAutoTest", ctx);
    check(rt.errors.empty() && rt.events.empty() && pending.size() == 1 &&
          !saw_entry && !saw_return,
          "auto_args return hook emits only on return");
    ctx.ret = 0;
    rt.complete_return(pending.at(0), ctx);
    check(rt.errors.empty() && rt.events.size() == 1 &&
          rt.events[0].phase == "return" &&
          rt.events[0].fields.at("phase").is_string() &&
          rt.events[0].fields.at("phase").str == "return" &&
          rt.events[0].fields.at("value") == 7 && saw_return && !saw_entry,
          "auto_args return event");

    auto expect_throw = [](const std::string& json, const char* what) {
        bool threw = false;
        try { (void)compile_program_from_json(json); } catch (const CompileError&) { threw = true; }
        check(threw, what);
    };
    expect_throw(R"JSON({
      "version": 2, "profile": "p", "layouts": {}, "modules": {},
      "syscalls": {},
      "hooks": [{"id": "x", "kind": "usermode", "image": "kernel32.dll",
                 "export": "DeleteFileW", "auto_args": true, "emit": "x"}]
    })JSON", "auto_args rejected on usermode");
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2) {
        try {
            (void)compile_config(argv[1]);
            std::cout << "HOOKDSL_CONFIG_OK\n";
            return 0;
        } catch (const std::exception& e) {
            std::cerr << "HOOKDSL_CONFIG_FAILED: " << e.what() << "\n";
            return 1;
        }
    }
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
        test_auto_parsing();
        test_export_hooks();
        test_auto_syscall_args();
        std::cout << "HOOKDSL_CHECK_OK\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "HOOKDSL_CHECK_FAILED: " << e.what() << "\n";
        return 1;
    }
}
