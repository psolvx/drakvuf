use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::Path;
use windows_metadata::reader::{HasAttributes, TypeCategory, TypeDef, TypeIndex};
use windows_metadata::*;

const PTR_SIZE: u64 = 8;

#[derive(Clone, Debug, Default)]
struct Auto {
    kind: String,
    deref: bool,
    size: Option<u64>,
    count: Option<u64>,
    count_expr: Option<String>,
    bytes_expr: Option<String>,
    max_depth: Option<u32>,
    max_elements: Option<u32>,
    max_bytes: Option<u32>,
    max_string: Option<u32>,
    elem: Option<Box<Auto>>,
    fields: Vec<FieldOut>,
}

#[derive(Clone, Debug)]
struct FieldOut {
    name: String,
    offset: u64,
    optional: bool,
    auto: Option<Auto>,
    ptr_to: Option<Auto>,
}

impl Auto {
    fn scalar(kind: &str) -> Self {
        Self { kind: kind.to_string(), ..Default::default() }
    }
    fn ptr() -> Self {
        Self::scalar("ptr")
    }
    fn handle() -> Self {
        Self::scalar("handle")
    }
    fn guid() -> Self {
        Self::scalar("guid")
    }
    fn string(utf16: bool) -> Self {
        Self::scalar(if utf16 { "utf16" } else { "ascii" })
    }
    fn struct_desc(size: u64, fields: Vec<FieldOut>) -> Self {
        Self {
            kind: "struct".to_string(),
            size: Some(size),
            max_depth: Some(3),
            max_bytes: Some(65536),
            fields,
            ..Default::default()
        }
    }
    fn array(elem: Auto) -> Self {
        Self {
            kind: "array".to_string(),
            elem: Some(Box::new(elem)),
            max_depth: Some(3),
            max_elements: Some(256),
            max_bytes: Some(65536),
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Layout {
    size: u64,
    align: u64,
}

impl Layout {
    fn new(size: u64, align: u64) -> Self {
        Self { size, align: align.max(1) }
    }
}

#[derive(Clone)]
struct Resolved {
    auto: Auto,
    layout: Layout,
    pointer_target: bool,
}

fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 {
        return v;
    }
    (v + a - 1) & !(a - 1)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn write_auto(out: &mut String, auto: &Auto) {
    out.push('{');
    out.push_str(&format!("\"kind\":\"{}\"", json_escape(&auto.kind)));
    if auto.deref {
        out.push_str(",\"deref\":true");
    }
    if let Some(v) = auto.size {
        out.push_str(&format!(",\"size\":{v}"));
    }
    if let Some(v) = auto.count {
        out.push_str(&format!(",\"count\":{v}"));
    }
    if let Some(v) = &auto.count_expr {
        out.push_str(&format!(",\"count_expr\":\"{}\"", json_escape(v)));
    }
    if let Some(v) = &auto.bytes_expr {
        out.push_str(&format!(",\"bytes_expr\":\"{}\"", json_escape(v)));
    }
    if let Some(v) = auto.max_depth {
        out.push_str(&format!(",\"max_depth\":{v}"));
    }
    if let Some(v) = auto.max_elements {
        out.push_str(&format!(",\"max_elements\":{v}"));
    }
    if let Some(v) = auto.max_bytes {
        out.push_str(&format!(",\"max_bytes\":{v}"));
    }
    if let Some(v) = auto.max_string {
        out.push_str(&format!(",\"max_string\":{v}"));
    }
    if let Some(elem) = &auto.elem {
        out.push_str(",\"elem\":");
        write_auto(out, elem);
    }
    if !auto.fields.is_empty() || auto.kind == "struct" {
        out.push_str(",\"fields\":[");
        for (i, field) in auto.fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":\"{}\",\"offset\":{}",
                json_escape(&field.name),
                field.offset
            ));
            if field.optional {
                out.push_str(",\"optional\":true");
            }
            if let Some(ptr_to) = &field.ptr_to {
                out.push_str(",\"ptr_to\":");
                write_auto(out, ptr_to);
            } else if let Some(a) = &field.auto {
                out.push_str(",\"auto\":");
                write_auto(out, a);
            }
            out.push('}');
        }
        out.push(']');
    }
    out.push('}');
}

fn write_field(out: &mut String, name: &str, expr: &str, optional: bool, auto: &Auto) {
    out.push_str(&format!("{{\"name\":\"{}\",\"expr\":\"{}\"", json_escape(name), json_escape(expr)));
    if optional {
        out.push_str(",\"optional\":true");
    }
    out.push_str(",\"auto\":");
    write_auto(out, auto);
    out.push('}');
}

fn value_to_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Bool(v) => Some(*v as i64),
        Value::U8(v) => Some(*v as i64),
        Value::I8(v) => Some(*v as i64),
        Value::U16(v) => Some(*v as i64),
        Value::I16(v) => Some(*v as i64),
        Value::U32(v) => Some(*v as i64),
        Value::I32(v) => Some(*v as i64),
        Value::U64(v) => i64::try_from(*v).ok(),
        Value::I64(v) => Some(*v),
        _ => None,
    }
}

fn attr_number<'a, T: HasAttributes<'a>>(item: &T, attr: &str, key: &str) -> Option<i64> {
    let a = item.find_attribute(attr)?;
    for (k, v) in a.value() {
        if k == key {
            return value_to_i64(&v);
        }
    }
    None
}

fn handle_name(name: &str) -> bool {
    matches!(
        name,
        "HANDLE" | "HWND" | "HKEY" | "HINSTANCE" | "HMODULE" | "HDC" | "HBRUSH"
            | "HFONT" | "HMENU" | "HICON" | "HCURSOR" | "HDESK" | "HWINSTA"
            | "SC_HANDLE" | "SERVICE_STATUS_HANDLE" | "SOCKET" | "HMONITOR"
            | "HGLOBAL" | "HLOCAL" | "HRSRC" | "HGDIOBJ" | "HPEN" | "HBITMAP"
            | "HRGN" | "HCRYPTPROV" | "HCRYPTKEY" | "HCRYPTHASH" | "HINTERNET"
            | "PSID" | "PACL" | "PSECURITY_DESCRIPTOR" | "HHOOK" | "HACCEL"
            | "HDROP" | "HCOLORSPACE" | "HPALETTE" | "HCATADMIN"
    )
}

fn wide_string_name(name: &str) -> bool {
    matches!(
        name,
        "PWSTR" | "PCWSTR" | "LPWSTR" | "LPCWSTR" | "PWCHAR" | "LPWCSTR" | "BSTR"
    )
}

fn ascii_string_name(name: &str) -> bool {
    matches!(
        name,
        "PSTR" | "PCSTR" | "LPSTR" | "LPCSTR" | "PCHAR" | "PCCH" | "PBYTE"
    )
}

fn scalar_alias(name: &str, unicode: bool) -> Option<&'static str> {
    let n = name;
    let out = match n {
        "UINT8" | "BYTE" | "UCHAR" | "CHAR" | "BOOLEAN" => Some("u8"),
        "INT8" => Some("i8"),
        "UINT16" | "WORD" | "WCHAR" | "USHORT" | "SHORT" | "ATOM" => Some("u16"),
        "INT16" => Some("i16"),
        "UINT32" | "DWORD" | "DWORD32" | "ULONG" | "UINT" | "BOOL" | "HRESULT"
        | "WIN32_ERROR" | "LSTATUS" | "ERROR_CODE" | "LANGID" | "LCID" | "COLORREF"
        | "REG_VALUE_TYPE" | "REG_SAM_FLAGS" | "FINDEX_INFO_LEVELS"
        | "FINDEX_SEARCH_OPS" | "THREADINFOCLASS" | "ULONG_PTR" => Some("u32"),
        "INT32" | "LONG" | "INT" | "LONG32" | "NTSTATUS" => Some("i32"),
        "UINT64" | "DWORD64" | "ULONGLONG" | "QWORD" | "LARGE_INTEGER" => Some("u64"),
        "INT64" | "LONGLONG" => Some("i64"),
        "SIZE_T" | "SSIZE_T" | "UINT_PTR" | "LONG_PTR" | "INT_PTR" | "DWORD_PTR"
        | "LPARAM" | "WPARAM" | "LRESULT" | "HANDLE_PTR" => Some("ptr"),
        "LPCTSTR" | "LPTSTR" | "PCTSTR" | "PTSTR" => Some(if unicode { "utf16" } else { "ascii" }),
        _ => None,
    };
    out
}

fn struct_desc_for(
    index: &TypeIndex,
    def: TypeDef<'_>,
    unicode: bool,
    depth: usize,
    stack: &mut HashSet<(String, String)>,
) -> (Auto, Layout) {
    let ns = def.namespace().to_string();
    let name = def.name().to_string();
    let key = (ns, name);
    if stack.contains(&key) || depth > 3 {
        return (Auto::ptr(), Layout::new(PTR_SIZE, PTR_SIZE));
    }
    let explicit = def.flags().contains(TypeAttributes::ExplicitLayout);
    let class_size = def.class_layout().map(|c| c.class_size() as u64).unwrap_or(0);
    let pack = def
        .class_layout()
        .map(|c| c.packing_size() as u64)
        .filter(|p| *p > 0)
        .unwrap_or(PTR_SIZE);

    stack.insert(key.clone());
    let mut offset = 0u64;
    let mut max_align = 1u64;
    let mut fields = Vec::new();
    let mut seen = HashSet::new();

    for f in def.fields() {
        let flags = f.flags();
        if flags.contains(FieldAttributes::Static) || flags.contains(FieldAttributes::Literal) {
            continue;
        }
        let mut fname = f.name().to_string();
        if fname.is_empty() {
            fname = format!("field_{}", fields.len());
        }
        while !seen.insert(fname.clone()) {
            fname.push('_');
        }
        let fr = resolve_type(index, &f.ty(), unicode, depth + 1, stack);
        let align = fr.layout.align.max(1).min(pack.max(1));
        let field_offset = align_up(offset, align);
        let field_layout = fr.layout;
        let field = if fr.pointer_target {
            FieldOut {
                name: fname,
                offset: field_offset,
                optional: true,
                auto: None,
                ptr_to: Some(fr.auto),
            }
        } else {
            FieldOut {
                name: fname,
                offset: field_offset,
                optional: false,
                auto: Some(fr.auto),
                ptr_to: None,
            }
        };
        fields.push(field);
        offset = field_offset + field_layout.size.max(1);
        max_align = max_align.max(align);
    }
    stack.remove(&key);

    if explicit {
        let size = if class_size > 0 {
            class_size
        } else {
            align_up(offset, max_align.min(pack.max(1)))
        };
        return (Auto::struct_desc(size, Vec::new()), Layout::new(size, max_align.min(pack.max(1))));
    }

    let align = max_align.min(pack.max(1)).max(1);
    let mut size = align_up(offset, align);
    if class_size > 0 && class_size >= size {
        size = class_size;
    }
    let auto = Auto::struct_desc(size, fields);
    (auto, Layout::new(size, align))
}

fn resolve_type(
    index: &TypeIndex,
    ty: &Type,
    unicode: bool,
    depth: usize,
    stack: &mut HashSet<(String, String)>,
) -> Resolved {
    let ptr_layout = Layout::new(PTR_SIZE, PTR_SIZE);
    match ty {
        Type::U8 => Resolved { auto: Auto::scalar("u8"), layout: Layout::new(1, 1), pointer_target: false },
        Type::I8 => Resolved { auto: Auto::scalar("i8"), layout: Layout::new(1, 1), pointer_target: false },
        Type::U16 | Type::Char => Resolved { auto: Auto::scalar("u16"), layout: Layout::new(2, 2), pointer_target: false },
        Type::I16 => Resolved { auto: Auto::scalar("i16"), layout: Layout::new(2, 2), pointer_target: false },
        Type::U32 => Resolved { auto: Auto::scalar("u32"), layout: Layout::new(4, 4), pointer_target: false },
        Type::I32 => Resolved { auto: Auto::scalar("i32"), layout: Layout::new(4, 4), pointer_target: false },
        Type::U64 => Resolved { auto: Auto::scalar("u64"), layout: Layout::new(8, 8), pointer_target: false },
        Type::I64 => Resolved { auto: Auto::scalar("i64"), layout: Layout::new(8, 8), pointer_target: false },
        Type::Bool => Resolved { auto: Auto::scalar("bool"), layout: Layout::new(1, 1), pointer_target: false },
        Type::F32 => Resolved { auto: Auto::scalar("u32"), layout: Layout::new(4, 4), pointer_target: false },
        Type::F64 => Resolved { auto: Auto::scalar("u64"), layout: Layout::new(8, 8), pointer_target: false },
        Type::ISize | Type::USize | Type::Void | Type::String | Type::Object | Type::AttributeEnum | Type::Generic(_) => {
            Resolved { auto: Auto::ptr(), layout: ptr_layout, pointer_target: false }
        }
        Type::Name(tn) => {
            let name = tn.name.as_str();
            if tn.namespace == "System" && name == "Guid" {
                return Resolved { auto: Auto::guid(), layout: Layout::new(16, 8), pointer_target: false };
            }
            if handle_name(name) {
                return Resolved { auto: Auto::handle(), layout: ptr_layout, pointer_target: false };
            }
            if wide_string_name(name) {
                return Resolved { auto: Auto::string(true), layout: ptr_layout, pointer_target: true };
            }
            if ascii_string_name(name) {
                return Resolved { auto: Auto::string(false), layout: ptr_layout, pointer_target: true };
            }
            if name == "GUID" || name == "IID" || name == "CLSID" {
                return Resolved { auto: Auto::guid(), layout: Layout::new(16, 8), pointer_target: false };
            }
            if let Some(kind) = scalar_alias(name, unicode) {
                let layout = match kind {
                    "u8" | "i8" => Layout::new(1, 1),
                    "u16" | "i16" => Layout::new(2, 2),
                    "u32" | "i32" => Layout::new(4, 4),
                    "u64" | "i64" => Layout::new(8, 8),
                    "ptr" => ptr_layout,
                    "utf16" | "ascii" => ptr_layout,
                    _ => Layout::new(4, 4),
                };
                let pointer_target = kind == "utf16" || kind == "ascii";
                return Resolved { auto: Auto::scalar(kind), layout, pointer_target };
            }

            for def in index.get(&tn.namespace, name) {
                if def.has_attribute("NativeTypedefAttribute") {
                    if let Some(value_field) = def.fields().find(|f| f.name() == "Value") {
                        return resolve_type(index, &value_field.ty(), unicode, depth, stack);
                    }
                }
                if def.category() == TypeCategory::Enum {
                    return Resolved { auto: Auto::scalar("u32"), layout: Layout::new(4, 4), pointer_target: false };
                }
                if def.category() == TypeCategory::Struct {
                    let (auto, layout) = struct_desc_for(index, def, unicode || def.has_attribute("UnicodeAttribute"), depth, stack);
                    return Resolved { auto, layout, pointer_target: false };
                }
            }
            Resolved { auto: Auto::ptr(), layout: ptr_layout, pointer_target: false }
        }
        Type::PtrMut(inner, ptrs) | Type::PtrConst(inner, ptrs) => {
            if *ptrs != 1 {
                return Resolved { auto: Auto::ptr(), layout: ptr_layout, pointer_target: false };
            }
            if matches!(**inner, Type::Void) {
                return Resolved { auto: Auto::ptr(), layout: ptr_layout, pointer_target: false };
            }
            let inner_res = resolve_type(index, inner, unicode, depth + 1, stack);
            if inner_res.pointer_target {
                return Resolved { auto: Auto::ptr(), layout: ptr_layout, pointer_target: false };
            }
            match inner_res.auto.kind.as_str() {
                "struct" | "array" | "guid" | "ascii" | "utf16" => Resolved {
                    auto: inner_res.auto,
                    layout: ptr_layout,
                    pointer_target: true,
                },
                _ => {
                    let mut auto = inner_res.auto;
                    auto.deref = true;
                    Resolved { auto, layout: ptr_layout, pointer_target: true }
                }
            }
        }
        Type::RefMut(inner) | Type::RefConst(inner) => {
            let inner_res = resolve_type(index, inner, unicode, depth + 1, stack);
            if inner_res.pointer_target {
                return Resolved { auto: Auto::ptr(), layout: ptr_layout, pointer_target: false };
            }
            let mut auto = inner_res.auto;
            match auto.kind.as_str() {
                "struct" | "array" | "guid" | "ascii" | "utf16" => {}
                _ => auto.deref = true,
            }
            Resolved { auto, layout: ptr_layout, pointer_target: true }
        }
        Type::ArrayFixed(inner, len) => {
            let er = resolve_type(index, inner, unicode, depth + 1, stack);
            let elem_size = er.layout.size.max(1);
            let count = *len as u64;
            let mut auto = Auto::array(er.auto);
            auto.count = Some(count);
            auto.count_expr = None;
            auto.bytes_expr = None;
            auto.max_elements = Some(count.min(4096) as u32);
            Resolved {
                auto,
                layout: Layout::new(elem_size * count, er.layout.align.max(1)),
                pointer_target: false,
            }
        }
        Type::Array(_) | Type::ArrayRef(_) => {
            Resolved { auto: Auto::ptr(), layout: ptr_layout, pointer_target: false }
        }
    }
}

fn param_auto(
    index: &TypeIndex,
    ty: &Type,
    unicode: bool,
    bytes_param: Option<usize>,
    count_param: Option<usize>,
) -> (Auto, bool) {
    let mut stack = HashSet::new();
    match ty {
        Type::PtrMut(inner, 1) | Type::PtrConst(inner, 1) => {
            if matches!(**inner, Type::Void) {
                if bytes_param.is_some() || count_param.is_some() {
                    let mut auto = Auto::array(Auto::scalar("u8"));
                    auto.max_bytes = Some(auto.max_bytes.unwrap_or(65536).min(256));
                    if let Some(idx) = bytes_param {
                        auto.bytes_expr = Some(format!("arg{idx}"));
                    } else if let Some(idx) = count_param {
                        auto.count_expr = Some(format!("arg{idx}"));
                    }
                    return (auto, true);
                }
                return (Auto::ptr(), true);
            }
            let inner_res = resolve_type(index, inner, unicode, 0, &mut stack);
            if bytes_param.is_some() || count_param.is_some() {
                let elem = if inner_res.pointer_target {
                    Auto::ptr()
                } else {
                    inner_res.auto.clone()
                };
                let mut auto = Auto::array(elem);
                auto.max_bytes = Some(auto.max_bytes.unwrap_or(65536).min(256));
                if let Some(idx) = bytes_param {
                    auto.bytes_expr = Some(format!("arg{idx}"));
                } else if let Some(idx) = count_param {
                    auto.count_expr = Some(format!("arg{idx}"));
                }
                return (auto, true);
            }
            if inner_res.pointer_target {
                return (Auto::ptr(), true);
            }
            match inner_res.auto.kind.as_str() {
                "struct" | "array" | "guid" | "ascii" | "utf16" => (inner_res.auto, true),
                _ => {
                    let mut auto = inner_res.auto;
                    auto.deref = true;
                    (auto, true)
                }
            }
        }
        Type::PtrMut(_, _) | Type::PtrConst(_, _) => (Auto::ptr(), true),
        Type::RefMut(inner) | Type::RefConst(inner) => {
            let inner_res = resolve_type(index, inner, unicode, 0, &mut stack);
            if inner_res.pointer_target {
                return (Auto::ptr(), true);
            }
            match inner_res.auto.kind.as_str() {
                "struct" | "array" | "guid" | "ascii" | "utf16" => (inner_res.auto, true),
                _ => {
                    let mut auto = inner_res.auto;
                    auto.deref = true;
                    (auto, true)
                }
            }
        }
        _ => {
            let r = resolve_type(index, ty, unicode, 0, &mut stack);
            if r.pointer_target {
                (r.auto, true)
            } else if matches!(r.auto.kind.as_str(), "struct" | "array" | "guid" | "ascii" | "utf16") {
                (Auto::ptr(), false)
            } else {
                (r.auto, false)
            }
        }
    }
}

fn csv_fallback_auto(csv_type: &str, unicode: bool) -> (Auto, bool) {
    let t = csv_type.to_ascii_lowercase();
    if matches!(t.as_str(), "lpwstr" | "lpcwstr" | "pcwstr" | "pwstr" | "pwchar" | "wchar_t" | "bstr")
        || (unicode && matches!(t.as_str(), "lptstr" | "lpctstr" | "pctstr"))
    {
        return (Auto::string(true), true);
    }
    if matches!(t.as_str(), "lpstr" | "lpcstr" | "pstr" | "pcstr" | "pchar" | "char")
        || (!unicode && matches!(t.as_str(), "lptstr" | "lpctstr" | "pctstr"))
    {
        return (Auto::string(false), true);
    }
    if matches!(t.as_str(), "handle" | "hkey" | "hwnd" | "phandle" | "phkey") {
        return (Auto::handle(), t == "phandle" || t == "phkey");
    }
    if matches!(t.as_str(), "lpdword" | "pdword" | "pulong" | "lpulong" | "lpdword_ptr") {
        let mut a = Auto::scalar("u32");
        a.deref = true;
        return (a, true);
    }
    if t == "refiid" || t == "refclsid" || t == "guid" {
        return (Auto::guid(), false);
    }
    (Auto::ptr(), true)
}


fn auto_field(name: &str, expr: &str, optional: bool, auto: Auto) -> (String, String, bool, Auto) {
    (name.to_string(), expr.to_string(), optional, auto)
}

fn deref_auto(kind: &str) -> Auto {
    let mut a = Auto::scalar(kind);
    a.deref = true;
    a
}

fn byte_array(bytes_expr: &str) -> Auto {
    let mut a = Auto::array(Auto::scalar("u8"));
    a.bytes_expr = Some(bytes_expr.to_string());
    a.max_bytes = Some(256);
    a
}

fn struct_field(name: &str, offset: u64, optional: bool, auto: Option<Auto>, ptr_to: Option<Auto>) -> FieldOut {
    FieldOut {
        name: name.to_string(),
        offset,
        optional,
        auto,
        ptr_to,
    }
}

fn unicode_string_auto() -> Auto {
    Auto::struct_desc(
        16,
        vec![
            struct_field("Length", 0, false, Some(Auto::scalar("u16")), None),
            struct_field("MaximumLength", 2, false, Some(Auto::scalar("u16")), None),
            struct_field("Buffer", 8, true, None, Some(Auto::string(true))),
        ],
    )
}

fn ansi_string_auto() -> Auto {
    Auto::struct_desc(
        16,
        vec![
            struct_field("Length", 0, false, Some(Auto::scalar("u16")), None),
            struct_field("MaximumLength", 2, false, Some(Auto::scalar("u16")), None),
            struct_field("Buffer", 8, true, None, Some(Auto::string(false))),
        ],
    )
}

fn context_auto() -> Auto {
    Auto::struct_desc(
        0x500,
        vec![
            struct_field("rcx", 0x80, true, Some(Auto::ptr()), None),
            struct_field("rip", 0xf8, true, Some(Auto::ptr()), None),
        ],
    )
}

fn exception_record_auto() -> Auto {
    Auto::struct_desc(
        152,
        vec![
            struct_field("ExceptionCode", 0, false, Some(Auto::scalar("u32")), None),
            struct_field("ExceptionFlags", 4, false, Some(Auto::scalar("u32")), None),
            struct_field("ExceptionRecord", 8, true, Some(Auto::ptr()), None),
            struct_field("ExceptionAddress", 16, true, Some(Auto::ptr()), None),
            struct_field("NumberParameters", 24, false, Some(Auto::scalar("u32")), None),
        ],
    )
}

fn process_information_auto() -> Auto {
    Auto::struct_desc(
        24,
        vec![
            struct_field("hProcess", 0, true, Some(Auto::handle()), None),
            struct_field("hThread", 8, true, Some(Auto::handle()), None),
            struct_field("dwProcessId", 16, false, Some(Auto::scalar("u32")), None),
            struct_field("dwThreadId", 20, false, Some(Auto::scalar("u32")), None),
        ],
    )
}

fn client_id_auto() -> Auto {
    Auto::struct_desc(
        16,
        vec![
            struct_field("UniqueProcess", 0, true, Some(Auto::handle()), None),
            struct_field("UniqueThread", 8, true, Some(Auto::handle()), None),
        ],
    )
}

fn rtl_user_process_information_auto() -> Auto {
    Auto::struct_desc(
        48,
        vec![
            struct_field("ProcessHandle", 0, true, Some(Auto::handle()), None),
            struct_field("ThreadHandle", 8, true, Some(Auto::handle()), None),
            struct_field("UniqueProcess", 16, true, Some(Auto::handle()), None),
            struct_field("UniqueThread", 24, true, Some(Auto::handle()), None),
        ],
    )
}

fn manual_hook_fields(dll: &str, func: &str) -> Option<Vec<(String, String, bool, Auto)>> {
    let d = dll.to_ascii_lowercase();
    let mut out = Vec::new();
    match (d.as_str(), func) {
        ("ntdll.dll", "LdrLoadDll") => {
            out.push(auto_field("PathToFile", "arg0", true, Auto::string(true)));
            out.push(auto_field("Flags", "arg1", true, deref_auto("u32")));
            out.push(auto_field("ModuleFileName", "arg2", false, unicode_string_auto()));
            out.push(auto_field("ModuleHandle", "arg3", true, deref_auto("handle")));
        }
        ("kernel32.dll", "CreateProcessInternalW") => {
            out.push(auto_field("hToken", "arg0", true, Auto::handle()));
            out.push(auto_field("lpApplicationName", "arg1", true, Auto::string(true)));
            out.push(auto_field("lpCommandLine", "arg2", true, Auto::string(true)));
            out.push(auto_field("lpProcessAttributes", "arg3", true, Auto::ptr()));
            out.push(auto_field("lpThreadAttributes", "arg4", true, Auto::ptr()));
            out.push(auto_field("bInheritHandles", "arg5", false, Auto::scalar("bool")));
            out.push(auto_field("dwCreationFlags", "arg6", false, Auto::scalar("u32")));
            out.push(auto_field("lpEnvironment", "arg7", true, Auto::ptr()));
            out.push(auto_field("lpCurrentDirectory", "arg8", true, Auto::string(true)));
            out.push(auto_field("lpStartupInfo", "arg9", true, Auto::ptr()));
            out.push(auto_field("lpProcessInformation", "arg10", true, process_information_auto()));
            out.push(auto_field("hNewToken", "arg11", true, deref_auto("handle")));
        }
        ("jscript.dll", "COleScript_ParseScriptText") => {
            out.push(auto_field("Arg0", "arg0", true, Auto::ptr()));
            out.push(auto_field("Arg1", "arg1", true, Auto::string(true)));
            for i in 2..10 {
                out.push(auto_field(&format!("Arg{i}"), &format!("arg{i}"), true, Auto::ptr()));
            }
        }
        ("jscript.dll", "JsEval") => {
            out.push(auto_field("Arg0", "arg0", true, Auto::ptr()));
            out.push(auto_field("Arg1", "arg1", true, Auto::ptr()));
            out.push(auto_field("Arg2", "arg2", true, Auto::ptr()));
            out.push(auto_field("Arg3", "arg3", false, Auto::scalar("u32")));
            out.push(auto_field("Arg4", "arg4", false, Auto::scalar("u32")));
        }
        ("mshtml.dll", "CDocument_write") => {
            out.push(auto_field("this_", "arg0", true, Auto::ptr()));
            out.push(auto_field("psa", "arg1", true, Auto::ptr()));
        }
        ("ntdll.dll", "RtlDispatchException") => {
            out.push(auto_field("ExceptionRecord", "arg0", true, exception_record_auto()));
            out.push(auto_field("ContextRecord", "arg1", true, context_auto()));
        }
        ("kernelbase.dll", "MoveFileWithProgressTransactedW")
        | ("kernel32.dll", "MoveFileWithProgressTransactedW") => {
            out.push(auto_field("lpExistingFileName", "arg0", true, Auto::string(true)));
            out.push(auto_field("lpNewFileName", "arg1", true, Auto::string(true)));
            out.push(auto_field("lpProgressRoutine", "arg2", true, Auto::ptr()));
            out.push(auto_field("lpData", "arg3", true, Auto::ptr()));
            out.push(auto_field("dwFlags", "arg4", false, Auto::scalar("u32")));
            out.push(auto_field("hTransaction", "arg5", true, Auto::handle()));
        }
        ("ntdll.dll", "RtlCreateUserProcess") => {
            out.push(auto_field("NtImagePathName", "arg0", true, unicode_string_auto()));
            out.push(auto_field("Attributes", "arg1", false, Auto::scalar("u32")));
            out.push(auto_field("ProcessParameters", "arg2", true, Auto::ptr()));
            out.push(auto_field("ProcessSecurityDescriptor", "arg3", true, Auto::ptr()));
            out.push(auto_field("ThreadSecurityDescriptor", "arg4", true, Auto::ptr()));
            out.push(auto_field("ParentProcess", "arg5", true, Auto::handle()));
            out.push(auto_field("InheritHandles", "arg6", false, Auto::scalar("bool")));
            out.push(auto_field("DebugPort", "arg7", true, Auto::handle()));
            out.push(auto_field("ExceptionPort", "arg8", true, Auto::handle()));
            out.push(auto_field("ProcessInformation", "arg9", true, rtl_user_process_information_auto()));
        }
        ("ntdll.dll", "DbgUiWaitStateChange") => {
            out.push(auto_field("StateChange", "arg0", true, Auto::ptr()));
            out.push(auto_field("Timeout", "arg1", true, deref_auto("i64")));
        }
        ("msvcrt.dll", "system") => {
            out.push(auto_field("Command", "arg0", true, Auto::string(false)));
        }
        ("ntdll.dll", "RtlCreateUserThread") => {
            out.push(auto_field("ProcessHandle", "arg0", true, Auto::handle()));
            out.push(auto_field("ThreadSecurityDescriptor", "arg1", true, Auto::ptr()));
            out.push(auto_field("CreateSuspended", "arg2", false, Auto::scalar("bool")));
            out.push(auto_field("ZeroBits", "arg3", false, Auto::scalar("u32")));
            out.push(auto_field("MaximumStackSize", "arg4", true, Auto::ptr()));
            out.push(auto_field("CommittedStackSize", "arg5", true, Auto::ptr()));
            out.push(auto_field("StartAddress", "arg6", true, Auto::ptr()));
            out.push(auto_field("Parameter", "arg7", true, Auto::ptr()));
            out.push(auto_field("ThreadHandle", "arg8", true, deref_auto("handle")));
            out.push(auto_field("ClientId", "arg9", true, client_id_auto()));
        }
        ("ntdll.dll", "LdrGetDllHandle") => {
            out.push(auto_field("DllPath", "arg0", true, Auto::string(true)));
            out.push(auto_field("DllCharacteristics", "arg1", true, deref_auto("u32")));
            out.push(auto_field("DllName", "arg2", false, unicode_string_auto()));
            out.push(auto_field("DllHandle", "arg3", true, deref_auto("handle")));
        }
        ("ntdll.dll", "LdrGetProcedureAddress") => {
            out.push(auto_field("ModuleHandle", "arg0", true, Auto::handle()));
            out.push(auto_field("ProcedureName", "arg1", true, ansi_string_auto()));
            out.push(auto_field("ProcedureNumber", "arg2", false, Auto::scalar("u16")));
            out.push(auto_field("ProcedureAddress", "arg3", true, deref_auto("ptr")));
        }
        ("ntdll.dll", "RtlDecompressBuffer") => {
            out.push(auto_field("CompressionFormat", "arg0", false, Auto::scalar("u16")));
            out.push(auto_field("UncompressedBuffer", "arg1", true, byte_array("deref_u32(arg5)")));
            out.push(auto_field("UncompressedBufferSize", "arg2", false, Auto::scalar("u32")));
            out.push(auto_field("CompressedBuffer", "arg3", true, byte_array("arg4")));
            out.push(auto_field("CompressedBufferSize", "arg4", false, Auto::scalar("u32")));
            out.push(auto_field("FinalUncompressedSize", "arg5", true, deref_auto("u32")));
        }
        ("ntdll.dll", "RtlCompressBuffer") => {
            out.push(auto_field("CompressionFormat", "arg0", false, Auto::scalar("u16")));
            out.push(auto_field("UncompressedBuffer", "arg1", true, byte_array("arg2")));
            out.push(auto_field("UncompressedBufferSize", "arg2", false, Auto::scalar("u32")));
            out.push(auto_field("CompressedBuffer", "arg3", true, byte_array("deref_u32(arg6)")));
            out.push(auto_field("CompressedBufferSize", "arg4", false, Auto::scalar("u32")));
            out.push(auto_field("UncompressedChunkSize", "arg5", false, Auto::scalar("u32")));
            out.push(auto_field("FinalCompressedSize", "arg6", true, deref_auto("u32")));
            out.push(auto_field("WorkSpace", "arg7", true, Auto::ptr()));
        }
        ("setupapi.dll", "IsUserAdmin") => {}
        ("pstorec.dll", "PStoreCreateInstance") => {
            out.push(auto_field("ppProvider", "arg0", true, deref_auto("ptr")));
            out.push(auto_field("pProviderID", "arg1", true, Auto::ptr()));
            out.push(auto_field("pReserved", "arg2", true, Auto::ptr()));
            out.push(auto_field("dwFlags", "arg3", false, Auto::scalar("u32")));
        }
        ("mswsock.dll", "ConnectEx") => {
            out.push(auto_field("s", "arg0", false, Auto::handle()));
            out.push(auto_field("name", "arg1", true, byte_array("arg2")));
            out.push(auto_field("namelen", "arg2", false, Auto::scalar("i32")));
            out.push(auto_field("lpSendBuffer", "arg3", true, byte_array("arg4")));
            out.push(auto_field("dwSendDataLength", "arg4", false, Auto::scalar("u32")));
            out.push(auto_field("lpdwBytesSent", "arg5", true, deref_auto("u32")));
            out.push(auto_field("lpOverlapped", "arg6", true, Auto::ptr()));
        }
        ("mswsock.dll", "NSPStartup") => {
            out.push(auto_field("lpProviderId", "arg0", true, Auto::guid()));
            out.push(auto_field("lpiid", "arg1", true, Auto::ptr()));
        }
        ("wintrust.dll", "HTTPSCertificateTrust") | ("wintrust.dll", "HTTPSFinalProv") => {
            out.push(auto_field("Arg0", "arg0", true, Auto::ptr()));
        }
        ("ntdll.dll", "RtlSecureZeroMemory") => {
            out.push(auto_field("Destination", "arg0", true, byte_array("arg1")));
            out.push(auto_field("Length", "arg1", false, Auto::scalar("u64")));
        }
        _ => return None,
    }
    Some(out)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut winmd = None;
    let mut hooks_file = None;
    let mut out_file = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--winmd" if i + 1 < args.len() => { winmd = Some(args[i + 1].clone()); i += 2; }
            "--hooks" if i + 1 < args.len() => { hooks_file = Some(args[i + 1].clone()); i += 2; }
            "--out" if i + 1 < args.len() => { out_file = Some(args[i + 1].clone()); i += 2; }
            "--help" | "-h" => {
                eprintln!("usage: win32-metadata-gen --winmd Windows.Win32.winmd --hooks hooks.txt --out hooks.json");
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    let winmd = match winmd {
        Some(v) => v,
        None => { eprintln!("--winmd is required"); std::process::exit(2); }
    };
    let hooks_file = match hooks_file {
        Some(v) => v,
        None => { eprintln!("--hooks is required"); std::process::exit(2); }
    };
    let out_file = match out_file {
        Some(v) => v,
        None => { eprintln!("--out is required"); std::process::exit(2); }
    };

    let index = reader::TypeIndex::read(&winmd).expect("failed to read winmd");

    let mut by_import: HashMap<(String, String), Vec<(String, String, String)>> = HashMap::new();
    let mut by_name: HashMap<String, Vec<(String, String, String)>> = HashMap::new();
    let mut by_name_lower: HashMap<String, Vec<(String, String, String)>> = HashMap::new();
    for (ns, tyname, def) in index.iter() {
        for m in def.methods() {
            let loc = (ns.to_string(), tyname.to_string(), m.name().to_string());
            by_name.entry(m.name().to_string()).or_default().push(loc.clone());
            by_name_lower.entry(m.name().to_ascii_lowercase()).or_default().push(loc.clone());
            if let Some(im) = m.impl_map() {
                let module = im.import_scope().name().to_ascii_lowercase();
                by_import.entry((module, im.import_name().to_string())).or_default().push(loc);
            }
        }
    }

    let csv = fs::read_to_string(&hooks_file).expect("failed to read hooks file");
    let mut hooks_json = String::new();
    hooks_json.push_str("{\n  \"version\": 2,\n  \"profile\": \"win32-metadata\",\n  \"layouts\": {},\n  \"modules\": {},\n  \"syscalls\": {},\n  \"hooks\": [\n");
    let mut emitted = 0usize;
    let mut missing = 0usize;
    let mut used_ids = HashSet::new();

    for line in csv.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 3 {
            continue;
        }
        let dll = parts[0].trim();
        let func = parts[1].trim();
        let action = parts[2].trim();
        let csv_types: Vec<&str> = parts.iter().skip(3).map(|s| s.trim()).collect();

        let mut found = by_import
            .get(&(dll.to_ascii_lowercase(), func.to_string()))
            .and_then(|v| v.first())
            .cloned();
        if found.is_none() {
            found = by_name
                .get(func)
                .or_else(|| by_name_lower.get(&func.to_ascii_lowercase()))
                .and_then(|v| v.first())
                .cloned();
        }

        let mut base_id: String = format!("{}_{}", dll, func)
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        while !used_ids.insert(base_id.clone()) {
            base_id.push('_');
        }

        let mut fields: Vec<(String, String, bool, Auto)> = Vec::new();
        let mut manual_used = false;
        if found.is_none() {
            if let Some(manual) = manual_hook_fields(dll, func) {
                fields = manual;
                manual_used = true;
                eprintln!("using manual hook definition for {}!{}", dll, func);
            }
        }
        if let Some((ns, tyname, method_name)) = found.as_ref().filter(|_| !manual_used) {
            let def = index.expect(ns, tyname);
            let method = def
                .methods()
                .find(|m| m.name() == method_name)
                .expect("method disappeared");
            let unicode = method.has_attribute("UnicodeAttribute")
                || func.ends_with('W')
                || (!func.ends_with('A') && tyname.ends_with('W'));
            let sig = method.signature(&[]);
            let params: Vec<_> = method.params().collect();
            for (idx, ty) in sig.types.iter().enumerate() {
                let seq = (idx + 1) as u16;
                let param = params.iter().find(|p| p.sequence() == seq);
                let pname = param
                    .map(|p| p.name().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("Arg{idx}"));
                let bytes_param = param.and_then(|p| {
                    attr_number(p, "MemorySizeAttribute", "BytesParamIndex").and_then(|v| usize::try_from(v).ok())
                });
                let count_param = param.and_then(|p| {
                    attr_number(p, "NativeArrayInfoAttribute", "CountParamIndex").and_then(|v| usize::try_from(v).ok())
                });
                let (auto, optional) = param_auto(&index, ty, unicode, bytes_param, count_param);
                fields.push((pname, format!("arg{idx}"), optional, auto));
            }
        } else if !manual_used {
            missing += 1;
            eprintln!("warning: metadata not found for {}!{}; using raw CSV types", dll, func);
            let unicode = func.ends_with('W') && !func.ends_with("A");
            for (idx, csv_type) in csv_types.iter().enumerate() {
                let (auto, optional) = csv_fallback_auto(csv_type, unicode);
                fields.push((format!("Arg{idx}"), format!("arg{idx}"), optional, auto));
            }
        }

        if emitted > 0 {
            hooks_json.push_str(",\n");
        }
        emitted += 1;
        hooks_json.push_str("    {\n");
        hooks_json.push_str(&format!("      \"id\": \"{}\",\n", json_escape(&base_id)));
        hooks_json.push_str("      \"kind\": \"usermode\",\n");
        hooks_json.push_str(&format!("      \"image\": \"{}\",\n", json_escape(&dll.to_ascii_lowercase())));
        hooks_json.push_str(&format!("      \"export\": \"{}\",\n", json_escape(func)));
        hooks_json.push_str("      \"phases\": [\"entry\", \"return\"],\n");
        hooks_json.push_str("      \"on_return\": {\n        \"fields\": [\n");
        let mut field_count = 0usize;
        for (name, expr, optional, auto) in &fields {
            if field_count > 0 {
                hooks_json.push_str(",\n");
            }
            hooks_json.push_str("          ");
            write_field(&mut hooks_json, name, expr, *optional, auto);
            field_count += 1;
        }
        if field_count > 0 {
            hooks_json.push_str(",\n");
        }
        hooks_json.push_str("          {\"name\":\"ReturnValue\",\"expr\":\"ret\",\"auto\":{\"kind\":\"u64\"}}\n");
        hooks_json.push_str("        ]\n      },\n");
        hooks_json.push_str(&format!("      \"emit\": \"api_called\"\n    }}"));
        if action.contains("stack") {
            eprintln!("warning: {}!{} uses log+stack; hookdsl has no stack capture yet", dll, func);
        }
    }
    hooks_json.push_str("\n  ]\n}\n");

    if let Some(parent) = Path::new(&out_file).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).ok();
        }
    }
    fs::write(&out_file, hooks_json).expect("failed to write output");
    eprintln!("generated {} hooks ({} without metadata) -> {}", emitted, missing, out_file);
}
