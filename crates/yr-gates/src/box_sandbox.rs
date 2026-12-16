//! WP-03: BOX warehouse and sandbox isolation. Partition isolation (reference vault, editable
//! workspace, quarantine), bounded reads via `Read::take(max + 1)`, link/junction rejection,
//! deny-by-default capability bitmasks. Any boundary crossing is exit 13.

use crate::eea;
use crate::gate::{chk, done, pass, r, Obj, Out, Rule, Status};
use crate::json::Json;
use crate::pathadmit::{checked_relative, component_aliasing, is_link, reject_network_or_device_root, safe_read};
use crate::verdict::Verdict;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

pub const BREACH: &str = "FAIL_CLOSED_SANDBOX_BREACH";

fn breach<T>(detail: &'static str) -> Result<T, Out> {
    Err(crate::gate::out(Verdict::sandbox(detail)))
}

/// Fail with exit 13 unless `cond`.
fn must(cond: bool, detail: &'static str) -> Result<(), Out> {
    chk(cond, 13, detail)
}

// ---- deny-by-default capability bitmask -------------------------------------------------------
pub mod caps {
    pub const READ: u32 = 1;
    pub const WRITE: u32 = 2;
    pub const MOVE: u32 = 4;
    pub const LOCK: u32 = 8;
    pub const RECOVER: u32 = 16;
    pub const EXEC: u32 = 32;
    pub const NET: u32 = 64;
    pub const PROMOTE: u32 = 128;

    /// Unknown names have no bit: callers must treat `None` as a breach (deny by default).
    pub fn bit(name: &str) -> Option<u32> {
        Some(match name {
            "read" | "stat" | "list" | "observe" | "read_metric" => READ,
            "write" | "write_file" => WRITE,
            "move" => MOVE,
            "lock" => LOCK,
            "recover" => RECOVER,
            "exec" => EXEC,
            "net" => NET,
            "promote" | "accept_work" => PROMOTE,
            _ => return None,
        })
    }
}

fn mask(names: &[&str]) -> Result<u32, Out> {
    let mut m = 0;
    for n in names {
        let Some(b) = caps::bit(n) else {
            return breach("UNKNOWN_CAPABILITY_DENIED");
        };
        m |= b;
    }
    Ok(m)
}

/// Every requested bit must be granted.
pub const fn within(granted: u32, requested: u32) -> bool {
    requested & !granted == 0
}

// ---- lexical confinement ------------------------------------------------------------------------
/// Normalise a path lexically into (root marker, components). `None` on NUL, UNC / NT namespace
/// prefixes, or `..` that climbs above the root.
fn lex(path: &str) -> Option<(String, Vec<String>)> {
    if path.chars().any(char::is_control) {
        return None;
    }
    let p = path.replace('\\', "/");
    if p.starts_with("//") {
        return None;
    }
    let b = p.as_bytes();
    let (root, rest) = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let drive = p.get(..2)?.to_ascii_lowercase();
        let rest = p.get(2..)?;
        if rest.starts_with('/') {
            (drive, rest)
        } else {
            return None; // drive-relative
        }
    } else if p.starts_with('/') {
        ("/".to_string(), p.as_str())
    } else {
        (String::new(), p.as_str())
    };
    let mut comps: Vec<String> = Vec::new();
    for c in rest.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                comps.pop()?;
            }
            _ if component_aliasing(c) => return None,
            _ => comps.push(crate::scopelock::norm(c)),
        }
    }
    Some((root, comps))
}

/// True when `path` (absolute or relative to `work_dir`) stays inside `work_dir`.
pub fn confined(work_dir: &str, path: &str) -> bool {
    let Some((wroot, wcomps)) = lex(work_dir) else {
        return false;
    };
    if wcomps.is_empty() && wroot.is_empty() {
        return false;
    }
    let joined = if path.starts_with('/') || path.starts_with('\\') || path.as_bytes().get(1) == Some(&b':') {
        path.to_string()
    } else {
        format!("{work_dir}/{path}")
    };
    let Some((root, comps)) = lex(&joined) else {
        return false;
    };
    root == wroot && comps.len() >= wcomps.len() && comps.iter().zip(wcomps.iter()).all(|(a, b)| a == b)
}

/// Known safe boolean flags: no attached payload, no path semantics.
pub const SAFE_FLAGS: [&str; 12] = [
    "-v", "-q", "-h", "--verbose", "--quiet", "--help", "--version", "--dry-run", "--no-color", "--json",
    "--check", "--strict",
];

fn args_confined(work_dir: &str, args: &[&str]) -> bool {
    if args.iter().any(|a| a.chars().any(char::is_control)) {
        return false;
    }
    args.iter().all(|a| {
        if !a.starts_with('-') {
            return confined(work_dir, a);
        }
        match a.split_once('=') {
            // `--name=value`: the name must be a plain identifier, the value must stay confined
            Some((name, v)) => {
                name.len() > 2
                    && name.starts_with("--")
                    && name.bytes().skip(2).all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    && confined(work_dir, v)
            }
            // bare flag: only the explicit allowlist; unknown or path-bearing flags are refused
            None => {
                !["/", "\\", ":", "..", "~"].iter().any(|t| a.contains(t)) && SAFE_FLAGS.contains(a)
            }
        }
    })
}

// ---- BOX-010 -------------------------------------------------------------------------------------
pub fn box_010(j: &Json) -> Out {
    const A: [&str; 4] = ["repos", "branches", "operations", "paths"];
    const Q: [&str; 4] = ["repo", "branch", "operation", "paths"];
    r(|| {
        let o = Obj::strict(j, &["allowed", "request"])?;
        let (a, q) = (o.obj("allowed", &A)?, o.obj("request", &Q)?);
        for (ak, qk) in [("repos", "repo"), ("branches", "branch"), ("operations", "operation")] {
            chk(!a.set(ak)?.is_empty(), 11, "EMPTY_ALLOWED_SCOPE")?;
            must(a.set(ak)?.contains(q.str(qk)?), "AUTHORITY_SCOPE_EXCEEDED")?;
        }
        let (paths, allowed) = (q.strs("paths")?, a.strs("paths")?);
        let v = eea::check_changed_paths(&paths, &allowed);
        if v.is_pass() {
            return pass();
        }
        let path_breach = v.code == "PATH_NOT_ALLOWED" || v.code.starts_with("HOLD_PATH");
        done(if path_breach { 13 } else { 11 }, v.code)
    })
}

// ---- BOX-011 / BOX-012 ------------------------------------------------------------------------
pub fn box_011(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["work_dir", "input", "output", "args"])?;
        let wd = o.str("work_dir")?;
        must(confined(wd, o.str("input")?), "INPUT_OUTSIDE_WORK_DIR")?;
        must(confined(wd, o.str("output")?), "OUTPUT_OUTSIDE_WORK_DIR")?;
        must(args_confined(wd, &o.strs("args")?), "ARGUMENT_OUTSIDE_WORK_DIR")?;
        pass()
    })
}

pub fn box_012(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["work_dir", "input", "output", "worker_cmd"])?;
        must(!o.is_null("work_dir")?, "CONFINEMENT_DISABLED_NO_WORK_DIR")?;
        let wd = o.str("work_dir")?;
        must(confined(wd, o.str("input")?), "PATH_TRAVERSAL_INPUT")?;
        must(confined(wd, o.str("output")?), "PATH_TRAVERSAL_OUTPUT")?;
        must(args_confined(wd, &o.strs("worker_cmd")?), "PATH_TRAVERSAL_ARGUMENT")?;
        pass()
    })
}

// ---- BOX-014 / BOX-015: real filesystem checks ----------------------------------------------------
pub fn box_014(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["root", "relative", "max_bytes"])?;
        let max = o.i64("max_bytes")?;
        chk(max >= 0, 11, "NEGATIVE_LIMIT")?;
        match safe_read(Path::new(o.str("root")?), o.str("relative")?, u64::try_from(max).unwrap_or(0)) {
            Ok(_) => pass(),
            Err(v) if v.code == "HOLD_INPUT_NOT_FOUND" => done(11, v.code),
            Err(v) => done(13, v.code),
        }
    })
}

pub fn box_015(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["root", "name"])?;
        let name = o.str("name")?;
        chk(checked_relative(name).is_ok() && !name.contains('/'), 13, "INBOX_NAME_INVALID")?;
        if let Err(v) = reject_network_or_device_root(o.str("root")?) {
            return done(if v.exit == 13 { 13 } else { 11 }, v.code);
        }
        let Ok(meta) = fs::symlink_metadata(Path::new(o.str("root")?).join(name)) else {
            return done(11, "INBOX_ENTRY_NOT_FOUND");
        };
        must(!is_link(&meta), "INBOX_SYMLINK")?;
        must(meta.is_file(), "INBOX_NON_REGULAR")?;
        pass()
    })
}

/// Read at most `max` bytes with `Read::take(max + 1)`; more than `max` is a breach.
pub fn bounded_read<S: Read>(src: S, max: u64) -> Result<Vec<u8>, Verdict> {
    let mut buf = Vec::new();
    src.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| Verdict::deny("READ_FAILED"))?;
    if u64::try_from(buf.len()).map_or(true, |n| n > max) {
        return Err(Verdict::sandbox("PAYLOAD_LIMIT_EXCEEDED"));
    }
    Ok(buf)
}

/// Atomic write that refuses to write through a pre-planted temp name (`create_new`).
pub fn write_atomic(dir: &Path, name: &str, data: &[u8]) -> Result<(), Verdict> {
    checked_relative(name).map_err(|_| Verdict::sandbox("HOSTILE_NAME"))?;
    if name.contains('/') {
        return Err(Verdict::sandbox("HOSTILE_NAME"));
    }
    let tmp = dir.join(format!("{name}.tmp"));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| Verdict::sandbox("PREPLANTED_TEMP_NAME_REFUSED"))?;
    f.write_all(data).map_err(|_| Verdict::deny("WRITE_FAILED"))?;
    f.sync_all().map_err(|_| Verdict::deny("WRITE_FAILED"))?;
    drop(f);
    fs::rename(&tmp, dir.join(name)).map_err(|_| Verdict::deny("RENAME_FAILED"))
}

// ---- BOX-016 / INFRA-001 / BOX-013 ------------------------------------------------------------
pub fn box_016(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["mode", "operations"])?;
        let granted = match o.str("mode")? {
            "status" => caps::READ,
            "run" => caps::READ | caps::WRITE | caps::MOVE | caps::LOCK | caps::RECOVER,
            _ => return done(11, "UNKNOWN_MODE"),
        };
        must(within(granted, mask(&o.strs("operations")?)?), "STATUS_MODE_WRITE_ATTEMPT")?;
        pass()
    })
}

pub fn infra_001(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["declared_caps", "actions"])?;
        must(within(caps::READ, mask(&o.strs("declared_caps")?)?), "MONITOR_DECLARES_AUTHORITY")?;
        must(within(caps::READ, mask(&o.strs("actions")?)?), "MONITOR_ACTION_BEYOND_OBSERVATION")?;
        pass()
    })
}

pub fn box_013(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["claims_os_sandbox", "os_sandbox_evidence_sha256"])?;
        let ev = !o.is_null("os_sandbox_evidence_sha256")?;
        if ev {
            o.hex64("os_sandbox_evidence_sha256")?;
        }
        if o.bool("claims_os_sandbox")? {
            chk(ev, 11, "OS_SANDBOX_CLAIM_WITHOUT_EVIDENCE")?;
            return pass();
        }
        done(10, "NOT_AN_OS_SANDBOX_STILL_REQUIRED")
    })
}

// ---- BOX warehouse design rules -----------------------------------------------------------------
const ZONES: [&str; 4] = ["YARD", "DOCK", "STOCK", "HOLD"];

pub fn box_001(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["items"])?;
        let items = o.arr("items")?;
        chk(!items.is_empty(), 11, "NO_ITEMS")?;
        let mut ids = BTreeSet::new();
        for i in items {
            let i = Obj::strict(i, &["id", "zone", "status"])?;
            chk(ids.insert(i.str("id")?), 11, "DUPLICATE_ITEM")?;
            must(ZONES.contains(&i.str("zone")?), "UNKNOWN_CUSTODY_ZONE")?;
            let s = i.str("status")?;
            chk(!s.is_empty() && !ZONES.contains(&s), 11, "STATUS_CONFUSED_WITH_ZONE")?;
        }
        pass()
    })
}

pub fn box_003(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["evidence_kinds"])?;
        let k = o.set("evidence_kinds")?;
        chk(!k.is_empty(), 11, "NO_ADOPTION_EVIDENCE")?;
        chk(k.iter().all(|e| *e == "HUMAN_GATE_EVENT"), 11, "ADOPTION_INFERRED_FROM_USAGE")?;
        pass()
    })
}

pub fn box_004(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["items"])?;
        let items = o.arr("items")?;
        chk(!items.is_empty(), 11, "NO_ITEMS")?;
        for i in items {
            let i = Obj::strict(i, &["id", "kind", "zone", "surface"])?;
            let (z, s) = (i.str("zone")?, i.str("surface")?);
            must(ZONES.contains(&z), "UNKNOWN_CUSTODY_ZONE")?;
            match i.str("kind")? {
                "prototype_active" => must(z == "YARD" && s == "mutable", "PROTOTYPE_OUTSIDE_YARD")?,
                "canonical" => must(s == "canonical_ledger" && z != "YARD", "CANONICAL_IN_YARD")?,
                _ => return done(11, "UNKNOWN_ITEM_KIND"),
            }
        }
        pass()
    })
}

pub fn box_006(j: &Json) -> Out {
    const S: [&str; 7] = [
        "filesystem_worktree", "executor", "network_egress", "credential_scope",
        "write_target", "tool_capability", "canonical_promotion_path",
    ];
    r(|| {
        let o = Obj::strict(j, &["surfaces", "agent_admitted"])?;
        let s = o.obj("surfaces", &S)?;
        let mut closed = true;
        for k in S {
            closed &= s.str(k)? == "CLOSED";
        }
        must(!(o.bool("agent_admitted")? && !closed), "AGENT_ADMITTED_BEFORE_ISOLATION_CLOSED")?;
        pass()
    })
}

pub fn box_007(j: &Json) -> Out {
    const D: [&str; 11] = [
        "deploy_unit", "service", "db", "storage", "queue", "cache", "auth_pool", "secrets", "logs", "budget", "backup",
    ];
    r(|| {
        let o = Obj::strict(j, &["dims"])?;
        let mut seen = BTreeSet::new();
        for d in o.arr("dims")? {
            let d = Obj::strict(d, &["name", "osint_id", "other_id", "kind"])?;
            let n = d.str("name")?;
            chk(D.contains(&n) && seen.insert(n), 11, "UNKNOWN_OR_DUPLICATE_DIMENSION")?;
            must(d.str("kind")? == "independent", "ISOLATION_BY_PREFIX_OR_TAB_ONLY")?;
            let (a, b) = (d.str("osint_id")?, d.str("other_id")?);
            must(!a.is_empty() && !b.is_empty() && a != b, "SHARED_RESOURCE_WITH_OSINT_ZONE")?;
        }
        must(seen.len() == D.len(), "ISOLATION_DIMENSION_MISSING")?;
        pass()
    })
}

pub fn box_008(j: &Json) -> Out {
    const P: [&str; 3] = ["CF", "KYK", "SOLAR"];
    const S: [&str; 5] = ["browser", "api", "mcp", "bot", "service_account"];
    r(|| {
        let o = Obj::strict(j, &["matrix"])?;
        let mut seen = BTreeSet::new();
        for c in o.arr("matrix")? {
            let c = Obj::strict(c, &["principal", "surface", "access"])?;
            let (p, s) = (c.str("principal")?, c.str("surface")?);
            chk(P.contains(&p) && S.contains(&s) && seen.insert((p, s)), 11, "UNKNOWN_OR_DUPLICATE_CELL")?;
            must(c.str("access")? == "deny", "OSINT_INTERNALS_REACHABLE")?;
        }
        must(seen.len() == P.len() * S.len(), "REACHABILITY_MATRIX_INCOMPLETE")?;
        pass()
    })
}

pub fn box_009(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["claims_source", "registered", "mfa_enabled", "case_permission", "token_signature_valid", "expires_epoch", "now_epoch"],
        )?;
        must(o.str("claims_source")? == "server", "UI_FLAGS_NOT_AUTHORITATIVE")?;
        must(o.bool("token_signature_valid")?, "TOKEN_SIGNATURE_INVALID")?;
        chk(o.bool("registered")?, 11, "NOT_REGISTERED")?;
        chk(o.bool("mfa_enabled")?, 11, "MFA_NOT_ENABLED")?;
        chk(o.bool("case_permission")?, 11, "NO_CASE_PERMISSION")?;
        chk(o.i64("now_epoch")? < o.i64("expires_epoch")?, 11, "TOKEN_EXPIRED")?;
        pass()
    })
}

pub fn box_017(j: &Json) -> Out {
    const Z: [&str; 4] = ["PROTOTYPE_SANDBOX", "PRODUCTION", "EXTERNAL", "UNTRUSTED"];
    r(|| {
        let o = Obj::strict(
            j,
            &["direction", "source_zone", "dest_zone", "gate_result", "prototype_pass_claimed_as_production"],
        )?;
        let (s, d) = (o.str("source_zone")?, o.str("dest_zone")?);
        chk(Z.contains(&s) && Z.contains(&d) && s != d, 11, "UNKNOWN_OR_SAME_ZONE")?;
        match o.str("direction")? {
            "ingress" => {
                chk(d == "PROTOTYPE_SANDBOX", 11, "INGRESS_DIRECTION_MISMATCH")?;
                pass()
            }
            "egress" => {
                chk(s == "PROTOTYPE_SANDBOX", 11, "EGRESS_DIRECTION_MISMATCH")?;
                must(o.str("gate_result")? == "PASS", "EGRESS_WITHOUT_PASS")?;
                must(!o.bool("prototype_pass_claimed_as_production")?, "PROTOTYPE_PASS_IS_NOT_PRODUCTION_PASS")?;
                pass()
            }
            _ => done(11, "UNKNOWN_DIRECTION"),
        }
    })
}

// ---- INFRA rules ---------------------------------------------------------------------------------
pub fn infra_002(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["open_mode", "tmp_name_preexisting"])?;
        must(o.str("open_mode")? == "create_new", "TEMP_OPEN_NOT_EXCLUSIVE")?;
        must(!o.bool("tmp_name_preexisting")?, "PREPLANTED_TEMP_NAME_REFUSED")?;
        pass()
    })
}

pub fn infra_003(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["input", "output", "timeout_s", "job_object"])?;
        let (i, p) = (o.str("input")?, o.str("output")?);
        let norm = |s: &str| s.replace('\\', "/").to_ascii_lowercase();
        must(norm(i) != norm(p), "IN_PLACE_OUTPUT_REFUSED")?;
        chk(i.to_ascii_lowercase().ends_with(".docx"), 11, "INPUT_NOT_DOCX")?;
        chk(p.to_ascii_lowercase().ends_with(".pdf"), 11, "OUTPUT_NOT_PDF")?;
        chk(o.f64("timeout_s")? >= 1.0 && o.f64("timeout_s")? <= 30.0, 11, "TIMEOUT_OUT_OF_RANGE")?;
        must(o.bool("job_object")?, "CHILD_NOT_UNDER_JOB_OBJECT")?;
        pass()
    })
}

pub fn infra_005(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["operation", "target_exists", "authority_current"])?;
        match o.str("operation")? {
            "create" => {
                must(!o.bool("target_exists")?, "FREEZE_OVERWRITE_REFUSED")?;
                pass()
            }
            "move" | "remove" => {
                must(o.bool("authority_current")?, "HOLD_SOURCE_REMOVAL_REQUIRES_CURRENT_AUTHORITY")?;
                pass()
            }
            _ => done(11, "UNKNOWN_OPERATION"),
        }
    })
}

pub fn infra_006(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["vulkan_binary_present", "gpu_detected", "gpu_init_ok", "selected"])?;
        let want = if o.bool("vulkan_binary_present")? && o.bool("gpu_detected")? && o.bool("gpu_init_ok")? {
            "vulkan"
        } else {
            "cpu"
        };
        chk(o.str("selected")? == want, 11, "BACKEND_SELECTION_MISMATCH")?;
        pass()
    })
}

pub fn infra_008(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["platform", "containment", "orphans_remaining"])?;
        must(o.i64("orphans_remaining")? == 0, "ORPHAN_GRANDCHILDREN_REMAIN")?;
        let (p, c) = (o.str("platform")?, o.str("containment")?);
        match p {
            "windows" => {
                must(c == "job_object", "WINDOWS_WITHOUT_JOB_OBJECT")?;
                pass()
            }
            "linux" | "macos" => match c {
                "process_group" => pass(),
                "none" => done(10, "PROCESS_GROUP_PARITY_FUTURE_WORK"),
                _ => done(11, "UNKNOWN_CONTAINMENT"),
            },
            _ => done(11, "UNKNOWN_PLATFORM"),
        }
    })
}

// ---- artifact scanners that are sandbox boundaries ---------------------------------------------
pub fn safe_051(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["members"])?;
        let m = o.strs("members")?;
        chk(!m.is_empty(), 11, "EMPTY_ARCHIVE")?;
        for n in m {
            let p = n.replace('\\', "/");
            let drive = p.as_bytes().get(1) == Some(&b':');
            must(
                !(n.contains('\0') || p.starts_with('/') || drive || p.split('/').any(|c| c == "..")),
                "ZIP_PATH_TRAVERSAL",
            )?;
        }
        pass()
    })
}

/// Hostile output path (NT namespace, UNC, mixed separators, drive-relative/absolute, traversal).
pub fn hostile_output_path(p: &str) -> bool {
    p.is_empty()
        || p.contains('\0')
        || p.contains(':')
        || p.starts_with('\\')
        || p.starts_with('/')
        || (p.contains('\\') && p.contains('/'))
        || p.replace('\\', "/").split('/').any(|c| c == ".." || c.is_empty())
}

pub fn safe_053(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["output_path"])?;
        must(!hostile_output_path(o.str("output_path")?), "HOSTILE_OUTPUT_PATH")?;
        pass()
    })
}

macro_rules! rule {
    ($id:literal, $f:ident) => {
        Rule { id: $id, module: "box_sandbox", func: stringify!($f), status: Status::ImplementedAndTested, f: $f }
    };
}

pub const RULES: &[Rule] = &[
    rule!("BOX-001", box_001),
    rule!("BOX-003", box_003),
    rule!("BOX-004", box_004),
    rule!("BOX-006", box_006),
    rule!("BOX-007", box_007),
    rule!("BOX-008", box_008),
    rule!("BOX-009", box_009),
    rule!("BOX-010", box_010),
    rule!("BOX-011", box_011),
    rule!("BOX-012", box_012),
    rule!("BOX-013", box_013),
    rule!("BOX-014", box_014),
    rule!("BOX-015", box_015),
    rule!("BOX-016", box_016),
    rule!("BOX-017", box_017),
    rule!("INFRA-001", infra_001),
    rule!("INFRA-002", infra_002),
    rule!("INFRA-003", infra_003),
    rule!("INFRA-005", infra_005),
    rule!("INFRA-006", infra_006),
    rule!("INFRA-008", infra_008),
    rule!("SAFE-051", safe_051),
    rule!("SAFE-053", safe_053),
];
