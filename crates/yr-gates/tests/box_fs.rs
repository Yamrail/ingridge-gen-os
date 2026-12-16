//! Real-filesystem tests for BOX-014 / BOX-015 and the atomic-write / bounded-read primitives.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use yr_gates::box_sandbox::{bounded_read, write_atomic};
use yr_gates::{json, registry};

type T = Result<(), String>;

fn tmp(tag: &str) -> Result<PathBuf, String> {
    let p = std::env::temp_dir().join(format!("yrg_{}_{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).map_err(|e| e.to_string())?;
    Ok(p)
}

fn jstr(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn exit_of(id: &str, payload: &str) -> u8 {
    match (registry::find(id), json::parse(payload)) {
        (Some(r), Ok(j)) => registry::run(&r, &j).v.exit,
        _ => 99,
    }
}

fn b014(root: &Path, rel: &str, max: u64) -> u8 {
    let p = format!(
        "{{\"root\":\"{}\",\"relative\":\"{}\",\"max_bytes\":{}}}",
        jstr(&root.to_string_lossy()),
        jstr(rel),
        max
    );
    exit_of("BOX-014", &p)
}

fn b015(root: &Path, name: &str) -> u8 {
    let p = format!("{{\"root\":\"{}\",\"name\":\"{}\"}}", jstr(&root.to_string_lossy()), jstr(name));
    exit_of("BOX-015", &p)
}

#[test]
fn box_014_pass() -> T {
    let d = tmp("b14p")?;
    fs::write(d.join("ok.txt"), b"hello").map_err(|e| e.to_string())?;
    assert_eq!(b014(&d, "ok.txt", 100), 0);
    assert_eq!(b014(&d, "ok.txt", 5), 0); // exact boundary
    Ok(())
}

#[test]
fn box_014_adv_traversal() -> T {
    let d = tmp("b14t")?;
    fs::write(d.join("ok.txt"), b"x").map_err(|e| e.to_string())?;
    assert_eq!(b014(&d, "../ok.txt", 100), 13);
    assert_eq!(b014(&d, "sub\\..\\ok.txt", 100), 13);
    assert_eq!(b014(&d, "C:ok.txt", 100), 13);
    Ok(())
}

#[test]
fn box_014_adv_oversize() -> T {
    let d = tmp("b14o")?;
    fs::write(d.join("big.bin"), [0u8; 10]).map_err(|e| e.to_string())?;
    assert_eq!(b014(&d, "big.bin", 9), 13);
    Ok(())
}

#[test]
fn box_014_adv_directory() -> T {
    let d = tmp("b14d")?;
    fs::create_dir_all(d.join("sub")).map_err(|e| e.to_string())?;
    assert_eq!(b014(&d, "sub", 100), 13);
    Ok(())
}

/// Extra: a symlink is rejected when the platform lets the test create one.
#[test]
fn box_014_extra_symlink_when_creatable() -> T {
    let d = tmp("b14s")?;
    fs::write(d.join("real.txt"), b"x").map_err(|e| e.to_string())?;
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(d.join("real.txt"), d.join("link.txt")).is_ok();
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(d.join("real.txt"), d.join("link.txt")).is_ok();
    #[cfg(not(any(unix, windows)))]
    let made = false;
    if made {
        assert_eq!(b014(&d, "link.txt", 100), 13);
        assert_eq!(b015(&d, "link.txt"), 13);
    }
    Ok(())
}

#[test]
fn box_015_pass() -> T {
    let d = tmp("b15p")?;
    fs::write(d.join("in.dxf"), b"x").map_err(|e| e.to_string())?;
    assert_eq!(b015(&d, "in.dxf"), 0);
    Ok(())
}

#[test]
fn box_015_adv_directory() -> T {
    let d = tmp("b15d")?;
    fs::create_dir_all(d.join("sub")).map_err(|e| e.to_string())?;
    assert_eq!(b015(&d, "sub"), 13);
    Ok(())
}

#[test]
fn box_015_adv_dotdot_name() -> T {
    let d = tmp("b15x")?;
    assert_eq!(b015(&d, ".."), 13);
    assert_eq!(b015(&d, "a/b"), 13);
    Ok(())
}

#[test]
fn box_015_adv_missing_entry() -> T {
    let d = tmp("b15m")?;
    assert_eq!(b015(&d, "nope.txt"), 11);
    Ok(())
}

#[test]
fn infra_002_real_atomic_write_clean() -> T {
    let d = tmp("i2c")?;
    write_atomic(&d, "out.bin", b"data").map_err(|v| v.code.to_string())?;
    assert_eq!(fs::read(d.join("out.bin")).map_err(|e| e.to_string())?, b"data");
    assert!(!d.join("out.bin.tmp").exists());
    Ok(())
}

#[test]
fn infra_002_real_atomic_write_refuses_preplanted_temp() -> T {
    let d = tmp("i2p")?;
    fs::write(d.join("out.bin.tmp"), b"planted").map_err(|e| e.to_string())?;
    let r = write_atomic(&d, "out.bin", b"data");
    assert_eq!(r.err().map(|v| v.exit), Some(13));
    assert_eq!(fs::read(d.join("out.bin.tmp")).map_err(|e| e.to_string())?, b"planted");
    assert!(!d.join("out.bin").exists());
    Ok(())
}

#[test]
fn infra_002_real_atomic_write_hostile_name() -> T {
    let d = tmp("i2h")?;
    for n in ["../x", "a/b", "..", "C:x"] {
        assert_eq!(write_atomic(&d, n, b"x").err().map(|v| v.exit), Some(13), "{n}");
    }
    Ok(())
}

#[test]
fn bounded_read_uses_take_max_plus_one() {
    assert_eq!(bounded_read(Cursor::new(vec![1u8; 10]), 10).map(|b| b.len()).ok(), Some(10));
    assert_eq!(bounded_read(Cursor::new(vec![1u8; 11]), 10).err().map(|v| v.exit), Some(13));
    // an endless reader must be cut at max+1, not read to exhaustion
    assert_eq!(bounded_read(std::io::repeat(7), 8).err().map(|v| v.exit), Some(13));
}
