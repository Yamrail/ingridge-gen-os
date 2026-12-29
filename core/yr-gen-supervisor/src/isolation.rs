//! Layer 2 (P3 / H-OS-ISOLATION): OS-Level Privilege Separation & Volatile Sandbox.
//!
//! - Windows (`windows_acl_job`):
//!   - Win32 Job Object (`CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
//!     + `JOB_OBJECT_LIMIT_PROCESS_MEMORY`) via zero-dependency FFI.
//!   - Win32 kernel file-share locks (`CreateFileW` with `dwShareMode = 0` on `oracles/`
//!     and `FILE_SHARE_READ` + ReadOnly on `durable_ledger/` and binaries) plus NTFS ACL
//!     (`icacls`) DENY rules, enforcing OS-kernel `PermissionError` against hostile workers.
//!   - Sanitized child environment (`env_clear()` + minimal allowlist) and per-run
//!     `VOLATILE_RAM_SANDBOX` unconditionally destroyed on exit or rollback.
//! - Linux (`linux_ns`, FIX-R002):
//!   - `unshare --user --map-root-user --mount --net --pid --fork` namespace isolation.
//!   - Mount propagation cut (`mount --make-rprivate /`), then inside the private
//!     mount namespace: `deny_write_paths` are bind-mounted read-only (EROFS),
//!     `deny_read_write_paths` are overmounted with an empty read-only tmpfs
//!     (content invisible), and the sandbox is a fresh tmpfs that the kernel
//!     destroys with the namespace when the worker exits (ISO-05).
//!   - `memory_limit_bytes` is enforced via `RLIMIT_AS` (`prlimit`), and all
//!     capabilities are dropped from the bounding set with `no_new_privs`
//!     (`setpriv`) before exec, so the worker cannot undo the mounts.
//!   - Any setup failure aborts before the worker runs (fail-closed).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub fn current_isolation_profile() -> &'static str {
    if cfg!(windows) {
        "windows_acl_job"
    } else {
        "linux_ns"
    }
}

/// Per-run disposable volatile workspace (`VOLATILE_RAM_SANDBOX`).
/// Unconditionally wiped on Drop (normal exit, error, or rollback).
pub struct VolatileSandbox {
    path: PathBuf,
}

impl VolatileSandbox {
    pub fn create(base_dir: &Path, run_tag: &str) -> io::Result<Self> {
        let p = base_dir.join(format!("volatile_sandbox_{run_tag}"));
        if p.exists() {
            let _ = fs::remove_dir_all(&p);
        }
        fs::create_dir_all(&p)?;
        Ok(Self { path: p })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for VolatileSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// RAII guard for Windows NTFS ACL DENY enforcement on protected paths.
/// Applies `(DENY)` rules via `icacls` before worker launch and removes them on Drop
/// so the supervisor regains append/read access cleanly.
#[cfg(windows)]
pub struct NtfsAclGuard {
    principal: String,
    protected: Vec<PathBuf>,
}

#[cfg(windows)]
impl NtfsAclGuard {
    pub fn apply(paths_deny_write: &[&Path], paths_deny_all: &[&Path]) -> io::Result<Self> {
        // Use Everyone SID (*S-1-1-0) with (OI)(CI) inheritance (without /T) and apply
        // deepest paths first (inner deny_all before outer deny_write) so icacls never
        // blocks its own traversal on a newly applied parent DENY ACE (R022 H03/H12 fix).
        let sid = "*S-1-1-0".to_string();
        let mut guard = Self {
            principal: sid.clone(),
            protected: Vec::new(),
        };

        let mut tasks: Vec<(PathBuf, bool)> = Vec::new();
        for p in paths_deny_all {
            if p.exists() {
                tasks.push(((*p).to_path_buf(), true));
            }
        }
        for p in paths_deny_write {
            if p.exists() {
                tasks.push(((*p).to_path_buf(), false));
            }
        }
        // Apply deepest paths first so parent DENY ACEs never block child icacls calls.
        tasks.sort_by(|a, b| {
            b.0.components()
                .count()
                .cmp(&a.0.components().count())
                .then_with(|| b.1.cmp(&a.1))
        });

        for (p, deny_all) in tasks {
            let mut cmd = Command::new("icacls");
            cmd.arg(&p).arg("/deny");
            if p.is_dir() {
                if deny_all {
                    cmd.arg(format!("{sid}:(OI)(CI)(R,W,D,DC)"));
                } else {
                    cmd.arg(format!("{sid}:(OI)(CI)(W,D,DC)"));
                }
            } else if deny_all {
                cmd.arg(format!("{sid}:(R,W,D)"));
            } else {
                cmd.arg(format!("{sid}:(W,D)"));
            }
            let out = cmd.output()?;
            if !out.status.success() {
                let err_txt = String::from_utf8_lossy(&out.stderr);
                let kind = if deny_all { "read/write" } else { "write" };
                return Err(io::Error::other(format!(
                    "icacls deny {kind} failed on {} (exit={:?}): {}",
                    p.display(),
                    out.status.code(),
                    err_txt.trim()
                )));
            }
            guard.protected.push(p);
        }
        Ok(guard)
    }
}

#[cfg(windows)]
impl Drop for NtfsAclGuard {
    fn drop(&mut self) {
        // Restore in reverse order (outer parent directories before inner subdirectories)
        // so parent DENY ACEs are removed before touching nested children.
        for p in self.protected.iter().rev() {
            let _ = Command::new("icacls")
                .arg(p)
                .arg("/remove:d")
                .arg(&self.principal)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Zero-dependency Win32 Job Object handle (`KILL_ON_JOB_CLOSE` + process memory limit).
#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            job_object_info_class: u32,
            lp_job_object_info: *const c_void,
            cb_job_object_info_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> i32;
        fn TerminateJobObject(h_job: Handle, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    pub struct WinHandleLockGuard {
        handles: Vec<Handle>,
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const INVALID_HANDLE_VALUE: isize = -1;

    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
    }

    fn collect_files(p: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        if p.is_file() {
            out.push(p.to_path_buf());
        } else if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                collect_files(&e.path(), out);
            }
        }
    }

    fn lock_file(path: &std::path::Path, share_mode: u32) -> io::Result<Handle> {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                share_mode,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || (h as isize) == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(h)
    }

    impl WinHandleLockGuard {
        /// Hold kernel-level share locks on all files in `deny_write` (`FILE_SHARE_READ`,
        /// blocking all writes/deletes) and `deny_rw` (`share_mode = 0`, blocking all reads & writes).
        pub fn acquire(
            deny_write: &[&std::path::Path],
            deny_rw: &[&std::path::Path],
        ) -> io::Result<Self> {
            let mut handles = Vec::new();
            let mut rw_files = Vec::new();
            for p in deny_rw {
                collect_files(p, &mut rw_files);
            }
            for f in &rw_files {
                handles.push(lock_file(f, 0)?);
            }
            let mut w_files = Vec::new();
            for p in deny_write {
                collect_files(p, &mut w_files);
            }
            for f in &w_files {
                if !rw_files.contains(f) {
                    handles.push(lock_file(f, FILE_SHARE_READ)?);
                }
            }
            Ok(Self { handles })
        }
    }

    impl Drop for WinHandleLockGuard {
        fn drop(&mut self) {
            for h in &self.handles {
                unsafe {
                    CloseHandle(*h);
                }
            }
        }
    }

    pub struct JobObject {
        handle: Handle,
    }

    impl JobObject {
        pub fn new(memory_limit_bytes: usize) -> io::Result<Self> {
            let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut info = JobObjectExtendedLimitInformation::default();
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if memory_limit_bytes > 0 {
                flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                info.process_memory_limit = memory_limit_bytes;
            }
            info.basic_limit_information.limit_flags = flags;
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw const info).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                unsafe { CloseHandle(handle) };
                return Err(io::Error::last_os_error());
            }
            Ok(Self { handle })
        }

        pub fn assign(&self, child: &Child) -> io::Result<()> {
            let ok = unsafe { AssignProcessToJobObject(self.handle, child.as_raw_handle()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn terminate(&self, exit_code: u32) {
            unsafe {
                TerminateJobObject(self.handle, exit_code);
            }
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            self.terminate(1);
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Configuration for isolated worker execution.
pub struct WorkerExecSpec<'a> {
    pub program: &'a Path,
    pub args: &'a [String],
    pub artifacts_dir: &'a Path,
    pub sandbox_dir: &'a Path,
    pub deny_write_paths: &'a [&'a Path],
    pub deny_read_write_paths: &'a [&'a Path],
    pub memory_limit_bytes: usize,
}

/// Run a worker process inside OS-enforced isolation (`windows_acl_job` on Windows,
/// `linux_ns` on Linux) with sanitized environment and guaranteed process-tree cleanup.
pub fn run_isolated_worker(spec: &WorkerExecSpec<'_>) -> io::Result<Output> {
    #[cfg(windows)]
    {
        // Acquire kernel-level file share locks BEFORE applying NTFS DENY ACEs:
        // `icacls /deny` sets the SYNCHRONIZE bit in the DENY ACE, which causes
        // subsequent `CreateFileW(..., GENERIC_READ, ...)` and `fs::read_dir`
        // calls to fail with ERROR_ACCESS_DENIED (os error 5). Acquiring
        // `_lock_guard` first locks every file in both `deny_rw` and `deny_write`
        // while still allowing `icacls` (WRITE_DAC) to apply and later restore
        // NTFS DENY ACEs (LIFO drop: job -> _acl_guard -> _lock_guard).
        let _lock_guard =
            win_job::WinHandleLockGuard::acquire(spec.deny_write_paths, spec.deny_read_write_paths)?;
        let _acl_guard = NtfsAclGuard::apply(spec.deny_write_paths, spec.deny_read_write_paths)?;
        let job = win_job::JobObject::new(spec.memory_limit_bytes)?;
        let mut cmd = Command::new(spec.program);
        cmd.args(spec.args)
            .current_dir(spec.sandbox_dir)
            .env_clear()
            .env("YR_SANDBOX_DIR", spec.sandbox_dir)
            .env("YR_ARTIFACTS_DIR", spec.artifacts_dir)
            .env("YR_ISOLATION_PROFILE", "windows_acl_job")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(sr) = std::env::var("SYSTEMROOT") {
            cmd.env("SYSTEMROOT", sr);
        }
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        let child = cmd.spawn()?;
        job.assign(&child)?;
        let output = child.wait_with_output()?;
        // Dropping `job` terminates any stray grandchildren; dropping `_acl_guard` restores ACLs.
        Ok(output)
    }

    #[cfg(target_os = "linux")]
    {
        run_isolated_worker_linux(spec)
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = spec;
        Err(io::Error::other(
            "OS isolation profile unsupported on this platform (fail-closed)",
        ))
    }
}

/// In-namespace setup script (FIX-01..FIX-05). Paths arrive as positional
/// parameters, never interpolated into the script text. Any mount failure
/// exits 125 with a marker before the worker is exec'd (fail-closed).
#[cfg(target_os = "linux")]
const LINUX_NS_SETUP_SCRIPT: &str = r#"
fail() { echo "YR_ISOLATION_SETUP_FAILED: $1" >&2; exit 125; }
sandbox=$1; mem=$2; sandbox_size=$3; ndw=$4; ndrw=$5; shift 5
mount --make-rprivate / || fail "make-rprivate /"
i=0
while [ "$i" -lt "$ndw" ]; do
  p=$1; shift
  mount --bind "$p" "$p" || fail "bind deny_write $p"
  mount -o remount,ro,bind "$p" || fail "remount-ro deny_write $p"
  i=$((i + 1))
done
i=0
while [ "$i" -lt "$ndrw" ]; do
  p=$1; shift
  if [ -d "$p" ]; then
    mount -t tmpfs -o ro,size=4k,mode=000 tmpfs "$p" || fail "overmount deny_read_write $p"
  else
    mount --bind /dev/null "$p" || fail "bind-null deny_read_write $p"
    mount -o remount,ro,bind "$p" || fail "remount-ro deny_read_write $p"
  fi
  i=$((i + 1))
done
mount -t tmpfs -o "rw,nosuid,nodev,noexec,size=$sandbox_size" tmpfs "$sandbox" || fail "sandbox tmpfs"
cd "$sandbox" || fail "cd sandbox"
if [ "$mem" -gt 0 ]; then
  exec prlimit --as="$mem" -- setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs "$@"
else
  exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs "$@"
fi
"#;

#[cfg(target_os = "linux")]
fn linux_tool_available(name: &str) -> bool {
    ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .any(|d| Path::new(d).join(name).is_file())
}

/// Canonicalize a path that must be OS-protected; a missing path cannot be
/// bind-mounted or overmounted, so it is a fail-closed error, never skipped.
#[cfg(target_os = "linux")]
fn canonical_protected(paths: &[&Path], kind: &str) -> io::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        let canon = fs::canonicalize(p).map_err(|e| {
            io::Error::other(format!(
                "linux_ns: {kind} path {} cannot be protected (fail-closed): {e}",
                p.display()
            ))
        })?;
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    // Parent mounts before nested children so child mounts stack on top.
    out.sort_by_key(|p| p.components().count());
    Ok(out)
}

#[cfg(target_os = "linux")]
fn run_isolated_worker_linux(spec: &WorkerExecSpec<'_>) -> io::Result<Output> {
    for tool in ["unshare", "mount", "setpriv", "prlimit"] {
        if !linux_tool_available(tool) {
            return Err(io::Error::other(format!(
                "linux_ns: required tool {tool} not found (fail-closed)"
            )));
        }
    }
    let sandbox = fs::canonicalize(spec.sandbox_dir).map_err(|e| {
        io::Error::other(format!(
            "linux_ns: sandbox {} unavailable (fail-closed): {e}",
            spec.sandbox_dir.display()
        ))
    })?;
    if !sandbox.is_dir() {
        return Err(io::Error::other(format!(
            "linux_ns: sandbox {} is not a directory (fail-closed)",
            sandbox.display()
        )));
    }
    let deny_write = canonical_protected(spec.deny_write_paths, "deny_write")?;
    let deny_rw = canonical_protected(spec.deny_read_write_paths, "deny_read_write")?;
    if deny_rw.iter().any(|p| sandbox.starts_with(p)) {
        return Err(io::Error::other(
            "linux_ns: sandbox inside deny_read_write path (fail-closed)",
        ));
    }
    if deny_write.iter().any(|p| p == &sandbox) {
        return Err(io::Error::other(
            "linux_ns: sandbox equals deny_write path (fail-closed)",
        ));
    }
    let mem = spec.memory_limit_bytes;
    let sandbox_size = if mem > 0 { mem } else { 256 * 1024 * 1024 };

    let mut cmd = Command::new("unshare");
    cmd.arg("--user")
        .arg("--map-root-user")
        .arg("--mount")
        .arg("--net")
        .arg("--pid")
        .arg("--fork")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(LINUX_NS_SETUP_SCRIPT)
        .arg("yr-linux-ns-setup")
        .arg(&sandbox)
        .arg(mem.to_string())
        .arg(sandbox_size.to_string())
        .arg(deny_write.len().to_string())
        .arg(deny_rw.len().to_string());
    for p in deny_write.iter().chain(deny_rw.iter()) {
        cmd.arg(p);
    }
    cmd.arg(spec.program)
        .args(spec.args)
        .current_dir(&sandbox)
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("YR_SANDBOX_DIR", &sandbox)
        .env("YR_ARTIFACTS_DIR", spec.artifacts_dir)
        .env("YR_ISOLATION_PROFILE", "linux_ns")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd.output()?;
    if output.status.code() == Some(125)
        && String::from_utf8_lossy(&output.stderr).contains("YR_ISOLATION_SETUP_FAILED")
    {
        return Err(io::Error::other(format!(
            "linux_ns isolation setup failed, worker not started (fail-closed): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output)
}
