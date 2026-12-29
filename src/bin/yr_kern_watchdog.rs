//! Live Out-of-Process Monitoring Daemon & Watchdog for CE-07 (zero external crates).
//!
//! Spawns a worker child process bound to an OS-kernel lifetime mechanism:
//! - Windows: Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
//! - Linux: `prctl(PR_SET_PDEATHSIG, SIGKILL)` installed in async-signal-safe `pre_exec`
//!   on the single-threaded main parent thread with post-`prctl` `getppid()` race check.
//!   Note Linux kernel semantics: `PR_SET_PDEATHSIG` triggers on creating-parent-thread
//!   termination, is cleared on credential-changing `execve` (setuid/setgid/caps) or
//!   non-dumpable transitions, and is NOT inherited across `fork()` by grandchildren.
//!
//! Enforces strict heartbeat timeout, monotonic policy_epoch, Ed25519/domain/freshness,
//! and fail-closed shutdown on EOF/EPIPE or malformed/duplicate-key IPC frames.

use std::env;
use std::io::{self, BufRead, Write};
use std::process::{self, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use factory_gate::kern_boundary::{evaluate_gate_envelope, parse_strict_json_object, JsonVal, WatchdogState};

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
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
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    extern "system" {
        fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: u32, info: *const c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, proc_handle: Handle) -> i32;
        fn CloseHandle(h: Handle) -> i32;
    }

    pub struct KillOnCloseJob(Handle);

    impl KillOnCloseJob {
        pub fn attach(child: &Child) -> Result<Self, String> {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if job.is_null() {
                    return Err("CreateJobObjectW failed".to_string());
                }
                let mut info: JobObjectExtendedLimitInformation = std::mem::zeroed();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &info as *const _ as *const c_void,
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok == 0 {
                    CloseHandle(job);
                    return Err("SetInformationJobObject failed".to_string());
                }
                let ok2 = AssignProcessToJobObject(job, child.as_raw_handle() as Handle);
                if ok2 == 0 {
                    CloseHandle(job);
                    return Err("AssignProcessToJobObject failed".to_string());
                }
                Ok(Self(job))
            }
        }
    }

    impl Drop for KillOnCloseJob {
        fn drop(&mut self) {
            unsafe {
                if !self.0.is_null() {
                    CloseHandle(self.0);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_pdeathsig {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    const PR_SET_PDEATHSIG: i32 = 1;
    const SIGKILL: i32 = 9;
    const ESRCH: i32 = 3;

    extern "C" {
        fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
        fn getppid() -> i32;
    }

    /// Install Linux `PR_SET_PDEATHSIG(SIGKILL)` inside `CommandExt::pre_exec`.
    ///
    /// Safety & async-signal-safety:
    /// - Invoked while the daemon is single-threaded (before `thread::spawn`), on the
    ///   main OS thread which remains alive for the entire worker lifetime.
    /// - Closure executes only raw `prctl` and `getppid` syscalls and returns
    ///   `io::Error::last_os_error()` / `io::Error::from_raw_os_error(ESRCH)` with
    ///   zero heap allocation, zero locks, and zero stdio/formatting.
    /// - Closes the fork-to-prctl race by verifying `getppid() == expected_ppid`
    ///   immediately after `prctl` succeeds.
    pub fn configure(cmd: &mut Command, parent_pid: u32) {
        let expected_ppid = parent_pid as i32;
        unsafe {
            cmd.pre_exec(move || {
                let rc = prctl(PR_SET_PDEATHSIG, SIGKILL as usize, 0, 0, 0);
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                if getppid() != expected_ppid {
                    return Err(io::Error::from_raw_os_error(ESRCH));
                }
                Ok(())
            });
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut timeout_ms: u64 = 500;
    let mut initial_epoch: u64 = 1;
    let mut worker_cmd: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--heartbeat-timeout-ms" if i + 1 < args.len() => {
                timeout_ms = args[i + 1].parse().unwrap_or(500);
                i += 2;
            }
            "--initial-epoch" if i + 1 < args.len() => {
                initial_epoch = args[i + 1].parse().unwrap_or(1);
                i += 2;
            }
            "--worker" => {
                worker_cmd = args[i + 1..].to_vec();
                break;
            }
            _ => i += 1,
        }
    }

    if worker_cmd.is_empty() {
        eprintln!("MISSING_WORKER_COMMAND");
        process::exit(12);
    }

    // Spawn on the single-threaded main OS thread BEFORE launching the stdin reader thread.
    // On Linux, this guarantees both fork-safety and that the creating parent thread remains
    // alive for the full lifetime of the worker process (PR_SET_PDEATHSIG semantics).
    let mut cmd = Command::new(&worker_cmd[0]);
    cmd.args(&worker_cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(target_os = "linux")]
    linux_pdeathsig::configure(&mut cmd, process::id());

    let mut child = cmd.spawn().unwrap_or_else(|e| {
        eprintln!("WORKER_SPAWN_FAILED:{e}");
        process::exit(10);
    });

    #[cfg(windows)]
    let _job = match win_job::KillOnCloseJob::attach(&child) {
        Ok(j) => j,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!("JOB_ATTACH_FAILED:{e}");
            process::exit(10);
        }
    };

    // Emit worker PID immediately so test harness can verify zero orphans after daemon kill/timeout
    println!("{{\"event\":\"WORKER_STARTED\",\"worker_pid\":{},\"daemon_pid\":{}}}", child.id(), process::id());
    let _ = io::stdout().flush();

    let (tx, rx) = mpsc::channel::<Option<String>>();
    thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    if tx.send(Some(l)).is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = tx.send(None);
                    break;
                }
            }
        }
        let _ = tx.send(None);
    });

    let t0 = Instant::now();
    let mut wd = WatchdogState::new(initial_epoch, 0, timeout_ms);

    loop {
        match rx.recv_timeout(Duration::from_millis(timeout_ms)) {
            Ok(Some(frame)) => {
                let now_ms = t0.elapsed().as_millis() as u64;
                let trimmed = frame.trim();
                if trimmed == "CLEAN_STOP" {
                    let _ = child.kill();
                    let _ = child.wait();
                    println!("{{\"event\":\"CLEAN_STOP_OK\",\"worker_pid\":{}}}", child.id());
                    process::exit(0);
                }
                // Parse strictly
                let obj = match parse_strict_json_object(trimmed) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        println!("{{\"event\":\"FAIL_CLOSED_SHUTDOWN\",\"reason\":\"MALFORMED_FRAME:{e}\"}}");
                        process::exit(10);
                    }
                };
                if let Some(JsonVal::Str(kind)) = obj.get("kind") {
                    if kind == "HEARTBEAT" {
                        if let Err(e) = wd.record_heartbeat(now_ms) {
                            let _ = child.kill();
                            let _ = child.wait();
                            println!("{{\"event\":\"FAIL_CLOSED_SHUTDOWN\",\"reason\":\"{e}\"}}");
                            process::exit(10);
                        }
                        println!("{{\"event\":\"HEARTBEAT_OK\",\"active_epoch\":{}}}", wd.active_epoch);
                        let _ = io::stdout().flush();
                        continue;
                    }
                }
                // Otherwise evaluate full Step-2 policy envelope + monotonic epoch!
                let ev = evaluate_gate_envelope(trimmed);
                let next_ep = match obj.get("policy_epoch") {
                    Some(JsonVal::Int(n)) if *n >= 0 => *n as u64,
                    _ => 0,
                };
                if !ev.workload_start_authorized {
                    let _ = child.kill();
                    let _ = child.wait();
                    println!("{{\"event\":\"FAIL_CLOSED_SHUTDOWN\",\"reason\":\"GATE_DENY:{:?}\"}}", ev.denial_reasons);
                    process::exit(10);
                }
                if let Err(e) = wd.advance_epoch(next_ep) {
                    let _ = child.kill();
                    let _ = child.wait();
                    println!("{{\"event\":\"FAIL_CLOSED_SHUTDOWN\",\"reason\":\"{e}\"}}");
                    process::exit(10);
                }
                let _ = wd.record_heartbeat(now_ms);
                println!("{{\"event\":\"POLICY_ADVANCED\",\"active_epoch\":{}}}", wd.active_epoch);
                let _ = io::stdout().flush();
            }
            Ok(None) => {
                // EOF / EPIPE disconnect -> fail-closed kill worker!
                wd.trip_disconnect("IPC_EOF");
                let _ = child.kill();
                let _ = child.wait();
                println!("{{\"event\":\"FAIL_CLOSED_SHUTDOWN\",\"reason\":\"DAEMON_DISCONNECT_EOF\"}}");
                process::exit(10);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                println!("{{\"event\":\"FAIL_CLOSED_SHUTDOWN\",\"reason\":\"HEARTBEAT_TIMEOUT_EXCEEDED\"}}");
                process::exit(10);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                let _ = child.wait();
                println!("{{\"event\":\"FAIL_CLOSED_SHUTDOWN\",\"reason\":\"IPC_CHANNEL_DISCONNECTED\"}}");
                process::exit(10);
            }
        }
    }
}
