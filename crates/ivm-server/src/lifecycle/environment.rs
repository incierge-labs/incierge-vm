// SPDX-License-Identifier: Apache-2.0
//! Inspect the process that would create the VM, including both Darwin background
//! policies. A foreground subprocess alone cannot establish the caller's QoS.
use ivm_lifecycle::admission::{Limits, Terrain};
use serde_json::{Value, json};
use std::{fs, io, path::Path, process::Command};

fn read(tool: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(tool).args(args).output().ok()?;
    out.status.success().then(|| {
        String::from_utf8(out.stdout)
            .ok()
            .map(|s| s.trim().to_owned())
    })?
}

fn entitlements() -> Option<Value> {
    let exe = std::env::current_exe().ok()?;
    let exe = exe.to_str()?;
    read("/usr/bin/codesign", &["--verify", "--strict", exe])?;
    let plist = read(
        "/usr/bin/codesign",
        &["-d", "--entitlements", "-", "--xml", exe],
    )?;
    // Use plutil for typed booleans (a false entitlement still has a key).
    let mut file = tempfile::NamedTempFile::new().ok()?;
    io::Write::write_all(&mut file, plist.as_bytes()).ok()?;
    let json = read(
        "/usr/bin/plutil",
        &["-convert", "json", "-o", "-", file.path().to_str()?],
    )?;
    serde_json::from_str(&json).ok()
}

#[allow(unsafe_code)]
fn scheduling() -> (i32, i32, u32) {
    unsafe extern "C" {
        fn qos_class_self() -> u32;
    }
    // SAFETY: query-only calls without pointers, with 0 selecting this thread/process.
    unsafe {
        (
            libc::getpriority(libc::PRIO_DARWIN_THREAD, 0),
            libc::getpriority(libc::PRIO_DARWIN_PROCESS, 0),
            qos_class_self(),
        )
    }
}

fn rust_target(target: &str) -> bool {
    read("rustc", &["--print", "target-libdir", "--target", target])
        .and_then(|dir| fs::read_dir(dir).ok())
        .is_some_and(|entries| {
            entries.flatten().any(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with("libcore-") && name.ends_with(".rlib")
            })
        })
}

// Probe the nearest existing location without creating a daemon state directory.
fn volume(path: &Path) -> io::Result<(bool, u64)> {
    let parent = path
        .ancestors()
        .find(|p| p.exists() || p.is_symlink())
        .ok_or(io::ErrorKind::NotFound)?;
    let stat = rustix::fs::statfs(parent)?;
    let free = stat
        .f_bavail
        .checked_mul(u64::from(stat.f_bsize))
        .ok_or(io::ErrorKind::InvalidData)?;
    let apfs = stat
        .f_fstypename
        .map(|byte| byte as u8)
        .starts_with(b"apfs\0");
    let probe = tempfile::tempdir_in(parent)?;
    let source = probe.path().join("source");
    let fork = probe.path().join("fork");
    fs::write(&source, b"original")?;
    ivm_driver::clone_file(&source, &fork)?;
    fs::write(fork, b"changed")?;
    Ok((apfs && fs::read(source)? == b"original", free))
}

pub fn inspect(path: &Path) -> Value {
    let chip = read("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]);
    let macos = read("/usr/bin/sw_vers", &["-productVersion"]);
    let signed = entitlements().unwrap_or_default();
    let hvf = signed["com.apple.security.hypervisor"] == true
        && read("/usr/sbin/sysctl", &["-n", "kern.hv_support"]).as_deref() == Some("1")
        && ivm_vmm::Vm::new().is_ok();
    let vz = signed["com.apple.security.virtualization"] == true && ivm_driver::vz::is_supported();
    let (thread, process, qos) = scheduling();
    let compressor = read("/usr/bin/vm_stat", &[]).and_then(|out| {
        out.lines()
            .find_map(|s| s.strip_prefix("Pages occupied by compressor:"))
            .and_then(|s| s.trim().trim_end_matches('.').parse::<u64>().ok())
            .and_then(|pages| pages.checked_mul(ivm_vmm::PAGE_SIZE as u64))
    });
    let python = read(
        "python3",
        &[
            "-B",
            "-c",
            "import sys; sys.exit(sys.version_info < (3,10))",
        ],
    )
    .is_some();
    let ram = Terrain::measure().ok();
    let available = ram.map(|r| r.available_ram_bytes);
    let min_ram = crate::linux_backend::RAM_BYTES as u64 + Limits::default().headroom_bytes;
    let min_disk = crate::cas::DEFAULT_MAX_BYTES + crate::linux_backend::RAM_BYTES as u64;
    let volume = std::path::absolute(path).and_then(|p| volume(&p));
    let disk = volume.as_ref().ok().map(|v| v.1);
    let socket_bytes = path.join("ivm.sock").as_os_str().len();
    let checks = json!({
        "chip": cfg!(target_arch="aarch64") && chip.as_ref().is_some_and(|s|s.starts_with("Apple ")),
        "macos": macos.as_ref().and_then(|v|v.split('.').next()?.parse::<u32>().ok()).is_some_and(|n| n>=14),
        "hvf":hvf, "vz":vz, "state_dir": !path.as_os_str().is_empty() && volume.is_ok(),
        "apfs":volume.as_ref().is_ok_and(|v|v.0),
        "foreground_qos":thread == 0 && process == 0 && qos != 0x09,
        "socket_path":crate::server::check_socket_path(&path.join("ivm.sock")).is_ok(),
        "ram":available.is_some_and(|a|a>=min_ram), "disk":disk.is_some_and(|d|d>=min_disk),
        "compressor":compressor.is_some(), "python_3_10":python,
        "rust_targets":(["aarch64-apple-darwin","aarch64-unknown-linux-musl","aarch64-unknown-none"].into_iter().all(rust_target)),
        "xcode": read("/usr/bin/xcode-select",&["-p"]).is_some()
    });
    let failed: Vec<_> = checks
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, ok)| **ok != true)
        .map(|(k, _)| k)
        .collect();
    json!({
        "healthy":failed.is_empty(), "checks":checks, "missing":failed,
        "chip":chip, "macos":macos, "socket_bytes":socket_bytes, "socket_max_bytes":95,
        "qos_class":qos,"thread_policy":thread,"process_policy":process,
        "system_compressor_bytes":compressor, "available_ram_bytes":available, "min_ram_bytes":min_ram,
        "free_disk_bytes":disk,"min_disk_bytes":min_disk,
        "state_dir_error":volume.err().map(|e|e.to_string())
    })
}
