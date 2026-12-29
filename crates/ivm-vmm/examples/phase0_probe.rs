// SPDX-License-Identifier: Apache-2.0
//! One observation per process. Run through scripts/run_phase0_probe.py for
//! signing, clean allocator environments and interleaved scheduler trials.

#[macro_use]
#[path = "../tests/common/mod.rs"]
mod common;
#[path = "phase0/accounting.rs"]
mod accounting;
#[path = "phase0/clocks.rs"]
mod clocks;
#[path = "../tests/common/kernel_host.rs"]
mod kernel_host;
#[path = "phase0/ram.rs"]
mod ram;

use std::thread;
use std::time::{Duration, Instant};

use ivm_vmm::{CheckpointFile, PAGE_SIZE};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Serialize)]
struct Reading {
    iteration: usize,
    phys_footprint: u64,
    page_table: u64,
    internal: u64,
    internal_compressed: u64,
    anonymous: u64,
    open_fd_count: u64,
    mach_port_count: u64,
    compressor_page_count: u64,
    system_compressor_bytes: u64,
}

fn compressor_pages() -> u64 {
    unsafe extern "C" {
        static mach_task_self_: u32;
        fn mach_host_self() -> u32;
        fn mach_port_deallocate(task: u32, port: u32) -> i32;
    }
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: HOST_VM_INFO64_COUNT counts i32 words of the SDK structure.
    // Release the acquired host right even if sampling failed.
    unsafe {
        let mut stats: libc::vm_statistics64 = std::mem::zeroed();
        let port = mach_host_self();
        let status = libc::host_statistics64(
            port,
            libc::HOST_VM_INFO64,
            (&raw mut stats).cast(),
            &mut count,
        );
        assert_eq!(mach_port_deallocate(mach_task_self_, port), 0);
        assert_eq!(status, 0);
        assert_eq!(count, libc::HOST_VM_INFO64_COUNT);
        stats.compressor_page_count.into()
    }
}

fn read(iteration: usize) -> Reading {
    let [phys_footprint, page_table, internal, internal_compressed] = accounting::balances();
    let compressor_page_count = compressor_pages();
    Reading {
        iteration,
        phys_footprint,
        page_table,
        internal,
        internal_compressed,
        anonymous: internal + internal_compressed,
        // Exclude the descriptor used to enumerate /dev/fd.
        open_fd_count: std::fs::read_dir("/dev/fd")
            .unwrap()
            .try_fold(0u64, |count, entry| entry.map(|_| count + 1))
            .unwrap()
            - 1,
        mach_port_count: accounting::ports(),
        compressor_page_count,
        system_compressor_bytes: compressor_page_count * PAGE_SIZE as u64,
    }
}

fn sample() -> Value {
    let mut result = json!(read(0));
    result.as_object_mut().unwrap().remove("iteration");
    result
}

fn churn() {
    let start = std::sync::Barrier::new(8);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                start.wait();
                for _ in 0..32 {
                    let blocks: Vec<_> = (1..=512).map(|n| vec![1_u8; 16 * n]).collect();
                    drop(std::hint::black_box(blocks));
                }
            });
        }
    });
}

fn cycles(warm: bool) -> Value {
    if warm {
        churn();
    }
    let mut samples = Vec::with_capacity(6);
    let mut peak = None;
    kernel_host::booted(1 << 20, |host, mut machine| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoint");
        let mut highest = read(0);
        samples.push(highest);
        for n in 1..=1000 {
            // One real save/load pair per cycle, carrying the restored machine
            // forward. The mutation must remain confined to the discarded one.
            {
                let text = format!("snapshot-{n}");
                host.ok(&mut machine, &["keep", &text]);
                let id = machine.checkpoint().unwrap().save(&path).unwrap();
                host.ok(&mut machine, &["keep", "changed"]);
                host.ok(&mut machine, &["fill", "4", "9"]);
                let file = CheckpointFile::open(&path).unwrap();
                assert_eq!(file.id(), id);
                let mut restored = file.load().unwrap().thaw();
                assert_eq!(host.ok(&mut restored, &["recall"]), text);
                assert_eq!(host.ok(&mut machine, &["recall"]), "changed");
                machine = restored;
                std::fs::remove_file(&path).unwrap();
            }
            let reading = read(n);
            if reading.phys_footprint > highest.phys_footprint {
                highest = reading;
            }
            if matches!(n, 2 | 10 | 100 | 500 | 1000) {
                samples.push(reading);
            }
        }
        peak = Some(highest);
    });
    json!({"samples": samples, "peak": peak})
}

fn wake(interactive: bool) -> Value {
    // <pthread/qos.h> and <sys/qos.h>. Read back the thread class even
    // when no class was requested by this probe. Darwin-BG is independent.
    const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(class: u32, priority: i32) -> i32;
        fn pthread_get_qos_class_np(
            thread: libc::pthread_t,
            class: *mut u32,
            priority: *mut i32,
        ) -> i32;
    }
    let (mut class, mut priority) = (0, 0);
    // SAFETY: current thread, valid class and writable out-parameters.
    unsafe {
        if interactive {
            assert_eq!(
                pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0),
                0
            );
        }
        assert_eq!(
            pthread_get_qos_class_np(libc::pthread_self(), &mut class, &mut priority),
            0
        );
    }
    if interactive {
        assert_eq!((class, priority), (QOS_CLASS_USER_INTERACTIVE, 0));
    }
    let qos = match class {
        QOS_CLASS_USER_INTERACTIVE => "QOS_CLASS_USER_INTERACTIVE",
        0x19 => "QOS_CLASS_USER_INITIATED",
        0x15 => "QOS_CLASS_DEFAULT",
        0x11 => "QOS_CLASS_UTILITY",
        0x09 => "QOS_CLASS_BACKGROUND",
        0 => "QOS_CLASS_UNSPECIFIED",
        _ => panic!("unknown pthread QoS class {class}"),
    };
    // SAFETY: PRIO_DARWIN_PROCESS (sys/resource.h), current process.
    let background = unsafe { libc::getpriority(4, 0) };
    assert!(matches!(background, 0 | 1));
    let start = Instant::now();
    thread::sleep(Duration::from_millis(20));
    let elapsed = start.elapsed();
    json!({
        "darwin_bg": background == 1, "thread_qos_class": qos,
        "relative_priority": priority, "elapsed_ms": elapsed.as_secs_f64() * 1000.0
    })
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 3);
    assert_eq!(args[1], "--submode");
    let result = match args[2].as_str() {
        "wake" => wake(false),
        "wake-interactive" => wake(true),
        "counters" => clocks::counters(),
        "rewind" => clocks::rewind(),
        "sparse" => ram::sparse(false),
        "sparse-linear-read" => ram::sparse(true),
        "cycles" => cycles(false),
        "cycles-warm" => cycles(true),
        "linux" => clocks::linux(),
        name => {
            let (path, kind) = name
                .strip_prefix("alloc-")
                .and_then(|rest| rest.split_once('-'))
                .expect("unknown probe submode");
            ram::alloc(kind, path)
        }
    };
    println!("{result}");
}
