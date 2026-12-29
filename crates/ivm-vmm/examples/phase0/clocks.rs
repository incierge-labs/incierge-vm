// SPDX-License-Identifier: Apache-2.0
//! Compare the counters at EL1 and the time Linux exposes to its processes.

#[path = "../../tests/common/linux_guest.rs"]
mod linux_guest;

use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ivm_vmm::{
    CancelHandle, ChildVm, Exit, Handler, LinuxGuest, Reg, Stop, SystemAccess, Vcpu, Vm,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::common;

fn pause_ms(ms: u64) -> f64 {
    let start = Instant::now();
    thread::sleep(Duration::from_millis(ms));
    start.elapsed().as_secs_f64() * 1e3
}

/// If CNTPCT_EL0 traps, verify the exact instruction before skipping it.
/// Leave its value absent so a trapped read cannot be mistaken for zero.
fn read_counters(cpu: &mut Vcpu<'_>) -> (u64, u64, Option<u64>) {
    let physical = match cpu.run_once().unwrap() {
        Exit::Hvc { imm: 1 } => Some(cpu.reg(Reg::x(2)).unwrap()),
        Exit::SystemRegister(SystemAccess {
            register: 0xdf01, // S3_3_C14_C0_1
            write: false,
            reg: 2,
        }) => {
            let pc = cpu.reg(Reg::PC).unwrap();
            assert_eq!(pc, common::RAM + 12);
            cpu.set_reg(Reg::PC, pc + 4).unwrap();
            assert_eq!(cpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
            None
        }
        other => panic!("unexpected counter exit {other:?}"),
    };
    (
        cpu.reg(Reg::x(0)).unwrap(),
        cpu.reg(Reg::x(1)).unwrap(),
        physical,
    )
}

pub fn counters() -> Value {
    let vm = common::vm_with(guest!(
        "10:",
        "isb",
        "mrs x0, CNTFRQ_EL0",
        "mrs x1, CNTVCT_EL0",
        "mrs x2, CNTPCT_EL0",
        "hvc #1",
        "b 10b",
    ));
    let mut cpu = common::boot(&vm);
    let (hz, v0, p0) = read_counters(&mut cpu);
    let elapsed = pause_ms(300);
    let (hz1, v1, p1) = read_counters(&mut cpu);
    assert_eq!(hz, hz1);
    assert!(hz > 0);
    assert_eq!(p0.is_some(), p1.is_some());
    json!({
        "cntfrq_el0_hz": hz,
        "counter_quantum_ns": 1e9 / hz as f64,
        "cntpct_el0_access": if p0.is_some() { "direct" } else { "EC_SYS64" },
        "host_sleep_ms": elapsed,
        "cntvct_el0_ticks": [v0, v1],
        "cntpct_el0_ticks": [p0, p1],
        "cntvct_delta_ticks": v1 - v0,
        "cntpct_delta_ticks": p0.zip(p1).map(|(before, after)| after - before),
    })
}

fn virtual_ticks(cpu: &mut Vcpu<'_>) -> u64 {
    assert_eq!(cpu.run_once().unwrap(), Exit::Hvc { imm: 1 });
    cpu.reg(Reg::x(1)).unwrap()
}

pub fn rewind() -> Value {
    let vm = common::vm_with(guest!(
        "mrs x0, CNTFRQ_EL0",
        "10:",
        "isb",
        "mrs x1, CNTVCT_EL0",
        "hvc #1",
        "b 10b",
    ));
    let mut cpu = common::boot(&vm);
    let initial = virtual_ticks(&mut cpu);
    let checkpoint = cpu.checkpoint().unwrap();
    let hz = checkpoint.reg(Reg::x(0));
    assert!(hz > 0);
    let record = |elapsed: f64, ticks: u64| {
        let delta = ticks - initial;
        json!({
            "host_sleep_ms": elapsed,
            "cntvct_el0_ticks": ticks,
            "cntvct_delta_ticks": delta,
            "cntvct_delta_ms": delta as f64 * 1e3 / hz as f64,
        })
    };

    // Cross the restore path with the pause position. Within each path
    // the only change is which side of CpuState::restore hosts the delay.
    cpu.vm_rewind(&checkpoint).unwrap();
    let immediate = record(pause_ms(200), virtual_ticks(&mut cpu));
    let elapsed = pause_ms(200);
    cpu.vm_rewind(&checkpoint).unwrap();
    let delayed = record(elapsed, virtual_ticks(&mut cpu));

    let mut children = checkpoint.vm_fork(2).unwrap();
    let early = children[0]
        .enter(&mut cpu, |cpu| record(pause_ms(200), virtual_ticks(cpu)))
        .unwrap();
    let elapsed = pause_ms(200);
    let late = record(elapsed, children[1].enter(&mut cpu, virtual_ticks).unwrap());
    json!({
        "cntfrq_el0_hz": hz,
        "initial_cntvct_el0_ticks": initial,
        "vm_rewind_immediate": immediate,
        "vm_rewind_after_pause": delayed,
        "child_enter_before_pause": early,
        "child_pre_run": late,
    })
}

struct AtPrompt(CancelHandle);

impl Handler for AtPrompt {
    fn sent(&mut self, output: &[u8]) {
        if output.ends_with(b"\n> ") {
            self.0.cancel().unwrap();
        }
    }
}

fn prompt(cpu: &mut Vcpu<'_>, guest: &mut ChildVm, command: Option<&str>) -> String {
    let board = guest.board_mut().unwrap();
    let start = board.output().len();
    if let Some(line) = command {
        board.send(format!("{line}\n").as_bytes()).unwrap();
    }
    let mut handler = AtPrompt(cpu.cancel_handle());
    let stop = guest.run(cpu, &mut handler, common::PLENTY).unwrap();
    let output =
        String::from_utf8_lossy(&guest.board().unwrap().output()[start..]).replace('\r', "");
    assert_eq!(stop, Stop::Canceled, "{output}");
    let output = output.strip_suffix("\n> ").unwrap();
    if command.is_none() {
        return output.to_owned();
    }
    // Kernel messages can arrive during the command, especially on resume.
    let mut lines = output
        .lines()
        .filter(|line| !line.starts_with('[') && !line.is_empty());
    let reply = lines.next().unwrap().to_owned();
    if command == Some("exec /clocks") {
        assert_eq!(lines.next(), Some("exit code 0 signal 0"), "{output}");
    }
    assert_eq!(lines.next(), None, "{output}");
    reply
}

#[derive(Serialize)]
struct Sample {
    host_unix_ms: i64,
    guest_realtime_ms: i64,
    guest_monotonic_ms: i64,
    guest_rtc0_since_epoch_s: i64,
    host_sample_span_ms: i64,
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn clocks(cpu: &mut Vcpu<'_>, guest: &mut ChildVm) -> Sample {
    let host_unix_ms = unix_ms();
    let reply = prompt(cpu, guest, Some("exec /clocks"));
    let rtc = prompt(cpu, guest, Some("cat /sys/class/rtc/rtc0/since_epoch"));
    let host_sample_span_ms = unix_ms() - host_unix_ms;
    assert!(host_sample_span_ms >= 0, "host clock moved backwards");
    let times = reply
        .strip_prefix("clocks ")
        .unwrap()
        .split_once(' ')
        .unwrap();
    Sample {
        host_unix_ms,
        guest_realtime_ms: times.0.parse().unwrap(),
        guest_monotonic_ms: times.1.parse().unwrap(),
        guest_rtc0_since_epoch_s: rtc.parse().unwrap(),
        host_sample_span_ms,
    }
}

fn stall_timeout(reply: &str) -> Result<Option<u32>, std::num::ParseIntError> {
    // The Linux init shell reports ENOENT as "error 2". A read failure or
    // malformed value must not masquerade as an absent sysfs parameter.
    match reply {
        "error 2" => Ok(None),
        value => value.parse().map(Some),
    }
}

fn timer_ok(ms: u64) -> bool {
    // Match the in-guest timer control in tests/linux.rs.
    (50..500).contains(&ms)
}

pub fn linux() -> Value {
    let mut vm = Vm::new().unwrap();
    // Linux accepts concatenated newc archives. Append one read-only
    // command to the same initramfs as the System C integration tests.
    let command = std::fs::read(std::env::var_os("IVM_PHASE0_CLOCKS").unwrap()).unwrap();
    let mut initramfs = linux_guest::initramfs().to_vec();
    initramfs.extend(
        ivm_vmm::Initramfs::new()
            .file("clocks", 0o555, &command)
            .finish(),
    );
    let entry = LinuxGuest {
        image: linux_guest::kernel(),
        initramfs: &initramfs,
        command_line: "console=ttyS0 panic=-1",
        ram_bytes: 128 << 20,
    }
    .load(&mut vm)
    .unwrap();
    let mut cpu = entry.power_on(&vm).unwrap();
    let mut guest = cpu.vm_fork(1).unwrap().remove(0);
    let boot = prompt(&mut cpu, &mut guest, None);
    assert!(boot.contains("Linux version 6.1.155"));
    let rtc = prompt(&mut cpu, &mut guest, Some("cat /sys/class/rtc/rtc0/name"));
    assert!(rtc.starts_with("rtc-pl031 "));
    let timeout = stall_timeout(&prompt(
        &mut cpu,
        &mut guest,
        Some("cat /sys/module/rcupdate/parameters/rcu_cpu_stall_timeout"),
    ))
    .unwrap();

    let before = clocks(&mut cpu, &mut guest);
    let checkpoint = guest.checkpoint().unwrap();
    let elapsed = pause_ms(3_000);
    let mut resumed = checkpoint.vm_fork(1).unwrap().remove(0);
    let after = clocks(&mut cpu, &mut resumed);

    // An equal millisecond reading alone cannot distinguish a paused clock
    // from one that no longer advances. Check an in-guest timer as well.
    let timer = prompt(&mut cpu, &mut resumed, Some("sleep 50"));
    let timer_ms: u64 = timer
        .strip_prefix("slept ")
        .unwrap()
        .strip_suffix(" ms")
        .unwrap()
        .parse()
        .unwrap();
    let reason = match timeout {
        Some(seconds) if timer_ms < u64::from(seconds) * 1000 => format!(
            "The 50 ms timer window ({timer_ms} ms elapsed) is shorter than rcu_cpu_stall_timeout ({seconds} s)."
        ),
        Some(_) => "The 50 ms timer checks clock progress only. It does not monitor RCU grace periods.".into(),
        None => "Guest sysfs lacks rcu_cpu_stall_timeout. The 50 ms window is shorter than the typical 21 s timeout.".into(),
    };
    let host_delta = after.host_unix_ms - before.host_unix_ms;
    let real_delta = after.guest_realtime_ms - before.guest_realtime_ms;
    let monotonic_delta = after.guest_monotonic_ms - before.guest_monotonic_ms;
    let rtc_matches = [&before, &after].iter().all(|s| {
        (s.host_unix_ms / 1000..=(s.host_unix_ms + s.host_sample_span_ms) / 1000)
            .contains(&s.guest_rtc0_since_epoch_s)
    });
    json!({
        "rtc_driver": rtc,
        "before": before,
        "after": after,
        "host_sleep_ms": elapsed,
        "host_delta_ms": host_delta,
        "realtime_delta_ms": real_delta,
        "realtime_lag_before_ms": before.host_unix_ms - before.guest_realtime_ms,
        "realtime_lag_after_ms": after.host_unix_ms - after.guest_realtime_ms,
        "realtime_lag_growth_ms": host_delta - real_delta,
        "monotonic_delta_ms": monotonic_delta,
        "monotonic_non_decreasing": monotonic_delta >= 0,
        "rtc_matches_host": rtc_matches,
        "post_resume_sleep_50_ms": timer_ms,
        "post_restore_50ms_timer_ok": timer_ok(timer_ms),
        "rcu_cpu_stall_timeout": timeout,
        "rcu_stall_verdict": "Unmeasurable",
        "rcu_stall_reason": reason,
    })
}

#[test]
fn timeout_distinguishes_missing_from_read_failure() {
    assert_eq!(stall_timeout("21"), Ok(Some(21)));
    assert_eq!(stall_timeout("error 2"), Ok(None));
    assert!(stall_timeout("error 13").is_err());
    assert!(stall_timeout("").is_err());
}

#[test]
fn restored_timer_must_advance_within_bounds() {
    assert!(!timer_ok(49));
    assert!(timer_ok(50));
    assert!(timer_ok(499));
    assert!(!timer_ok(500));
}
