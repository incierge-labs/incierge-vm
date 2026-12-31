// SPDX-License-Identifier: Apache-2.0
//! Machines that take turns on one vCPU, and do not wait for each other.

use std::time::{Duration, Instant};

use crate::backend::HypervisorBackend;
use crate::checkpoint::ChildVm;
use crate::error::{Error, Result};
use crate::vcpu::{Handler, Stop, Vcpu};

/// GICv2 has eight CPU bits in each private interrupt's target mask.
pub const MAX_VCPUS: usize = 8;

/// One ARM cluster. Only MPIDR Aff0 varies, with CPU 0 as the boot CPU.
/// This describes the CPUs in one guest, independent of the number of siblings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcpuTopology(u32);

impl VcpuTopology {
    pub const SINGLE: Self = Self(1);

    pub fn new(vcpus: usize) -> Result<Self> {
        if !(1..=MAX_VCPUS).contains(&vcpus) {
            return Err(Error::InvalidLinux("expected 1 to 8 vCPUs"));
        }
        Ok(Self(vcpus as u32))
    }

    /// MPIDR affinity fields only. The register's RES1 bit is absent from FDT reg.
    pub fn affinities(self) -> std::ops::Range<u32> {
        0..self.0
    }

    /// Bits 15:8 of the GICv2 PPI flags select the CPUs with a local timer.
    pub(crate) fn timer_cpu_mask(self) -> u32 {
        ((1 << self.0) - 1) << 8
    }
}

/// A machine and its host side.
pub struct Sibling<'a> {
    pub machine: &'a mut ChildVm,
    pub handler: &'a mut dyn Handler,
}

/// Run all of `siblings` for `slice` at a time, one after the other, until each has
/// stopped for a reason of its own, or `timeout` has passed for all of them together.
/// Returns why each has stopped, in the same order. If `slice` is zero, no machine could
/// ever go on, so all of them have timed out at once, and none is put on the hardware.
///
/// A machine that fails, which includes that it has used up its quota, is
/// [terminated](ChildVm::terminate). If the hypervisor has a problem with one, its
/// result is that error. The others go on in either case, unless the machine that `host` had
/// before cannot be put back on it: then no guest runs on the VM any more, and that is
/// [the result](Error::Condemned) of all that were not done.
pub fn run_siblings<B: HypervisorBackend>(
    host: &mut Vcpu<'_, B>,
    siblings: &mut [Sibling<'_>],
    slice: Duration,
    timeout: Duration,
) -> Vec<Result<Stop>> {
    if slice.is_zero() {
        return siblings.iter().map(|s| timed_out(s.machine)).collect();
    }
    let start = Instant::now();
    let mut results: Vec<Option<Result<Stop>>> = siblings.iter().map(|_| None).collect();
    while results.iter().any(Option::is_none) {
        for (sibling, result) in siblings.iter_mut().zip(&mut results) {
            if result.is_some() {
                continue;
            }
            let machine = &mut *sibling.machine;
            // Also if there is no time left: that is not why it cannot go on.
            if let Err(error) = host.vm().check_sound() {
                *result = Some(Err(error));
                continue;
            }
            // It is not worth to exchange machines for one that could not do anything.
            if start.elapsed() >= timeout {
                *result = Some(timed_out(machine));
                continue;
            }
            let handler = &mut sibling.handler;
            // Getting the machine onto the hardware takes time as well.
            let entered = machine.enter_and_leave(host, |vcpu| {
                let left = timeout.saturating_sub(start.elapsed());
                vcpu.run(handler, slice.min(left))
            });
            let stop = match entered {
                Ok((stop, Ok(()))) => stop,
                Ok((stop, Err(error))) => {
                    // The next one must not be exchanged with this one.
                    machine.bring_back(host, &error, stop.ok().filter(Stop::is_abnormal));
                    Err(error)
                }
                Err(error) => Err(error),
            };
            *result = match stop {
                Ok(Stop::TimedOut) if start.elapsed() < timeout => None,
                Ok(stop) if stop.is_abnormal() => Some(machine.terminate(stop).map(|()| stop)),
                done => Some(done),
            };
        }
    }
    let done = results.into_iter();
    done.map(|r| r.expect("the loop ends when all are done"))
        .collect()
}

/// The result of a machine for which there is no time.
fn timed_out(machine: &ChildVm) -> Result<Stop> {
    match machine.terminated() {
        Some(cause) => Err(Error::Terminated(cause)),
        None => Ok(Stop::TimedOut),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit::Exit;
    use crate::fake::{self, Fake};
    use crate::memory::PAGE_SIZE;
    use crate::sys::Reg;
    use crate::vcpu::psci;
    use crate::vm::{Perms, Vm};

    const SLICE: Duration = Duration::from_secs(1);
    const PLENTY: Duration = Duration::from_secs(10);
    /// Tells the machines apart.
    const NAME: Reg = Reg::x(19);
    const HOST: u64 = 77;

    /// Uses SME if it is asked to.
    struct Streams;

    impl Handler for Streams {
        fn hypercall(&mut self, imm: u16, _args: &[u64; 8]) -> u64 {
            fake::use_sme();
            if imm == 2 {
                psci::SYSTEM_RESET
            } else {
                psci::SYSTEM_OFF
            }
        }
    }

    fn vm() -> Vm<Fake> {
        let mut vm = Vm::on_backend().unwrap();
        vm.map_ram(0x4000_0000, PAGE_SIZE, Perms::RW).unwrap();
        vm
    }

    /// Two machines that are about to power off, and are called 0 and 1.
    fn siblings(vm: &Vm<Fake>) -> (Vcpu<'_, Fake>, Vec<ChildVm>) {
        let mut vcpu = Vcpu::new(vm, 0, 0).unwrap();
        vcpu.set_reg(NAME, HOST).unwrap();
        let mut machines = vcpu.vm_fork(2).unwrap();
        for (name, machine) in (0..).zip(&mut machines) {
            machine.set_reg(NAME, name);
            machine.set_reg(Reg::x(0), psci::SYSTEM_OFF);
        }
        (vcpu, machines)
    }

    fn run(
        vcpu: &mut Vcpu<'_, Fake>,
        machines: &mut [ChildVm],
        timeout: Duration,
    ) -> Vec<Result<Stop>> {
        let mut handlers = [Streams, Streams];
        let mut siblings: Vec<_> = machines
            .iter_mut()
            .zip(&mut handlers)
            .map(|(machine, handler)| Sibling { machine, handler })
            .collect();
        run_siblings(vcpu, &mut siblings, SLICE, timeout)
    }

    #[test]
    fn retiring_an_sme_child_keeps_its_abnormal_stop() {
        let vm = vm();
        let (mut vcpu, mut machines) = siblings(&vm);
        fake::exits([2, 0, 0].map(|imm| Exit::Hvc { imm }));
        let stops = run(&mut vcpu, &mut machines, PLENTY);
        assert!(matches!(stops[0], Err(Error::SmeActive)));
        assert_eq!(machines[0].terminated(), Some(Stop::Reset));
        assert!(matches!(stops[1], Ok(Stop::PowerOff)));
        assert_eq!(vcpu.reg(NAME).unwrap(), HOST);
    }

    #[test]
    fn a_transient_return_failure_does_not_erase_reset() {
        let vm = vm();
        let (mut vcpu, mut machines) = siblings(&vm);
        machines[0].set_reg(Reg::x(0), psci::SYSTEM_RESET);
        fake::exits([Exit::Hvc { imm: 0 }; 2]);
        fake::fail("unmap", 1, 1);
        let stops = run(&mut vcpu, &mut machines, PLENTY);
        fake::repair();
        assert!(matches!(stops[0], Err(Error::Hypervisor { .. })));
        assert_eq!(machines[0].terminated(), Some(Stop::Reset));
        assert!(matches!(stops[1], Ok(Stop::PowerOff)));
        assert_eq!(vcpu.reg(NAME).unwrap(), HOST);
    }

    #[test]
    fn without_any_time_left_no_machine_gets_onto_the_hardware() {
        let vm = vm();
        let (mut vcpu, mut machines) = siblings(&vm);
        let before = fake::calls("map");
        let stops = run(&mut vcpu, &mut machines, Duration::ZERO);
        assert!(matches!(
            stops[..],
            [Ok(Stop::TimedOut), Ok(Stop::TimedOut)]
        ));
        assert_eq!(fake::calls("map"), before);
        // One that was terminated says so all the same.
        machines[0].terminate(Stop::Reset).unwrap();
        let stops = run(&mut vcpu, &mut machines, Duration::ZERO);
        assert!(matches!(stops[0], Err(Error::Terminated(Stop::Reset))));
        // Control: with some time, the other one does.
        fake::exits([Exit::Hvc { imm: 0 }]);
        let stops = run(&mut vcpu, &mut machines, PLENTY);
        assert!(matches!(stops[1], Ok(Stop::PowerOff)));
        assert!(fake::calls("map") > before);
    }

    #[test]
    fn the_host_is_put_back_before_the_next_machine_runs() {
        let vm = vm();
        for uses_sme in [true, false] {
            let (mut vcpu, mut machines) = siblings(&vm);
            if uses_sme {
                machines[0].set_reg(Reg::x(0), 0);
                fake::exits([1, 0, 0].map(|imm| Exit::Hvc { imm }));
            } else {
                fake::exits([Exit::Hvc { imm: 0 }; 2]);
                // The first one gets onto the hardware, but not off it at once.
                fake::fail("unmap", 1, 1);
            }
            let stops = run(&mut vcpu, &mut machines, PLENTY);
            fake::repair();
            match &stops[0] {
                Err(Error::SmeActive) => assert!(uses_sme),
                Err(Error::Hypervisor { .. }) => assert!(!uses_sme),
                other => panic!("{other:?}"),
            }
            assert!(matches!(stops[1], Ok(Stop::PowerOff)), "{:?}", stops[1]);
            assert_eq!(vcpu.reg(NAME).unwrap(), HOST);
            assert_eq!([0, 1].map(|n| machines[n].reg(NAME)), [0, 1]);
            // Only the one that has lost some of its state cannot go on.
            let over = machines.iter().map(|m| m.terminated().is_some());
            assert!(over.eq([uses_sme, false]));
        }
    }

    #[test]
    fn nothing_runs_if_the_host_cannot_be_put_back() {
        let vm = vm();
        let (mut vcpu, mut machines) = siblings(&vm);
        fake::exits([Exit::Hvc { imm: 0 }; 2]);
        fake::fail("unmap", 1, usize::MAX);
        let stops = run(&mut vcpu, &mut machines, PLENTY);
        fake::repair();
        assert!(matches!(stops[0], Err(Error::Hypervisor { .. })));
        assert!(matches!(stops[1], Err(Error::Condemned)));
        assert!(matches!(vcpu.run_once(), Err(Error::Condemned)));
        fake::exits([]);
    }

    /// Takes longer than there is time.
    struct Late(Duration);

    impl Handler for Late {
        fn hypercall(&mut self, _imm: u16, _args: &[u64; 8]) -> u64 {
            std::thread::sleep(self.0);
            0
        }
    }

    #[test]
    fn a_host_that_is_lost_is_the_result_also_when_the_time_is_over() {
        const LIMIT: Duration = Duration::from_millis(100);
        for is_lost in [true, false] {
            let vm = vm();
            let (mut vcpu, mut machines) = siblings(&vm);
            fake::exits([Exit::Hvc { imm: 1 }]);
            if is_lost {
                fake::fail("unmap", 1, usize::MAX);
            }
            let mut handlers = [Late(2 * LIMIT), Late(2 * LIMIT)];
            let mut both: Vec<_> = machines
                .iter_mut()
                .zip(&mut handlers)
                .map(|(machine, handler)| Sibling { machine, handler })
                .collect();
            let stops = run_siblings(&mut vcpu, &mut both, SLICE, LIMIT);
            fake::repair();
            fake::exits([]);
            if is_lost {
                assert!(matches!(stops[0], Err(Error::Hypervisor { .. })));
                assert!(matches!(stops[1], Err(Error::Condemned)));
            } else {
                // Control: otherwise, it is the time.
                assert!(matches!(stops[1], Ok(Stop::TimedOut)), "{:?}", stops[1]);
            }
        }
    }
}
