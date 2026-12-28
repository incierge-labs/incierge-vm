// SPDX-License-Identifier: Apache-2.0
//! Which machine has which devices.
//!
//! There are three kinds of machine. One that works has no network card and gets out
//! only through tools that the host performs for it. One that verifies has nothing at
//! all but the log and the Done Gate: what it judges by is in its RAM, where it can only
//! read it, and nothing that it says gets anywhere but to the host. One that manages has
//! the network, but neither tools nor a say in verdicts. It alone can ask the host for
//! other machines, through [`Device::Control`], and the host decides.
//!
//! [`VmRole::permits`] is the one table for this. The bus refuses to be given any other
//! device, the VMM to connect one to a machine, and calls of functions that are not in
//! here are refused as [`NoDevice`](ivm_proto::RefusalCode::NoDevice), and logged.

use ivm_proto::bus::{Device, Function};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmRole {
    /// Runs what agents want to run.
    Worker,
    /// Judges what a worker has made, without a way to the outside.
    Verifier,
    /// Runs services of the host.
    Management,
}

/// Devices that are not on the bus, but have their own port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Port {
    /// [`VirtioWag`](crate::VirtioWag).
    Wag,
    /// [`Workspace`](crate::Workspace).
    Workspace,
    /// [`Uart`](crate::Uart).
    Uart,
    /// Anything else that the VMM would pass on to the host.
    Other,
}

/// Somebody has tried to give a machine something that it must not have.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a {role:?} machine must not have {what}")]
pub struct TopologyViolation {
    pub role: VmRole,
    pub what: String,
}

impl VmRole {
    pub const ALL: [Self; 3] = [Self::Worker, Self::Verifier, Self::Management];

    /// Whether machines in this role can use `function`. The device is there if they can
    /// use any of its functions.
    pub fn permits(self, device: Device, function: Function) -> bool {
        use Device::*;
        let is_verdict = function == Function::DoneGateVerdict;
        match self {
            Self::Worker => match device {
                Network | Control => false,
                DoneGate => !is_verdict,
                _ => true,
            },
            Self::Verifier => is_verdict,
            Self::Management => !matches!(
                device,
                Capability | Budget | Verification | Checkpoint | DoneGate
            ),
        }
    }

    pub fn has_device(self, device: Device) -> bool {
        let mut own = Function::ALL.iter().filter(|f| f.device() == device);
        own.any(|&f| self.permits(device, f))
    }

    pub fn has_port(self, port: Port) -> bool {
        match self {
            Self::Worker => true,
            Self::Verifier => false,
            Self::Management => port != Port::Wag,
        }
    }

    pub fn check_device(self, device: Device) -> Result<(), TopologyViolation> {
        self.check(self.has_device(device), device.name())
    }

    pub fn check_port(self, port: Port) -> Result<(), TopologyViolation> {
        self.check(self.has_port(port), &format!("{port:?}"))
    }

    fn check(self, is_permitted: bool, what: &str) -> Result<(), TopologyViolation> {
        let violation = || TopologyViolation {
            role: self,
            what: what.into(),
        };
        is_permitted.then_some(()).ok_or_else(violation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verifier_has_the_done_gate_and_nothing_else() {
        let devices = |role: VmRole| -> Vec<Device> {
            let mut all = Device::ALL.to_vec();
            all.retain(|&d| role.has_device(d));
            all
        };
        assert_eq!(devices(VmRole::Verifier), [Device::DoneGate]);
        let functions: Vec<_> = Function::ALL
            .iter()
            .filter(|f| VmRole::Verifier.permits(f.device(), **f))
            .collect();
        assert_eq!(functions, [&Function::DoneGateVerdict]);
        for port in [Port::Wag, Port::Workspace, Port::Uart, Port::Other] {
            assert!(VmRole::Verifier.check_port(port).is_err());
        }
        assert!(!devices(VmRole::Worker).contains(&Device::Network));
        assert_eq!(devices(VmRole::Worker).len(), Device::ALL.len() - 2);
        assert!(devices(VmRole::Management).contains(&Device::Network));
        // Only one role can ask for machines, and it has no way to spend or to decide.
        for role in VmRole::ALL {
            let is_management = role == VmRole::Management;
            assert_eq!(devices(role).contains(&Device::Control), is_management);
        }
        for device in [Device::Budget, Device::Capability, Device::DoneGate] {
            assert!(!devices(VmRole::Management).contains(&device));
        }
    }

    #[test]
    fn no_role_has_both_a_way_out_and_a_say_in_verdicts_and_none_has_both_ways_out() {
        for role in VmRole::ALL {
            let network = role.has_device(Device::Network);
            let wag = role.has_port(Port::Wag);
            let verdict = role.permits(Device::DoneGate, Function::DoneGateVerdict);
            assert!(!(verdict && (network || wag)), "{role:?}");
            assert!(!(network && wag), "{role:?}");
        }
    }
}
