#![allow(dead_code)]

//! Decoupled, Opt-In Environment / VM / CI Assessment
//!
//! Environment, hypervisor, CI, driver, and timing probes are strictly
//! separated from secret/credential verification and disabled by default in
//! `EnvironmentPolicy::default()`.
//!
//! `assess_environment(policy)` is pure read-only and NEVER mutates
//! `SUSPICION_SHARDS`, `POISON_SEED`, `GLOBAL_ENCRYPTION_KEY`, or
//! `GLOBAL_VIRTUAL_MACHINE_KEY`.

#[cfg(target_os = "windows")]
use crate::protector::anti_debug;

/// Opt-in policy controlling whether environment/VM/CI/driver/timing checks run
/// and whether detected anomalies block `Protector::verify_secret_with_env_gate`.
///
/// All flags default to `false` so legitimate VM, cloud, WSL2/Hyper-V, and CI
/// environments are never falsely rejected by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EnvironmentPolicy {
    pub enable_vm_detection: bool,
    pub enable_ci_detection: bool,
    pub enable_driver_blacklist: bool,
    pub enable_timing_checks: bool,
    pub block_on_anomaly: bool,
}

impl EnvironmentPolicy {
    /// Enables all environment probes in advisory (non-blocking) mode.
    pub const fn advisory() -> Self {
        Self {
            enable_vm_detection: true,
            enable_ci_detection: true,
            enable_driver_blacklist: true,
            enable_timing_checks: true,
            block_on_anomaly: false,
        }
    }

    /// Enables all environment probes and configures `verify_secret_with_env_gate`
    /// to return `Err(VerificationError::EnvironmentBlocked)` on anomalies.
    pub const fn strict_opt_in() -> Self {
        Self {
            enable_vm_detection: true,
            enable_ci_detection: true,
            enable_driver_blacklist: true,
            enable_timing_checks: true,
            block_on_anomaly: true,
        }
    }
}

/// Read-only assessment snapshot produced by `assess_environment(policy)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EnvironmentAssessment {
    pub is_vm: bool,
    pub is_cloud_hypervisor: bool,
    pub is_ci: bool,
    pub vm_drivers_detected: bool,
    pub timing_anomaly: bool,
    pub hypervisor_vendor_detected: bool,
}

impl EnvironmentAssessment {
    /// Returns `true` if any policy-enabled environment indicator was detected.
    pub fn any_anomaly(&self) -> bool {
        self.is_vm
            || self.is_cloud_hypervisor
            || self.is_ci
            || self.vm_drivers_detected
            || self.timing_anomaly
            || self.hypervisor_vendor_detected
    }
}

#[inline]
fn is_truthy_env_var(name: &str) -> bool {
    match std::env::var(name) {
        Ok(val) => {
            let trimmed = val.trim();
            !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("false") && trimmed != "0"
        }
        Err(_) => false,
    }
}

/// Detects standard CI/CD runner environments without treating `"false"` or `"0"` as active.
pub fn is_ci_environment() -> bool {
    const CI_VARS: &[&str] = &[
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "TF_BUILD",
        "JENKINS_URL",
        "BUILDKITE",
        "CIRCLECI",
        "TRAVIS",
        "APPVEYOR",
        "TEAMCITY_VERSION",
    ];
    CI_VARS.iter().any(|&var| is_truthy_env_var(var))
}

/// Evaluates environment indicators strictly according to `policy` without
/// mutating global suspicion shards, `POISON_SEED`, or encryption/VM keys.
pub fn assess_environment(policy: EnvironmentPolicy) -> EnvironmentAssessment {
    let mut assessment = EnvironmentAssessment::default();

    if policy.enable_ci_detection {
        assessment.is_ci = is_ci_environment();
    }

    #[cfg(target_os = "windows")]
    {
        if policy.enable_vm_detection {
            assessment.is_vm = anti_debug::probe_vm_vendor_readonly();
            assessment.is_cloud_hypervisor = anti_debug::probe_hypervisor_present_readonly();
            assessment.hypervisor_vendor_detected = anti_debug::probe_hypervisor_vendor_readonly();
        }
        if policy.enable_driver_blacklist {
            assessment.vm_drivers_detected = anti_debug::probe_blacklisted_drivers_readonly()
                || anti_debug::probe_blacklisted_devices_readonly();
        }
        if policy.enable_timing_checks {
            assessment.timing_anomaly = anti_debug::probe_timing_anomaly_readonly();
        }
    }

    assessment
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_policy_is_opt_in_off() {
        let p = EnvironmentPolicy::default();
        assert!(!p.enable_vm_detection);
        assert!(!p.enable_ci_detection);
        assert!(!p.enable_driver_blacklist);
        assert!(!p.enable_timing_checks);
        assert!(!p.block_on_anomaly);

        let assessment = assess_environment(p);
        assert!(!assessment.any_anomaly());
    }

    #[test]
    fn test_advisory_and_strict_constructors() {
        let adv = EnvironmentPolicy::advisory();
        assert!(adv.enable_vm_detection);
        assert!(adv.enable_ci_detection);
        assert!(adv.enable_driver_blacklist);
        assert!(adv.enable_timing_checks);
        assert!(!adv.block_on_anomaly);

        let strict = EnvironmentPolicy::strict_opt_in();
        assert!(strict.enable_vm_detection);
        assert!(strict.enable_ci_detection);
        assert!(strict.enable_driver_blacklist);
        assert!(strict.enable_timing_checks);
        assert!(strict.block_on_anomaly);
    }

    #[test]
    fn test_ci_env_var_detection() {
        let prev = std::env::var("BUILDKITE").ok();
        std::env::set_var("BUILDKITE", "true");
        assert!(is_ci_environment());
        let a = assess_environment(EnvironmentPolicy {
            enable_ci_detection: true,
            ..Default::default()
        });
        assert!(a.is_ci);
        assert!(a.any_anomaly());

        std::env::set_var("BUILDKITE", "false");
        // Restore or remove
        match prev {
            Some(v) => std::env::set_var("BUILDKITE", v),
            None => std::env::remove_var("BUILDKITE"),
        }
    }
}
