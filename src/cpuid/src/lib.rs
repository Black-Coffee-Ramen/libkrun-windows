// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

#![deny(missing_docs)]
//! Utility for configuring the CPUID (CPU identification) for the guest microVM.

#![cfg(target_arch = "x86_64")]

#[cfg(target_os = "linux")]
use kvm_bindings::CpuId;

#[cfg(not(target_os = "linux"))]
#[allow(missing_docs)]
mod dummy {
    // Placeholder for non-Linux platforms
    #[derive(Clone, Debug, Default)]
    pub struct CpuId;
    
    impl CpuId {
        pub fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut []
        }
    }
}
#[cfg(not(target_os = "linux"))]
use dummy::CpuId;

#[cfg(target_os = "linux")]
mod common;
#[cfg(target_os = "linux")]
use crate::common::*;

/// Contains helper methods for bit operations.
pub mod bit_helper;

#[cfg(target_os = "linux")]
mod template;
#[cfg(target_os = "linux")]
pub use crate::template::c3;
#[cfg(target_os = "linux")]
pub use crate::template::t2;

mod cpu_leaf;

#[cfg(target_os = "linux")]
mod transformer;
#[cfg(target_os = "linux")]
use crate::transformer::*;
#[cfg(target_os = "linux")]
pub use crate::transformer::{Error, VmSpec};

#[cfg(not(target_os = "linux"))]
#[allow(missing_docs)]
pub type Error = std::io::Error; // placeholder or dummy

#[cfg(not(target_os = "linux"))]
#[allow(missing_docs)]
#[derive(Clone, Debug)]
pub struct VmSpec; // dummy placeholder

mod brand_string;

/// Sets up the CPUID entries for the given vcpu.
///
/// # Arguments
///
/// * `kvm_cpuid` - KVM related structure holding the relevant CPUID info.
/// * `vm_spec` - The specifications of the VM.
///
/// # Example
/// ```
/// use krun_cpuid::{filter_cpuid, VmSpec};
/// use kvm_bindings::{CpuId, KVM_MAX_CPUID_ENTRIES};
/// use kvm_ioctls::Kvm;
///
/// let kvm = Kvm::new().unwrap();
/// let mut kvm_cpuid: CpuId = kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES).unwrap();
///
/// let vm_spec = VmSpec::new(0, 1, true, false).unwrap();
///
/// filter_cpuid(&mut kvm_cpuid, &vm_spec).unwrap();
///
/// // Get expected `kvm_cpuid` entries.
/// let entries = kvm_cpuid.as_mut_slice();
/// ```
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg(target_os = "linux")]
pub fn filter_cpuid(kvm_cpuid: &mut CpuId, vm_spec: &VmSpec) -> Result<(), Error> {
    let maybe_cpuid_transformer: Option<&dyn CpuidTransformer> = match vm_spec.cpu_vendor_id() {
        VENDOR_ID_INTEL => Some(&intel::IntelCpuidTransformer {}),
        VENDOR_ID_AMD => Some(&amd::AmdCpuidTransformer {}),
        _ => None,
    };

    if let Some(cpuid_transformer) = maybe_cpuid_transformer {
        cpuid_transformer.process_cpuid(kvm_cpuid, vm_spec)?;
    }

    Ok(())
}

// Stub for non-Linux platforms
#[cfg(not(target_os = "linux"))]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[allow(missing_docs)]
pub fn filter_cpuid(_kvm_cpuid: &mut CpuId, _vm_spec: &VmSpec) -> Result<(), Error> {
    // On non-Linux platforms, this is a no-op
    Ok(())
}