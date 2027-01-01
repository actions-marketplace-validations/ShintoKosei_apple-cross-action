// SPDX-License-Identifier: Apache-2.0
//! Foundational Mach-O alignment/verification, Apple platform specifications,
//! XCFramework slice resolution, zero-`nvcc` GPU compute runtime, parallel Mach-O pre-linker,
//! zero-`ld64.lld` direct `MH_EXECUTE` linker, and framework symlink / ZIP packing.

pub mod constants;
pub mod framework_symlinks;
pub mod gpu_direct_linker;
pub mod gpu_kernels;
pub mod gpu_linker;
pub mod gpu_runtime;
pub mod macho;
pub mod multiarch_elf;
pub mod verified_isa;
pub mod xcfw;
pub mod xpu_cc;
use walkdir as _;
