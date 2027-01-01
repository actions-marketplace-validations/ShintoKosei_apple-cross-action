// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Apple cryptographic primitives: App Store Connect ES256 JWT,
//! X.509/PKCS#12 certificate inspection, entitlements sanitization & DER encoding,
//! and bottom-up Mach-O/bundle ad-hoc code signing.

pub mod asc_jwt;
pub mod certs;
pub mod codesign;
pub mod entitlements;
use walkdir as _;
