//! UniVM — Unified Vulnerability Manager.
//!
//! Collects security advisories from IT and OT vendors, normalises them into
//! one format, and reports the ones that need action.

pub mod assets;
pub mod csaf;
pub mod email;
pub mod enrich;
pub mod export;
pub mod findings;
pub mod http;
pub mod model;
pub mod priority;
pub mod report;
pub mod sources;
pub mod store;
pub mod triage;
