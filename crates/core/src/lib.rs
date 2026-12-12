//! Core of helmlock: the unified event model, deduplication keys, and (in later
//! milestones) risk rules, redaction and the tamper-evident hash chain.
//!
//! This crate is pure logic: no I/O, no clock reads in hot paths, no network.
#![forbid(unsafe_code)]

pub mod approval;
pub mod canary;
pub mod chain;
pub mod context;
pub mod controls;
pub mod guard;
pub mod ids;
pub mod injection;
pub mod inventory;
pub mod jcs;
pub mod ledger;
pub mod model;
pub mod org_policy;
pub mod policy;
pub mod policy_text;
pub mod preview;
pub mod product;
pub mod redact;
pub mod risk;
pub mod schema;
pub mod secrets;
pub mod shell;
pub mod siem;
pub mod time;
pub mod trace;

pub use ids::{DedupeKey, EventId, Phase};
pub use model::*;
