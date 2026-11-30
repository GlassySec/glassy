//! Local HTTP server: authenticated JSON API, Server-Sent Events and the
//! embedded web UI. Implemented in milestone 3.
//!
//! Security model (see SECURITY.md): binds to 127.0.0.1 only, per-launch
//! token exchanged for an HttpOnly SameSite=Strict cookie, Host and Origin
//! validation against DNS rebinding and cross-site requests, strict CSP.
#![forbid(unsafe_code)]

/// Version prefix of the JSON API (`/api/v1/...`).
pub const API_VERSION: &str = "v1";
