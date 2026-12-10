//! github2s3: an S3-compatible API whose buckets are GitHub repositories and
//! whose regions are git refs. Every write becomes a commit, pushed over SSH.
//!
//! * Access Key ID     → GitHub account (repository owner)
//! * Secret Access Key → the account's secret, or an SSH private key it uses
//!   (the account key, or the bucket's own deploy key)
//! * Bucket            → repository name
//! * Region            → branch / ref (`main`, `refs/data/xxx`, ...)

pub mod admin;
pub mod bench;
pub mod config;
pub mod error;
pub mod git;
pub mod github;
pub mod platform;
pub mod refname;
pub mod repo;
pub mod s3;
pub mod service;
pub mod ssh;
pub mod util;

#[cfg(target_arch = "wasm32")]
mod worker_entry;

pub use error::{Error, ErrorKind, Result};
