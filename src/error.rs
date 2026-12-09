//! Crate-wide error type. Errors carry a kind so the S3 layer can map them to
//! meaningful S3 error codes and HTTP statuses.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Network / socket failure talking to the git host.
    Io,
    /// SSH or git protocol violation.
    Protocol,
    /// SSH authentication failed or the key lacks permission.
    Auth,
    /// The SSH host key did not match the pinned fingerprints.
    HostKey,
    /// The repository does not exist (or is not visible to the key).
    RepoNotFound,
    /// The git server rejected a push (hooks, branch protection, ...).
    Rejected,
    /// Lost a compare-and-swap race too many times.
    Conflict,
    /// Invalid user input.
    Invalid,
    /// Payload exceeds the configured limit.
    TooLarge,
    /// Object/key not found.
    NotFound,
    /// A conditional request precondition failed.
    Precondition,
    /// The branch still has objects (DeleteBucket).
    NotEmpty,
    /// A git object is not in the local cache yet; `msg` holds its hex id.
    /// Callers fetch it and retry, which keeps fetches path-targeted.
    MissingObject,
    /// Misconfiguration of the worker.
    Config,
    Internal,
}

#[derive(Debug, Clone)]
pub struct Error {
    pub kind: ErrorKind,
    pub msg: String,
}

impl Error {
    pub fn new(kind: ErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::new(ErrorKind::Io, e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[macro_export]
macro_rules! err {
    ($kind:ident, $($arg:tt)*) => {
        $crate::error::Error::new($crate::error::ErrorKind::$kind, format!($($arg)*))
    };
}

#[macro_export]
macro_rules! bail {
    ($kind:ident, $($arg:tt)*) => {
        return Err($crate::err!($kind, $($arg)*))
    };
}
