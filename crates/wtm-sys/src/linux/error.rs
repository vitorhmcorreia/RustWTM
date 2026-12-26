use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io { path: String, source: io::Error },

    #[error("{call}: {source}")]
    Call {
        call: &'static str,
        source: io::Error,
    },

    #[error("{path}: unexpected contents")]
    Malformed { path: String },

    #[error("{0} is not available on Linux")]
    Unsupported(&'static str),

    #[error("process {pid} exited and its PID now belongs to another process")]
    Reused { pid: u32 },
}

impl Error {
    pub(super) fn call(call: &'static str, source: rustix::io::Errno) -> Self {
        Self::Call {
            call,
            source: source.into(),
        }
    }

    pub fn is_access_denied(&self) -> bool {
        matches!(self, Self::Io { source, .. } | Self::Call { source, .. }
            if source.kind() == io::ErrorKind::PermissionDenied)
    }

    /// The process is gone: its `/proc` directory no longer exists, or it
    /// ended between opening one of its files and reading it.
    pub fn is_not_found(&self) -> bool {
        const ESRCH: i32 = 3;
        matches!(self, Self::Io { source, .. } | Self::Call { source, .. }
            if source.kind() == io::ErrorKind::NotFound || source.raw_os_error() == Some(ESRCH))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_denied_and_gone() {
        let io = |code| Error::Io {
            path: "/proc/1/io".into(),
            source: io::Error::from_raw_os_error(code),
        };
        assert!(io(13).is_access_denied() && !io(13).is_not_found());
        assert!(io(2).is_not_found() && io(3).is_not_found());
        assert!(!io(5).is_not_found() && !io(5).is_access_denied());
        let call = |errno| Error::call("pidfd_open", errno);
        assert!(call(rustix::io::Errno::PERM).is_access_denied());
        assert!(call(rustix::io::Errno::SRCH).is_not_found());
        assert!(!Error::Unsupported("x").is_not_found());
    }
}
