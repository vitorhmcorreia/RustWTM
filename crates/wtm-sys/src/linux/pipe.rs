//! The service's Unix socket, under the names of the Windows named pipe.
//!
//! Only root may open it: the socket belongs to root with mode 0600, and
//! each side also asks the kernel who the other one is.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::UCred;
use rustix::net::sockopt::socket_peercred;

use super::{Error, Result};

/// A client that stops in the middle of a message, or does not read its
/// answer, holds one of the service's few places at most this long.
const PATIENCE: Duration = Duration::from_secs(30);

/// Opens the client end of the socket at `path`.
pub fn open_client(path: &str) -> io::Result<File> {
    Ok(File::from(OwnedFd::from(UnixStream::connect(path)?)))
}

fn peer(socket: impl AsFd) -> Result<UCred> {
    socket_peercred(socket).map_err(|e| Error::call("getsockopt(SO_PEERCRED)", e))
}

fn pid(cred: UCred) -> u32 {
    cred.pid.as_raw_nonzero().get().unsigned_abs()
}

/// PID of the process that serves the socket `client` is connected to.
pub fn server_pid(client: &File) -> Result<u32> {
    peer(client).map(pid)
}

/// Whether root serves the socket `client` is connected to.
pub fn served_by_root(client: &File) -> Result<bool> {
    Ok(peer(client)?.uid.is_root())
}

/// Accepts connections on a Unix socket, which goes when this does.
#[derive(Debug)]
pub struct PipeListener {
    path: PathBuf,
    /// Tells this socket from one that replaced it at the same path.
    inode: u64,
    listener: UnixListener,
}

impl PipeListener {
    /// Serves `path`, whose folder must exist. The socket another run left
    /// there is replaced; one that still answers is not.
    pub fn bind(path: &str) -> Result<Self> {
        let failed = |source| Error::Io {
            path: path.to_owned(),
            source,
        };
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed(e)),
            Ok(m) if m.file_type().is_socket() => {
                if UnixStream::connect(path).is_ok() {
                    return Err(failed(io::ErrorKind::AddrInUse.into()));
                }
                std::fs::remove_file(path).map_err(failed)?;
            }
            Ok(_) => return Err(failed(io::ErrorKind::AlreadyExists.into())),
        }
        let listener = UnixListener::bind(path).map_err(failed)?;
        // Whoever connects before this is still judged by who they are.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(failed)?;
        listener.set_nonblocking(true).map_err(failed)?;
        Ok(Self {
            inode: std::fs::symlink_metadata(path).map_err(failed)?.ino(),
            path: path.into(),
            listener,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The next client, or `None` when none came within `wait`.
    pub fn accept(&self, wait: Duration) -> Result<Option<PipeConnection>> {
        let timeout = Timespec {
            tv_sec: wait.as_secs().try_into().unwrap_or(i64::MAX),
            tv_nsec: wait.subsec_nanos().into(),
        };
        match poll(
            &mut [PollFd::new(&self.listener, PollFlags::IN)],
            Some(&timeout),
        ) {
            Ok(0) | Err(Errno::INTR) => return Ok(None),
            Ok(_) => {}
            Err(e) => return Err(Error::call("poll", e)),
        }
        let failed = |source| Error::Call {
            call: "accept",
            source,
        };
        let stream = match self.listener.accept() {
            Ok((stream, _)) => stream,
            // It left again before it was let in.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(failed(e)),
        };
        stream.set_nonblocking(false).map_err(failed)?;
        stream.set_write_timeout(Some(PATIENCE)).map_err(failed)?;
        stream.set_read_timeout(Some(PATIENCE)).map_err(failed)?;
        let client = peer(&stream)?;
        Ok(Some(PipeConnection { stream, client }))
    }
}

impl Drop for PipeListener {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.inode) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// A connected client, seen from the server.
#[derive(Debug)]
pub struct PipeConnection {
    stream: UnixStream,
    client: UCred,
}

impl PipeConnection {
    pub fn client_pid(&self) -> u32 {
        pid(self.client)
    }

    pub fn client_is_root(&self) -> bool {
        self.client.uid.is_root()
    }
}

impl Read for PipeConnection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for PipeConnection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, socket};

    const WAIT: Duration = Duration::from_secs(30);

    fn path(test: &str) -> String {
        let dir = std::env::temp_dir();
        format!("{}/wtm-pipe-{test}-{}", dir.display(), std::process::id())
    }

    #[test]
    fn both_ends_know_each_other() {
        let path = path("round-trip");
        let listener = PipeListener::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "its owner alone may connect");
        assert!(listener.accept(Duration::ZERO).unwrap().is_none());

        let mut client = open_client(&path).unwrap();
        let mut served = listener.accept(WAIT).unwrap().unwrap();
        let me = std::process::id();
        assert_eq!(
            (server_pid(&client).unwrap(), served.client_pid()),
            (me, me)
        );
        let root = rustix::process::geteuid().is_root();
        assert_eq!(served_by_root(&client).unwrap(), root);
        assert_eq!(served.client_is_root(), root);

        client.write_all(b"ping").unwrap();
        let mut got = [0; 4];
        served.read_exact(&mut got).unwrap();
        served.write_all(&got).unwrap();
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        drop(served);
        assert_eq!(client.read(&mut got).unwrap(), 0, "the end is seen");
    }

    #[test]
    fn replaces_a_dead_socket_only_and_cleans_up() {
        let path = path("bind");
        let first = PipeListener::bind(&path).unwrap();
        let taken = PipeListener::bind(&path).unwrap_err();
        assert!(matches!(taken, Error::Io { source, .. }
            if source.kind() == io::ErrorKind::AddrInUse));
        // As a crash leaves it: the file stays, nobody answers. It never
        // listened: a program that another test starts holds a copy of every
        // socket for a moment, and a listening one would answer until then.
        std::fs::remove_file(&path).unwrap();
        let dead = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
        bind(&dead, &SocketAddrUnix::new(path.as_str()).unwrap()).unwrap();
        drop(dead);
        let second = PipeListener::bind(&path).unwrap();
        // The first one's end does not take the second one's socket along.
        drop(first);
        assert!(open_client(&path).is_ok());
        drop(second);
        assert!(!Path::new(&path).exists());

        std::fs::write(&path, "a file").unwrap();
        assert!(PipeListener::bind(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a file");
        std::fs::remove_file(&path).unwrap();
    }
}
