//! Publish status and control sockets only after setting their final permissions.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::SocketAddr;
use std::path::{Path, PathBuf};

use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use tokio::net::UnixListener;

use crate::persistence::directory_of;

#[derive(Debug)]
pub(crate) struct BoundListener {
    pub(crate) socket: UnixListener,
    pub(crate) owner: u32,
    // Keep the parent open so a rename or change of cwd cannot redirect cleanup.
    _directory: File,
    entry: PathBuf,
    identity: (u64, u64),
}

fn matches_socket(entry: &Path, identity: (u64, u64)) -> bool {
    fs::symlink_metadata(entry)
        .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == identity)
}

impl Drop for BoundListener {
    fn drop(&mut self) {
        if matches_socket(&self.entry, self.identity) {
            let _ = fs::remove_file(&self.entry);
        }
    }
}

// Only reclaim a socket owned by this effective user that refuses connections.
// A full accept queue must not block startup or count as a stale listener.
fn reclaim(directory: &File, entry: &Path, path: &Path) -> io::Result<()> {
    let previous = match fs::symlink_metadata(entry) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !previous.file_type().is_socket() || previous.uid() != rustix::process::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} is not an owned socket", path.display()),
        ));
    }
    // Serialize concurrent stale cleanup by cooperating binders. Publication
    // itself is no-replace even if another writer ignores this lock.
    directory.try_lock()?;
    let probe = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let address = SocketAddrUnix::new(path)?;
    if connect(&probe, &address) != Err(rustix::io::Errno::CONNREFUSED)
        || !matches_socket(entry, (previous.dev(), previous.ino()))
    {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            path.display().to_string(),
        ));
    }
    fs::remove_file(entry)?;
    directory.unlock()
}

pub(crate) fn bind_listener(path: &Path, mode: u32) -> io::Result<BoundListener> {
    // Check the name clients will use, independently of the short staging name.
    SocketAddr::from_pathname(path)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let directory = File::options()
        .read(true)
        .custom_flags(rustix::fs::OFlags::DIRECTORY.bits() as i32)
        .open(directory_of(path))?;
    let meta = directory.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    // In sticky directories such as /tmp other users cannot replace our
    // entries. In ordinary shared writable directories even guarded unlink
    // cannot be made conditional on the inode in a single system call.
    if (meta.uid() != uid && meta.uid() != 0)
        || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket directory must be trusted and protected from other writers",
        ));
    }
    let parent = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    let entry = parent.join(name);
    let staging = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&parent)?;
    let temporary = staging.path().join("socket");
    let socket = UnixListener::bind(&temporary)?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
    let metadata = fs::symlink_metadata(&temporary)?;
    reclaim(&directory, &entry, path)?;
    // link(2) fails if anything occupies the destination. Dropping the
    // private directory removes only the staging link.
    fs::hard_link(&temporary, &entry)?;
    drop(staging);
    Ok(BoundListener {
        socket,
        owner: metadata.uid(),
        _directory: directory,
        entry,
        identity: (metadata.dev(), metadata.ino()),
    })
}
