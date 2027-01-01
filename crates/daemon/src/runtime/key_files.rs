//! Reads and writes identity key files.
//!
//! A private identity file is 96 raw bytes and must be readable by its owner
//! only. A public identity file is 1216 raw bytes and may be read by anyone.
//! A file of any other size is rejected, so a truncated or concatenated key
//! can never be used silently.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::{error::Error, fmt};

use rustix::fs::OFlags;
use zeroize::Zeroizing;

use crate::crypto::identity::{
    IdentityError, PRIVATE_IDENTITY_LENGTH, PUBLIC_IDENTITY_LENGTH, PrivateIdentity, PublicIdentity,
};

/// Mode a private identity file is created with.
pub const PRIVATE_KEY_MODE: u32 = 0o600;
/// Mode a public identity file is created with.
pub const PUBLIC_KEY_MODE: u32 = 0o644;

/// Why a key file could not be read or written.
#[derive(Debug)]
pub enum KeyFileError {
    /// The operating system refused an operation on the file.
    Io {
        /// File the operation was for.
        path: PathBuf,
        /// What the operating system reported.
        source: io::Error,
    },
    /// The file does not hold exactly one key.
    WrongLength {
        /// File that was read.
        path: PathBuf,
        /// What the file was expected to be.
        kind: &'static str,
        /// Bytes such a file must contain.
        expected: usize,
    },
    /// A private key file can be read by someone other than its owner.
    InsecurePermissions {
        /// File that was checked.
        path: PathBuf,
        /// Permission bits found on it.
        mode: u32,
    },
    /// The file has the right size but does not contain a valid public key.
    InvalidPublicKey {
        /// File that was read.
        path: PathBuf,
        /// Why the key was rejected.
        source: IdentityError,
    },
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(formatter, "{}: {source}", path.display()),
            Self::WrongLength {
                path,
                kind,
                expected,
            } => write!(
                formatter,
                "{}: a {kind} must contain exactly {expected} bytes",
                path.display()
            ),
            Self::InsecurePermissions { path, mode } => write!(
                formatter,
                "{}: private key is accessible to other users (mode {mode:04o}); \
                 run: chmod 600 {}",
                path.display(),
                path.display()
            ),
            Self::InvalidPublicKey { path, source } => {
                write!(formatter, "{}: {source}", path.display())
            }
        }
    }
}

impl Error for KeyFileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidPublicKey { source, .. } => Some(source),
            Self::WrongLength { .. } | Self::InsecurePermissions { .. } => None,
        }
    }
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> KeyFileError + '_ {
    |source| KeyFileError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Reads exactly `LENGTH` bytes onto the stack, never into a heap buffer
/// that could outlive the key.
fn read_exact_file<const LENGTH: usize>(
    file: &mut File,
    path: &Path,
    kind: &'static str,
) -> Result<Zeroizing<[u8; LENGTH]>, KeyFileError> {
    let wrong_length = || KeyFileError::WrongLength {
        path: path.to_owned(),
        kind,
        expected: LENGTH,
    };
    let mut key = Zeroizing::new([0_u8; LENGTH]);

    file.read_exact(&mut key[..]).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            wrong_length()
        } else {
            io_error(path)(error)
        }
    })?;

    let mut extra = [0_u8; 1];

    if file.read(&mut extra).map_err(io_error(path))? != 0 {
        return Err(wrong_length());
    }

    Ok(key)
}

/// Check the opened object, without waiting for a FIFO writer or following
/// a final symlink. Both loaders must read from this same descriptor.
fn open_key(path: &Path) -> Result<(File, fs::Metadata), KeyFileError> {
    let flags = OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(io_error(path))?;
    let metadata = file.metadata().map_err(io_error(path))?;
    if !metadata.is_file() {
        return Err(io_error(path)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "identity must be a regular file",
        )));
    }
    Ok((file, metadata))
}

/// Loads a regular private key file owned by the effective user and
/// inaccessible to other users. The final path component cannot be a symlink.
pub fn load_private_identity(path: &Path) -> Result<PrivateIdentity, KeyFileError> {
    let (mut file, metadata) = open_key(path)?;
    let owner = rustix::process::geteuid().as_raw();
    if metadata.uid() != owner {
        return Err(io_error(path)(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "private key must be owned by uid {owner}, found uid {}",
                metadata.uid()
            ),
        )));
    }
    let mode = metadata.permissions().mode() & 0o777;

    if mode & 0o077 != 0 {
        return Err(KeyFileError::InsecurePermissions {
            path: path.to_owned(),
            mode,
        });
    }

    let mut bytes =
        read_exact_file::<PRIVATE_IDENTITY_LENGTH>(&mut file, path, "private identity")?;

    // `from_bytes` erases the buffer it is given.
    Ok(PrivateIdentity::from_bytes(&mut bytes))
}

/// Loads a public identity from a regular file, rejecting final symlinks.
pub fn load_public_identity(path: &Path) -> Result<PublicIdentity, KeyFileError> {
    let (mut file, _) = open_key(path)?;
    let bytes = read_exact_file::<PUBLIC_IDENTITY_LENGTH>(&mut file, path, "public identity")?;

    PublicIdentity::from_bytes(&bytes).map_err(|source| KeyFileError::InvalidPublicKey {
        path: path.to_owned(),
        source,
    })
}

/// Creates a file that must not already exist, with an explicit mode.
fn write_new_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;

    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()
    })();

    if let Err(error) = result {
        // A replacement at the same path belongs to another writer.
        if let (Ok(created), Ok(current)) = (file.metadata(), fs::symlink_metadata(path))
            && (created.dev(), created.ino()) == (current.dev(), current.ino())
        {
            let _ = fs::remove_file(path);
        }
        return Err(error);
    }

    Ok(())
}

/// Writes an identity as a private file and a public file.
///
/// Neither file may exist: an existing key is never overwritten. If the
/// public file cannot be written, the private file just created is removed,
/// so a failed call leaves nothing behind.
pub fn write_identity(
    identity: &PrivateIdentity,
    private_path: &Path,
    public_path: &Path,
) -> Result<(), KeyFileError> {
    // The encoded private identity erases itself when it goes out of scope.
    write_new_file(private_path, &*identity.to_bytes(), PRIVATE_KEY_MODE)
        .map_err(io_error(private_path))?;

    if let Err(error) = write_new_file(public_path, &identity.public().to_bytes(), PUBLIC_KEY_MODE)
    {
        let _ = fs::remove_file(private_path);

        return Err(io_error(public_path)(error));
    }

    Ok(())
}

/// Writes a public identity to a new file that anyone may read.
///
/// Fails if the file exists.
pub fn write_public_identity(identity: &PublicIdentity, path: &Path) -> Result<(), KeyFileError> {
    write_new_file(path, &identity.to_bytes(), PUBLIC_KEY_MODE).map_err(io_error(path))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::{KeyFileError, load_private_identity, load_public_identity, write_identity};
    use crate::crypto::identity::PrivateIdentity;

    /// A directory that is removed when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);

            let path = std::env::temp_dir().join(format!(
                "quantunnel-keys-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));

            fs::create_dir_all(&path).unwrap();

            Self(path)
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn both_loaders_reject_special_files_and_symlinks() {
        use rustix::fs::{CWD, Mode, mkfifoat};
        let directory = TempDir::new();
        let fifo = directory.file("pipe");
        mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
        for path in [fifo.as_path(), Path::new("/dev/null"), &directory.0] {
            for error in [
                load_private_identity(path).err(),
                load_public_identity(path).err(),
            ] {
                assert!(matches!(error, Some(KeyFileError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::InvalidInput));
            }
        }
        let private = directory.file("private");
        let public = directory.file("public");
        write_identity(&PrivateIdentity::generate().unwrap(), &private, &public).unwrap();
        let link = directory.file("link");
        std::os::unix::fs::symlink(private, &link).unwrap();
        assert!(load_private_identity(&link).is_err());
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(public, &link).unwrap();
        assert!(load_public_identity(&link).is_err());
    }

    #[test]
    fn root_rejects_another_users_private_key() {
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let directory = TempDir::new();
        let private = directory.file("private");
        write_identity(
            &PrivateIdentity::generate().unwrap(),
            &private,
            &directory.file("public"),
        )
        .unwrap();
        std::os::unix::fs::chown(&private, Some(65534), None).unwrap();
        assert!(
            matches!(load_private_identity(&private), Err(KeyFileError::Io {source, ..})
            if source.kind() == std::io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn written_identity_loads_back_identically() {
        let directory = TempDir::new();
        let (private, public) = (directory.file("a.key"), directory.file("a.pub"));
        let identity = PrivateIdentity::generate().unwrap();

        write_identity(&identity, &private, &public).unwrap();

        assert_eq!(mode(&private), 0o600);
        assert_eq!(mode(&public), 0o644);
        assert_eq!(fs::metadata(&private).unwrap().len(), 96);
        assert_eq!(fs::metadata(&public).unwrap().len(), 1216);

        let loaded = load_private_identity(&private).unwrap();

        assert_eq!(loaded.public(), identity.public());
        assert_eq!(&load_public_identity(&public).unwrap(), identity.public());
    }

    #[test]
    fn existing_files_are_never_overwritten() {
        let directory = TempDir::new();
        let (private, public) = (directory.file("a.key"), directory.file("a.pub"));
        let identity = PrivateIdentity::generate().unwrap();

        write_identity(&identity, &private, &public).unwrap();

        let original = fs::read(&private).unwrap();
        let other = PrivateIdentity::generate().unwrap();

        assert!(matches!(
            write_identity(&other, &private, &directory.file("b.pub")),
            Err(KeyFileError::Io { .. })
        ));
        assert_eq!(fs::read(&private).unwrap(), original);
        assert!(!directory.file("b.pub").exists());
    }

    #[test]
    fn a_failed_public_write_leaves_no_private_file_behind() {
        let directory = TempDir::new();
        let (private, public) = (directory.file("new.key"), directory.file("taken.pub"));

        fs::write(&public, b"already here").unwrap();

        let identity = PrivateIdentity::generate().unwrap();
        let error = write_identity(&identity, &private, &public).unwrap_err();

        assert!(error.to_string().contains("taken.pub"));
        assert!(!private.exists());
        assert_eq!(fs::read(&public).unwrap(), b"already here");
    }

    #[test]
    fn private_key_readable_by_others_is_refused() {
        let directory = TempDir::new();
        let (private, public) = (directory.file("a.key"), directory.file("a.pub"));

        write_identity(&PrivateIdentity::generate().unwrap(), &private, &public).unwrap();

        for insecure in [0o640, 0o604, 0o660, 0o644, 0o601] {
            set_mode(&private, insecure);

            match load_private_identity(&private) {
                Err(KeyFileError::InsecurePermissions { mode, .. }) => assert_eq!(mode, insecure),
                _ => panic!("mode {insecure:o} was accepted"),
            }
        }

        for secure in [0o600, 0o400] {
            set_mode(&private, secure);

            assert!(load_private_identity(&private).is_ok(), "mode {secure:o}");
        }
    }

    #[test]
    fn permission_error_tells_the_user_how_to_fix_it() {
        let directory = TempDir::new();
        let (private, public) = (directory.file("a.key"), directory.file("a.pub"));

        write_identity(&PrivateIdentity::generate().unwrap(), &private, &public).unwrap();
        set_mode(&private, 0o644);

        let message = load_private_identity(&private).err().unwrap().to_string();

        assert!(message.contains("mode 0644"), "{message}");
        assert!(message.contains("chmod 600"), "{message}");
    }

    #[test]
    fn files_of_the_wrong_size_are_rejected() {
        let directory = TempDir::new();
        let path = directory.file("key");

        for length in [0, 95, 97, 1216] {
            fs::write(&path, vec![7_u8; length]).unwrap();
            set_mode(&path, 0o600);

            assert!(
                matches!(
                    load_private_identity(&path),
                    Err(KeyFileError::WrongLength { expected: 96, .. })
                ),
                "private length {length}"
            );
        }

        for length in [0, 96, 1215, 1217] {
            fs::write(&path, vec![7_u8; length]).unwrap();

            assert!(
                matches!(
                    load_public_identity(&path),
                    Err(KeyFileError::WrongLength { expected: 1216, .. })
                ),
                "public length {length}"
            );
        }
    }

    #[test]
    fn a_public_file_that_is_not_a_key_is_rejected() {
        let directory = TempDir::new();
        let path = directory.file("bad.pub");

        fs::write(&path, vec![0xff_u8; 1216]).unwrap();

        assert!(matches!(
            load_public_identity(&path),
            Err(KeyFileError::InvalidPublicKey { .. })
        ));
    }

    #[test]
    fn a_private_file_given_as_public_is_rejected_and_the_reverse() {
        let directory = TempDir::new();
        let (private, public) = (directory.file("a.key"), directory.file("a.pub"));

        write_identity(&PrivateIdentity::generate().unwrap(), &private, &public).unwrap();
        set_mode(&public, 0o600);

        assert!(matches!(
            load_public_identity(&private),
            Err(KeyFileError::WrongLength { .. })
        ));
        assert!(matches!(
            load_private_identity(&public),
            Err(KeyFileError::WrongLength { .. })
        ));
    }

    #[test]
    fn a_missing_file_is_named() {
        let directory = TempDir::new();
        let path = directory.file("absent.key");
        let message = load_private_identity(&path).err().unwrap().to_string();

        assert!(message.contains("absent.key"), "{message}");
    }
}
