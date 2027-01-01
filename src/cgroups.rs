//! Converts between cgroup v2 IDs and paths, for `cgroupid()` and
//! `cgroup_path()`. A cgroup's ID, as returned by the `cgroup` builtin, is the
//! inode number of its directory. Paths start at the root of the cgroup v2
//! hierarchy, such as `/system.slice/ssh.service`.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// The type of a file handle that holds the ID of a kernfs node
/// (`FILEID_KERNFS`).
const FILEID_KERNFS: i32 = 0xfe;

/// The cgroup v2 hierarchy, where it is mounted.
#[derive(Debug)]
pub struct Cgroups {
    mount: PathBuf,
    root: File,
}

impl Cgroups {
    pub fn open() -> Result<Cgroups, String> {
        let mounts = std::fs::read_to_string("/proc/self/mounts")
            .map_err(|err| format!("can't read /proc/self/mounts: {err}"))?;
        let mount = find_mount(&mounts).ok_or("cgroup v2 isn't mounted")?;
        let root =
            File::open(&mount).map_err(|err| format!("can't open {}: {err}", mount.display()))?;
        Ok(Cgroups { mount, root })
    }

    /// The ID of the cgroup at `path`, which either starts at the root of the
    /// hierarchy or is a full path such as `/sys/fs/cgroup/system.slice`.
    pub fn id(&self, path: &str) -> Result<u64, String> {
        let path = under(&self.mount, path)?;
        let describe = |err: io::Error| match err.kind() {
            io::ErrorKind::NotFound => format!("{} doesn't exist", path.display()),
            _ => format!("can't read {}: {err}", path.display()),
        };
        let found = path.metadata().map_err(describe)?;
        let root = self.root.metadata().map_err(describe)?;
        if !found.is_dir() || found.dev() != root.dev() {
            return Err(format!("{} isn't a cgroup", path.display()));
        }
        Ok(found.ino())
    }

    /// The path of the cgroup with this ID, if it still exists. This asks the
    /// kernel to look it up by ID, which needs `CAP_DAC_READ_SEARCH`, rather
    /// than walking every cgroup.
    pub fn path(&self, id: u64) -> Option<Vec<u8>> {
        /// `struct file_handle`, with a kernfs ID as the handle.
        #[repr(C)]
        struct Handle {
            bytes: u32,
            kind: i32,
            id: u64,
        }
        let mut handle = Handle {
            bytes: 8,
            kind: FILEID_KERNFS,
            id,
        };
        // SAFETY: the handle is a valid struct file_handle with 8 bytes
        // after its header, and outlives the call.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_open_by_handle_at,
                self.root.as_raw_fd(),
                &raw mut handle,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: the kernel just gave us this descriptor.
        let cgroup = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let path = std::fs::read_link(format!("/proc/self/fd/{}", cgroup.as_raw_fd())).ok()?;
        let below = path.strip_prefix(&self.mount).ok()?;
        let mut shown = b"/".to_vec();
        shown.extend(below.as_os_str().as_bytes());
        Some(shown)
    }
}

// Finds where cgroup v2 is mounted, from `/proc/self/mounts`. If it is mounted
// in several places, the first is used. Hosts still using v1 often have it at
// `/sys/fs/cgroup/unified`.
pub(crate) fn find_mount(mounts: &str) -> Option<PathBuf> {
    mounts.lines().find_map(|line| {
        let mut fields = line.split(' ').skip(1);
        let (path, kind) = (fields.next()?, fields.next()?);
        (kind == "cgroup2").then(|| PathBuf::from(path))
    })
}

fn under(mount: &Path, path: &str) -> Result<PathBuf, String> {
    let path = Path::new(OsStr::new(path));
    if !path.is_absolute() {
        return Err("a cgroup's path starts with `/`".to_string());
    }
    if path.components().any(|c| c == Component::ParentDir) {
        return Err("a cgroup's path can't have `..` in it".to_string());
    }
    if path.starts_with(mount) {
        return Ok(path.to_path_buf());
    }
    Ok(mount.join(path.strip_prefix("/").expect("checked above")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_mount() {
        let v2 = "proc /proc proc rw 0 0\ncgroup2 /sys/fs/cgroup cgroup2 rw,nosuid 0 0\n";
        assert_eq!(find_mount(v2), Some("/sys/fs/cgroup".into()));
        let hybrid = "tmpfs /sys/fs/cgroup tmpfs ro 0 0\n\
                      cgroup2 /sys/fs/cgroup/unified cgroup2 rw 0 0\n\
                      cgroup /sys/fs/cgroup/cpu cgroup rw,cpu 0 0\n";
        assert_eq!(find_mount(hybrid), Some("/sys/fs/cgroup/unified".into()));
        assert_eq!(
            find_mount("cgroup /sys/fs/cgroup/cpu cgroup rw 0 0\n"),
            None
        );
    }

    #[test]
    fn takes_paths_with_or_without_the_mount() {
        let mount = Path::new("/sys/fs/cgroup");
        for path in ["/system.slice", "/sys/fs/cgroup/system.slice"] {
            assert_eq!(
                under(mount, path),
                Ok("/sys/fs/cgroup/system.slice".into()),
                "{path}"
            );
        }
        assert_eq!(under(mount, "/"), Ok("/sys/fs/cgroup/".into()));
        assert!(under(mount, "system.slice").is_err());
        assert!(under(mount, "/a/../../../etc").is_err());
    }
}
