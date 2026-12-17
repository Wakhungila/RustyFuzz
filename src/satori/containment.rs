use std::fs;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
use std::io;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;

pub(crate) const EXTERNAL_MEMORY_LIMIT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const EXTERNAL_MAX_PROCESSES: u64 = 256;

/// Virtual address-space ceiling for a sandboxed external analyzer.
///
/// The resident-memory ceiling lives in the cgroup; this is a second, looser
/// guard against a process reserving unbounded address space. A compiler
/// reserves a large virtual address space while keeping a small resident
/// footprint, so a tight address-space limit makes `solc` fail with
/// "memory allocation failed" before it compiles anything at all.
pub(crate) const EXTERNAL_ADDRESS_SPACE_LIMIT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExternalContainmentLimits {
    pub(crate) memory_bytes: u64,
    pub(crate) max_processes: u64,
    pub(crate) output_bytes: u64,
}

impl Default for ExternalContainmentLimits {
    fn default() -> Self {
        Self {
            memory_bytes: EXTERNAL_MEMORY_LIMIT_BYTES,
            max_processes: EXTERNAL_MAX_PROCESSES,
            output_bytes: 4 * 1024 * 1024,
        }
    }
}

pub(crate) enum ExternalContainment {
    #[cfg(target_os = "linux")]
    Cgroup(CgroupGuard),
    #[cfg(target_os = "linux")]
    Bwrap(Option<CgroupGuard>),
    #[cfg(test)]
    Launcher,
}

impl ExternalContainment {
    pub(crate) fn prepare(
        command: &mut Command,
        limits: ExternalContainmentLimits,
    ) -> io::Result<Self> {
        let launcher = configured_launcher()?;
        #[cfg(not(target_os = "linux"))]
        let _ = limits;
        #[cfg(target_os = "linux")]
        {
            let cgroup = CgroupGuard::create(limits);
            if let Some(launcher) = launcher.as_ref() {
                if is_bwrap(launcher) {
                    wrap_with_bwrap(command, launcher.clone(), limits)?;
                    if let Some(cgroup) = cgroup.as_ref() {
                        attach_to_cgroup(command, cgroup)?;
                    }
                    return Ok(Self::Bwrap(cgroup));
                }
                #[cfg(test)]
                {
                    wrap_with_launcher(command, launcher.clone())?;
                    if let Some(cgroup) = cgroup.as_ref() {
                        attach_to_cgroup(command, cgroup)?;
                    }
                    return Ok(match cgroup {
                        Some(cgroup) => Self::Cgroup(cgroup),
                        None => Self::Launcher,
                    });
                }
            }
            if cfg!(test) {
                if let Some(cgroup) = cgroup {
                    return Ok(Self::Cgroup(cgroup));
                }
            }
            return Err(io::Error::other(
                "refusing to run an external analyzer: bubblewrap is unavailable; process groups and cgroups are not security boundaries",
            ));
        }
        #[allow(unreachable_code)]
        if let Some(launcher) = launcher {
            #[cfg(test)]
            {
                wrap_with_launcher(command, launcher)?;
                return Ok(Self::Launcher);
            }
        }
        #[allow(unreachable_code)]
        Err(io::Error::other(
            "refusing to run an external analyzer: no supported sandbox is available",
        ))
    }

    pub(crate) fn terminate(&mut self) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Cgroup(cgroup) => cgroup.terminate(),
            #[cfg(target_os = "linux")]
            Self::Bwrap(Some(cgroup)) => cgroup.terminate(),
            #[cfg(target_os = "linux")]
            Self::Bwrap(None) => Ok(()),
            #[cfg(test)]
            Self::Launcher => Ok(()),
            // On a non-Linux, non-test build every real variant above is `cfg`-gated away, leaving
            // this enum with zero constructible variants (`prepare()` always returns `Err` before
            // ever building a `Self` in that configuration) — but rustc still treats `&mut Self` as
            // inhabited and requires an exhaustive match regardless, so this arm is unreachable on
            // every platform that actually builds the other arms and is the *only* arm on the rest.
            #[allow(unreachable_patterns)]
            _ => Ok(()),
        }
    }
}

fn configured_launcher() -> io::Result<Option<PathBuf>> {
    if let Some(value) = std::env::var_os("RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER") {
        let path = validate_launcher(PathBuf::from(value))?;
        if !cfg!(test) && !is_bwrap(&path) {
            return Err(io::Error::other(
                "RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER must reference bubblewrap outside tests",
            ));
        }
        return Ok(Some(path));
    }
    for path in [PathBuf::from("/usr/bin/bwrap"), PathBuf::from("/bin/bwrap")] {
        if path.exists() {
            return validate_launcher(path).map(Some);
        }
    }
    Ok(None)
}

fn is_bwrap(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some("bwrap")
}

/// Resolves an external program to an absolute path on the host, using the
/// same `PATH` the command would have used.
///
/// The sandbox resolves the program *inside* its own root, where the host's
/// `PATH` entries may not exist. Resolving on the host first is what makes
/// a tool installed outside the bound directories reachable.
fn resolve_program_on_host(program: &std::ffi::OsStr) -> Option<PathBuf> {
    let candidate = PathBuf::from(program);
    if candidate.components().count() > 1 {
        return std::fs::canonicalize(candidate).ok();
    }
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .map(|directory| directory.join(program))
        .find(|candidate| candidate.is_file())
        .and_then(|candidate| std::fs::canonicalize(candidate).ok())
}

/// Whether a directory is already visible inside the sandbox.
fn is_already_bound(
    directory: &Path,
    current_dir: Option<&Path>,
    writable_root: Option<&Path>,
) -> bool {
    if directory.starts_with("/usr") || directory.starts_with("/etc") {
        return true;
    }
    current_dir
        .map(|current| directory.starts_with(current))
        .unwrap_or(false)
        || writable_root
            .map(|root| directory.starts_with(root))
            .unwrap_or(false)
}

/// Toolchain directories the operator names explicitly, for the parts of a
/// build toolchain that live outside the bound system directories (a solc
/// installation, a package cache).
///
/// The value is a `PATH`-style list of absolute directories. Only existing
/// directories are bound, and each is bound read-only.
fn toolchain_roots() -> Vec<PathBuf> {
    std::env::var_os("RUSTYFUZZ_SATORI_TOOLCHAIN_ROOTS")
        .map(|value| {
            std::env::split_paths(&value)
                .filter(|path| path.is_absolute() && path.is_dir())
                .collect()
        })
        .unwrap_or_default()
}

/// Resolves a path against a base directory unless it is already absolute.
fn absolutize_against(path: &Path, base: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn validate_launcher(path: PathBuf) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::other(
            "RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER must be an absolute executable path",
        ));
    }
    let metadata = fs::symlink_metadata(&path).map_err(|_| io::Error::last_os_error())?;
    if metadata.file_type().is_symlink() {
        return Err(io::Error::other(
            "RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER must not be a symlink",
        ));
    }
    if !metadata.is_file() {
        return Err(io::Error::other(
            "RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER is not a regular executable file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(io::Error::other(
                "RUSTYFUZZ_SATORI_SANDBOX_LAUNCHER is not executable",
            ));
        }
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
fn attach_to_cgroup(command: &mut Command, cgroup: &CgroupGuard) -> io::Result<()> {
    let procs_path = std::ffi::CString::new(cgroup.procs_path().as_os_str().as_bytes())
        .map_err(|_| io::Error::other("cgroup process path contains a NUL byte"))?;
    unsafe {
        command.pre_exec(move || {
            let fd = libc::open(procs_path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut pid = std::process::id();
            let mut digits = [0_u8; 20];
            let mut start = digits.len();
            loop {
                start -= 1;
                digits[start] = u8::try_from(pid % 10)
                    .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
                pid /= 10;
                if pid == 0 {
                    break;
                }
            }
            let length = digits.len() - start;
            let written = libc::write(
                fd,
                digits.as_ptr().add(start) as *const libc::c_void,
                length,
            );
            if written != length as isize {
                let error = io::Error::last_os_error();
                libc::close(fd);
                return Err(error);
            }
            if libc::close(fd) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

fn wrap_with_bwrap(
    command: &mut Command,
    launcher: PathBuf,
    limits: ExternalContainmentLimits,
) -> io::Result<()> {
    let program = command.get_program().to_os_string();
    let args: Vec<_> = command
        .get_args()
        .map(std::ffi::OsStr::to_os_string)
        .collect();
    let current_dir = command.get_current_dir().map(Path::to_path_buf);
    let writable_root = command
        .get_envs()
        .find(|(key, _)| *key == std::ffi::OsStr::new("RUSTYFUZZ_SATORI_WRITABLE_ROOT"))
        .and_then(|(_, value)| value)
        .map(PathBuf::from);
    let environment: Vec<_> = command
        .get_envs()
        .map(|(key, value)| (key.to_os_string(), value.map(std::ffi::OsStr::to_os_string)))
        .collect();

    // Resolve every path the sandbox binds to an absolute one.
    //
    // A relative source is ambiguous inside the sandbox: `bwrap` resolves it
    // against its own root, not against the directory the command would have
    // run in. The analyzer then failed with "Can't find source path" even
    // though the directory existed on the host.
    let process_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let current_dir = current_dir.map(|dir| absolutize_against(&dir, &process_cwd));
    let writable_root = writable_root.map(|dir| absolutize_against(&dir, &process_cwd));

    // The analyzer itself must be reachable inside the sandbox. The default
    // Foundry install lives under `$HOME`, which the sandbox deliberately
    // does not bind, so `forge` failed to spawn even on a host where it was
    // installed correctly. Binding the directory that holds the resolved
    // binary — plus any toolchain roots the operator names explicitly —
    // keeps the sandbox tight while making the tool usable.
    //
    // `resolve_program_on_host` *canonicalizes* the resolved path, which
    // follows symlinks. `foundryup` installs `forge` as a symlink at
    // `~/.foundry/bin/forge` pointing into a separate, versioned directory
    // (`~/.foundry/versions/foundry-rs/foundry/<version>/forge`) -- a real
    // install layout, confirmed directly against a real `foundryup`
    // install, not a hypothetical. Binding only the *canonicalized*
    // target's parent (the versions directory) while still executing the
    // bare `"forge"` name below -- which the sandboxed process would have
    // to find by searching `PATH`, where it lives at `~/.foundry/bin`, a
    // directory that was never bound -- meant the binary could never be
    // found inside the sandbox at all: `execve()` tried every `PATH`
    // entry, including the real `~/.foundry/bin/forge`, and got ENOENT
    // for each one, since none of those directories exist in the
    // sandbox's view. This is indistinguishable from the tool being
    // missing, and is exactly the error `forge`/`slither --version` saw
    // in CI ("prlimit: failed to execute forge: No such file or
    // directory"), confirmed by reproducing bwrap's own invocation by
    // hand with `strace -f -e trace=execve` against a real Foundry
    // install. The fix below -- executing the resolved absolute path
    // directly instead of the bare name -- sidesteps `PATH` search inside
    // the sandbox entirely, so a symlink crossing into an unbound
    // directory can no longer matter.
    let resolved_program = resolve_program_on_host(&program);
    let mut extra_read_only_binds = Vec::new();
    if let Some(resolved) = resolved_program.as_ref() {
        if let Some(parent) = resolved.parent() {
            if !is_already_bound(parent, current_dir.as_deref(), writable_root.as_deref()) {
                extra_read_only_binds.push(parent.to_path_buf());
            }
        }
    }
    extra_read_only_binds.extend(toolchain_roots());
    extra_read_only_binds.sort();
    extra_read_only_binds.dedup();

    let mut wrapped = Command::new(launcher);
    wrapped
        .arg("--die-with-parent")
        .arg("--unshare-user")
        .arg("--unshare-pid")
        .arg("--unshare-uts")
        .arg("--unshare-ipc")
        .arg("--unshare-cgroup")
        .arg("--unshare-net")
        .arg("--dir")
        .arg("/home")
        .arg("--dir")
        .arg("/root")
        .arg("--dir")
        .arg("/tmp")
        .arg("--dir")
        .arg("/run")
        .arg("--dir")
        .arg("/var")
        .arg("--dir")
        .arg("/opt")
        .arg("--dir")
        .arg("/mnt")
        .arg("--dir")
        .arg("/media")
        .arg("--ro-bind")
        .arg("/usr")
        .arg("/usr")
        .arg("--dir")
        .arg("/etc")
        .arg("--ro-bind")
        .arg("/etc/ssl")
        .arg("/etc/ssl")
        .arg("--ro-bind")
        .arg("/etc/alternatives")
        .arg("/etc/alternatives")
        .arg("--ro-bind")
        .arg("/etc/passwd")
        .arg("/etc/passwd")
        .arg("--ro-bind")
        .arg("/etc/group")
        .arg("/etc/group")
        .arg("--ro-bind")
        .arg("/etc/nsswitch.conf")
        .arg("/etc/nsswitch.conf")
        .arg("--ro-bind")
        .arg("/etc/ld.so.cache")
        .arg("/etc/ld.so.cache")
        .arg("--ro-bind")
        .arg("/etc/ld.so.conf")
        .arg("/etc/ld.so.conf")
        .arg("--symlink")
        .arg("usr/bin")
        .arg("/bin")
        .arg("--symlink")
        .arg("usr/lib")
        .arg("/lib")
        // `/lib64` holds the ELF dynamic-linker interpreter
        // (`ld-linux-x86-64.so.2`) that every dynamically linked binary
        // names in its `PT_INTERP` header. On Fedora/RHEL-family hosts
        // (usr-merged with a real `/usr/lib64`) a `--symlink usr/lib64
        // /lib64` is equivalent to binding it. On Debian/Ubuntu-family
        // hosts -- including GitHub Actions' `ubuntu-latest` runner --
        // there is no `/usr/lib64` at all: `/lib64` is its own real,
        // unmerged top-level directory holding just that one symlink. A
        // `--symlink usr/lib64 /lib64` there produces a dangling symlink
        // inside the sandbox, so the loader can't be found and `execve()`
        // on *any* dynamically linked binary fails with ENOENT -- which
        // looks identical to the binary itself being missing (the error
        // `forge`/`slither` --version checks saw: "failed to execute
        // forge: No such file or directory", even though `forge` was
        // right there in a bound directory). `--ro-bind-try` binds the
        // host's real `/lib64` directly when one exists and is silently
        // a no-op otherwise, which is correct on both families.
        .arg("--ro-bind-try")
        .arg("/lib64")
        .arg("/lib64")
        .arg("--proc")
        .arg("/proc")
        .arg("--dev")
        .arg("/dev");
    for directory in &extra_read_only_binds {
        wrapped.arg("--ro-bind").arg(directory).arg(directory);
    }
    if let Some(current_dir) = current_dir.as_ref() {
        wrapped.arg("--ro-bind").arg(current_dir).arg(current_dir);
        if let Some(writable_root) = writable_root.as_ref() {
            let metadata = fs::symlink_metadata(writable_root)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(io::Error::other(
                    "sandbox writable root must be a regular directory",
                ));
            }
            wrapped.arg("--bind").arg(writable_root).arg(writable_root);
        }
    }
    // Execute the host-resolved absolute path directly rather than the
    // bare program name -- see the long comment above `resolved_program`
    // for why: relying on a `PATH` search *inside* the sandbox silently
    // breaks whenever the resolved binary is a symlink into a directory
    // other than the one found on `PATH` (as `forge` is, under a real
    // Foundry install). Falling back to the original, unresolved program
    // value keeps this working for anything already given as a path
    // `resolve_program_on_host` couldn't canonicalize (nonexistent on the
    // host, e.g. a test fixture resolved purely through the sandboxed
    // launcher itself) rather than failing closed before the sandbox even
    // gets a chance to try it.
    let exec_program = resolved_program
        .map(PathBuf::into_os_string)
        .unwrap_or(program);
    wrapped
        .arg("--")
        .arg("/usr/bin/prlimit")
        .arg(format!("--as={}", EXTERNAL_ADDRESS_SPACE_LIMIT_BYTES))
        .arg(format!("--nproc={}", limits.max_processes))
        .arg(format!("--fsize={}", limits.output_bytes))
        .arg("--")
        .arg(exec_program)
        .args(args);
    if let Some(current_dir) = current_dir {
        wrapped.current_dir(current_dir);
    }
    configure_sandbox_environment(&mut wrapped, environment);
    *command = wrapped;
    Ok(())
}

fn configure_sandbox_environment(
    command: &mut Command,
    explicit_environment: Vec<(std::ffi::OsString, Option<std::ffi::OsString>)>,
) {
    command.env_clear();
    for name in [
        "PATH",
        "HOME",
        "TMPDIR",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(test)]
    for (name, value) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("FAKE_") {
            command.env(name, value);
        }
    }
    for (key, value) in explicit_environment {
        match value {
            Some(value) => {
                command.env(key, value);
            }
            None => {
                command.env_remove(key);
            }
        }
    }
}

#[cfg(test)]
fn wrap_with_launcher(command: &mut Command, launcher: PathBuf) -> io::Result<()> {
    let program = command.get_program().to_os_string();
    let args: Vec<_> = command
        .get_args()
        .map(std::ffi::OsStr::to_os_string)
        .collect();
    let current_dir = command.get_current_dir().map(Path::to_path_buf);
    let environment: Vec<_> = command
        .get_envs()
        .map(|(key, value)| (key.to_os_string(), value.map(std::ffi::OsStr::to_os_string)))
        .collect();

    let mut wrapped = Command::new(launcher);
    wrapped.arg("--").arg(program).args(args);
    if let Some(current_dir) = current_dir {
        wrapped.current_dir(current_dir);
    }
    configure_sandbox_environment(&mut wrapped, environment);
    *command = wrapped;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) struct CgroupGuard {
    path: PathBuf,
    terminated: bool,
}

#[cfg(target_os = "linux")]
impl CgroupGuard {
    fn create(limits: ExternalContainmentLimits) -> Option<Self> {
        if limits.memory_bytes == 0 || limits.max_processes == 0 {
            return None;
        }
        let root = Path::new("/sys/fs/cgroup");
        let controllers = fs::read_to_string(root.join("cgroup.controllers")).ok()?;
        if !has_word(&controllers, "memory") || !has_word(&controllers, "pids") {
            return None;
        }
        let parent = current_cgroup_directory(root).ok()?;
        let subtree_control = parent.join("cgroup.subtree_control");
        let enabled = fs::read_to_string(&subtree_control).ok()?;
        if !has_word(&enabled, "memory") || !has_word(&enabled, "pids") {
            let requested = if has_word(&enabled, "memory") {
                "+pids"
            } else if has_word(&enabled, "pids") {
                "+memory"
            } else {
                "+memory +pids"
            };
            if write_control(&subtree_control, requested).is_err() {
                return None;
            }
        }

        let path = parent.join(format!(
            "rustyfuzz-satori-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        if fs::create_dir(&path).is_err() {
            return None;
        }
        let guard = Self {
            path: path.clone(),
            terminated: false,
        };
        let configured = write_control(&path.join("memory.max"), &limits.memory_bytes.to_string())
            .and_then(|()| {
                write_control(&path.join("pids.max"), &limits.max_processes.to_string())
            });
        if configured.is_err() {
            drop(guard);
            return None;
        }
        // These are best-effort hardening controls; memory.max and pids.max are
        // mandatory and are the limits that make the backend usable.
        let _ = write_control(&path.join("memory.swap.max"), "0");
        let _ = write_control(&path.join("memory.oom.group"), "1");
        Some(guard)
    }

    fn procs_path(&self) -> PathBuf {
        self.path.join("cgroup.procs")
    }

    fn terminate(&mut self) -> io::Result<()> {
        if self.terminated {
            return Ok(());
        }
        match write_control(&self.path.join("cgroup.kill"), "1") {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.terminated = true;
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        let events = self.path.join("cgroup.events");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            if fs::read_to_string(&events)
                .map(|events| has_word(&events, "populated 0"))
                .unwrap_or(true)
            {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::other(
                    "external analyzer cgroup did not become empty after termination",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        for _ in 0..10 {
            match fs::remove_dir(&self.path) {
                Ok(()) => {
                    self.terminated = true;
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.terminated = true;
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other(
            "external analyzer cgroup could not be removed after termination",
        ))
    }
}

#[cfg(target_os = "linux")]
impl Drop for CgroupGuard {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

#[cfg(target_os = "linux")]
fn current_cgroup_directory(root: &Path) -> io::Result<PathBuf> {
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    let relative = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| io::Error::other("Linux unified cgroup v2 membership was not found"))?;
    let relative = relative.trim_start_matches('/');
    if relative.is_empty() {
        return Ok(root.to_path_buf());
    }
    let mut path = root.to_path_buf();
    for component in Path::new(relative).components() {
        match component {
            std::path::Component::Normal(component) => path.push(component),
            _ => {
                return Err(io::Error::other(
                    "Linux cgroup membership contained an unsafe path component",
                ));
            }
        }
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
fn has_word(value: &str, word: &str) -> bool {
    value
        .split_ascii_whitespace()
        .any(|candidate| candidate == word)
}

#[cfg(target_os = "linux")]
fn write_control(path: &Path, value: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all(value.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_bounded() {
        let limits = ExternalContainmentLimits::default();
        assert!(limits.memory_bytes > 0);
        assert!(limits.memory_bytes <= 4 * 1024 * 1024 * 1024);
        assert!(limits.max_processes > 0);
        assert!(limits.max_processes <= 1024);
    }

    #[test]
    fn sandbox_launcher_must_be_absolute() {
        assert!(validate_launcher(PathBuf::from("relative-sandbox")).is_err());
    }

    /// Regression test for a bug where `--symlink usr/lib64 /lib64` left
    /// `/lib64` dangling inside the sandbox on Debian/Ubuntu-family hosts
    /// -- including GitHub Actions' `ubuntu-latest` runner -- which have
    /// no `/usr/lib64` at all (that layout is a Fedora/RHEL-family
    /// assumption; Debian/Ubuntu keep `/lib64` as its own real, unmerged
    /// top-level directory holding just the ELF interpreter symlink).
    /// Every dynamically linked binary's `PT_INTERP` names
    /// `/lib64/ld-linux-x86-64.so.2`; with it unreachable, `execve()`
    /// failed with ENOENT for *any* real binary, indistinguishable from
    /// the binary itself being missing -- exactly the "forge/slither is
    /// not installed" symptom this was mistaken for in CI.
    ///
    /// Plain `/usr/bin/true` (or `/bin/true`) is a real, dynamically
    /// linked ELF with no other dependencies, so running it through the
    /// real sandbox construction is a direct test of interpreter
    /// resolution -- unlike the `FakeForge`/`FakeSlither` helpers used
    /// elsewhere in this crate, which are POSIX shell scripts and so
    /// never exercise ELF loading at all.
    #[test]
    fn bwrap_sandbox_can_execute_a_real_dynamically_linked_binary() {
        let Some(launcher) = [PathBuf::from("/usr/bin/bwrap"), PathBuf::from("/bin/bwrap")]
            .into_iter()
            .find(|path| path.exists())
        else {
            eprintln!("skipping: bubblewrap is not installed on this host");
            return;
        };
        let Some(true_binary) = [PathBuf::from("/usr/bin/true"), PathBuf::from("/bin/true")]
            .into_iter()
            .find(|path| path.exists())
        else {
            eprintln!("skipping: no /usr/bin/true or /bin/true on this host");
            return;
        };

        let mut command = Command::new(&true_binary);
        wrap_with_bwrap(&mut command, launcher, ExternalContainmentLimits::default())
            .expect("constructing the bwrap invocation should not fail");
        let status = command
            .status()
            .expect("spawning the sandboxed command should not fail");
        assert!(
            status.success(),
            "a real dynamically linked binary must run inside the sandbox \
             (if this fails with an exec error, /lib64 is probably \
             unreachable inside the sandbox again)"
        );
    }

    /// Regression test for the bug this branch's CI run actually hit:
    /// `foundryup` installs `forge` as a symlink at `~/.foundry/bin/forge`
    /// pointing into a *separate*, versioned directory
    /// (`~/.foundry/versions/foundry-rs/foundry/<version>/forge`).
    /// `resolve_program_on_host` canonicalizes (follows the symlink) to
    /// find what directory to bind, which is correct, but
    /// `wrap_with_bwrap` used to then execute the *bare, unresolved*
    /// program name, which the sandboxed process has to find by searching
    /// `PATH` -- and `PATH` points at `~/.foundry/bin`, a directory that
    /// was never bound (only its *canonicalized target's* parent was).
    /// `execve()` therefore failed with ENOENT on every `PATH` entry,
    /// including the real `~/.foundry/bin/forge`, since none of those
    /// directories exist in the sandbox's view -- indistinguishable from
    /// the tool being missing, and exactly the
    /// "prlimit: failed to execute forge: No such file or directory"
    /// seen in CI (confirmed there with `strace -f -e trace=execve`
    /// against the real Foundry install). The fix executes the resolved
    /// absolute path directly, sidestepping `PATH` search inside the
    /// sandbox entirely.
    ///
    /// This constructs the identical symlink-across-directories layout
    /// with a fake `forge`, passed to `Command::new` as an absolute path
    /// so `resolve_program_on_host` canonicalizes it directly without
    /// touching the process's real `PATH` -- unlike the `FakeForge`/
    /// `FakeSlither` test helpers elsewhere in this crate, so this needs
    /// none of their `PATH`-mutation locking.
    #[test]
    fn bwrap_sandbox_can_execute_a_tool_installed_as_a_symlink_into_another_directory() {
        let Some(launcher) = [PathBuf::from("/usr/bin/bwrap"), PathBuf::from("/bin/bwrap")]
            .into_iter()
            .find(|path| path.exists())
        else {
            eprintln!("skipping: bubblewrap is not installed on this host");
            return;
        };

        let unique = format!(
            "rustyfuzz-satori-symlink-regression-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let root = std::env::temp_dir().join(unique);
        let bin_dir = root.join("bin");
        let real_dir = root.join("versions").join("1.0.0");
        fs::create_dir_all(&bin_dir).expect("create fake bin dir");
        fs::create_dir_all(&real_dir).expect("create fake versions dir");
        let real_tool = real_dir.join("tool");
        fs::write(&real_tool, b"#!/bin/sh\necho ran-fine\n").expect("write fake tool");
        let mut permissions = fs::metadata(&real_tool)
            .expect("stat fake tool")
            .permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(0o755);
        }
        fs::set_permissions(&real_tool, permissions).expect("make fake tool executable");
        let symlinked_tool = bin_dir.join("tool");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_tool, &symlinked_tool).expect("symlink fake tool");

        let mut command = Command::new(&symlinked_tool);
        wrap_with_bwrap(&mut command, launcher, ExternalContainmentLimits::default())
            .expect("constructing the bwrap invocation should not fail");
        let output = command
            .output()
            .expect("spawning the sandboxed command should not fail");
        let _ = fs::remove_dir_all(&root);
        assert!(
            output.status.success(),
            "a tool installed as a symlink into another directory must still run \
             inside the sandbox; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ran-fine");
    }
}
