//! Short-lived helper programs, such as a clipboard tool, `git config` or
//! `powershell.exe` for Windows DPAPI: each runs within a deadline and with
//! bounded output, and is always reaped, whether it finishes, fails, prints
//! too much, stops reading its input or hangs.
//!
//! Long-lived programs are not run here: a browser outlives fob, and a
//! command integration's program keeps the terminal.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// How long a helper may run and how much it may print.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// From the start until it has exited and its output is read.
    pub timeout: Duration,
    /// The most bytes of stdout kept; one more stops the program.
    pub max_output: usize,
}

impl Limits {
    /// For a quick question to a local program, such as `git config` or
    /// `wslpath`. Starting a Windows program through WSL interop takes a
    /// second or two.
    pub const PROBE: Self = Self {
        timeout: Duration::from_secs(10),
        max_output: 1 << 20,
    };
}

/// What a helper that exited left behind. Its stderr goes nowhere: what a
/// helper says when it fails can quote what it was given.
pub struct Finished {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
}

impl Finished {
    /// Stdout, when the program succeeded.
    pub fn success(self) -> Option<Vec<u8>> {
        self.status.success().then_some(self.stdout)
    }
}

/// Only the status and how much was printed: the output can be a secret.
impl std::fmt::Debug for Finished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Finished")
            .field("status", &self.status)
            .field("stdout_len", &self.stdout.len())
            .finish()
    }
}

/// Why a helper gave no result. Never carries what it printed or was sent.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not start it: {0}")]
    Start(std::io::Error),
    #[error("it did not finish within {} s and was stopped", .0.as_secs_f32())]
    TimedOut(Duration),
    #[error("it printed more than {} KiB and was stopped", .0 / 1024)]
    TooMuchOutput(usize),
    #[error("it stopped reading its input: {0}")]
    Write(std::io::Error),
    #[error("{0}")]
    Io(std::io::Error),
}

/// Runs `command` with `input`, if any, on its stdin (else no stdin), and
/// returns once it has exited and its output is read. The program is killed
/// and reaped when it prints more than allowed or runs out of time. A program
/// that exits without reading all its input gives [`Error::Write`] only when
/// it also succeeded, since its failure says more.
///
/// A grandchild that keeps the pipes open cannot hold the caller past the
/// deadline. On Unix fob then closes its ends and nothing of the call is
/// left; on Windows a thread blocked on each pipe ends when the grandchild
/// lets go of it.
pub fn run(command: &mut Command, input: Option<&[u8]>, limits: Limits) -> Result<Finished, Error> {
    supervise(command, input, limits, true)
}

/// Like [`run`] for a program whose output does not matter: its stdout and
/// stderr go nowhere, and only the program itself is waited for, so one that
/// leaves a process behind on purpose (`wl-copy` and `xclip` keep serving the
/// clipboard) returns at once.
pub fn run_quietly(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<ExitStatus, Error> {
    let limits = Limits {
        timeout,
        max_output: 0,
    };
    supervise(command, input, limits, false).map(|done| done.status)
}

fn supervise(
    command: &mut Command,
    input: Option<&[u8]>,
    limits: Limits,
    capture: bool,
) -> Result<Finished, Error> {
    let deadline = Instant::now() + limits.timeout;
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(Error::Start)?;
    let stdin = child.stdin.take().zip(input);
    let (status, written, stdout) = pump(&mut child, stdin, limits, deadline)?;
    if status.success()
        && let Err(e) = written
    {
        return Err(Error::Write(e));
    }
    Ok(Finished { status, stdout })
}

/// What [`pump`] gives back: the exit status, how writing the input went,
/// and stdout.
type Pumped = (ExitStatus, std::io::Result<()>, Vec<u8>);

/// Writes the input and reads stdout until the program has exited and its
/// stdout is closed, from this thread alone: one `poll` waits on both pipes,
/// which do not block, so the deadline closes them however long a
/// grandchild holds their other ends.
#[cfg(unix)]
fn pump(
    child: &mut Child,
    mut stdin: Option<(ChildStdin, &[u8])>,
    limits: Limits,
    deadline: Instant,
) -> Result<Pumped, Error> {
    use std::os::fd::AsRawFd;

    let mut stdout = child.stdout.take();
    let mut written = Ok(());
    if let Some((pipe, input)) = &stdin {
        if input.is_empty() {
            stdin = None;
        } else if let Err(e) = unblock(pipe.as_raw_fd()).and_then(|()| no_sigpipe(pipe)) {
            return Err(stop(child, Error::Io(e)));
        }
    }
    if let Some(pipe) = &stdout {
        unblock(pipe.as_raw_fd()).map_err(|e| stop(child, Error::Io(e)))?;
    }
    let max = limits.max_output;
    let mut out = Vec::new();
    let mut status = None;
    loop {
        if status.is_none() {
            status = child.try_wait().map_err(|e| stop(child, Error::Io(e)))?;
        }
        if let (Some(status), None, None) = (status, &stdin, &stdout) {
            return Ok((status, written, out));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(stop(child, Error::TimedOut(limits.timeout)));
        }
        // Check on the program now and then while its pipes are quiet.
        let wait = if status.is_none() {
            Duration::from_millis(10).min(deadline - now)
        } else {
            deadline - now
        };
        let mut fds = Vec::with_capacity(2);
        if let Some((pipe, _)) = &stdin {
            fds.push(libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            });
        }
        if let Some(pipe) = &stdout {
            fds.push(libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        if fds.is_empty() {
            std::thread::sleep(wait);
            continue;
        }
        // At least a millisecond, so a wait shorter than that does not spin.
        let ms = libc::c_int::try_from(wait.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
        // SAFETY: `fds` is a live array of `fds.len()` `pollfd`s.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) } < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(stop(child, Error::Io(e)));
        }
        let ready = |fd: libc::c_int| fds.iter().any(|p| p.fd == fd && p.revents != 0);
        if let Some((pipe, input)) = &mut stdin
            && ready(pipe.as_raw_fd())
        {
            match write_to_helper(pipe, input) {
                Ok(n) => *input = &input[n..],
                Err(e) if would_wait(&e) => {}
                Err(e) => written = Err(e),
            }
            // Dropping the pipe closes it, so the program sees the end.
            if input.is_empty() || written.is_err() {
                stdin = None;
            }
        }
        if let Some(pipe) = &mut stdout
            && ready(pipe.as_raw_fd())
        {
            let mut chunk = [0; 16 << 10];
            // One byte more than allowed is enough to know it is too much.
            let room = (max + 1 - out.len()).min(chunk.len());
            match pipe.read(&mut chunk[..room]) {
                Ok(0) => stdout = None,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(e) if would_wait(&e) => {}
                Err(e) => return Err(stop(child, Error::Io(e))),
            }
            if out.len() > max {
                return Err(stop(child, Error::TooMuchOutput(max)));
            }
        }
    }
}

#[cfg(unix)]
fn would_wait(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

/// Makes `fd` return at once instead of waiting.
#[cfg(unix)]
fn unblock(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    // SAFETY: `fcntl` on a descriptor the caller owns.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// macOS sends a pipe's SIGPIPE to the process, where any thread may take
/// it, so the descriptor itself is told not to raise it.
#[cfg(unix)]
fn no_sigpipe(stdin: &ChildStdin) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: `fcntl` on a descriptor this function borrows.
        if unsafe { libc::fcntl(stdin.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    let _ = stdin;
    Ok(())
}

/// Writes what it can of `bytes` to a helper's stdin, so that a helper that
/// exits without reading fails the write with `BrokenPipe` instead of ending
/// fob through SIGPIPE, whose default action `fob` restores for its stdout's
/// sake. On macOS [`no_sigpipe`] has seen to that already.
#[cfg(target_os = "macos")]
fn write_to_helper(stdin: &mut ChildStdin, bytes: &[u8]) -> std::io::Result<usize> {
    stdin.write(bytes)
}

/// Linux and the BSDs send a pipe's SIGPIPE to the thread that wrote, so
/// blocking it there for the write, and taking the one the write raised, is
/// enough.
#[cfg(all(unix, not(target_os = "macos")))]
fn write_to_helper(stdin: &mut ChildStdin, bytes: &[u8]) -> std::io::Result<usize> {
    // SAFETY: plain signal-mask calls on zero-initialised `sigset_t`s this
    // function owns; the mask is restored before it returns.
    unsafe {
        let mut pipe: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut pipe);
        libc::sigaddset(&mut pipe, libc::SIGPIPE);
        let mut old: libc::sigset_t = std::mem::zeroed();
        let e = libc::pthread_sigmask(libc::SIG_BLOCK, &pipe, &mut old);
        if e != 0 {
            return Err(std::io::Error::from_raw_os_error(e));
        }
        // Sampled once blocked, so one arriving in between is not missed. A
        // SIGPIPE pending already is not this write's to take.
        let pending = || {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigpending(&mut set) == 0 && libc::sigismember(&set, libc::SIGPIPE) == 1
        };
        let already = pending();
        let result = stdin.write(bytes);
        if !already && matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe) {
            take_sigpipe(&pipe, pending);
        }
        let e = libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
        if e != 0 {
            return Err(std::io::Error::from_raw_os_error(e));
        }
        result
    }
}

/// Takes the SIGPIPE a failed write raised, without waiting for one.
///
/// # Safety
///
/// `pipe` holds SIGPIPE alone, and SIGPIPE is blocked in this thread.
#[cfg(all(unix, not(target_os = "macos")))]
unsafe fn take_sigpipe(pipe: &libc::sigset_t, pending: impl Fn() -> bool) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = pending;
        let now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: as the caller promises; a zero timeout only polls.
        unsafe { libc::sigtimedwait(pipe, std::ptr::null_mut(), &now) };
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    if pending() {
        let mut signal = 0;
        // SAFETY: as the caller promises; one is pending, so it returns.
        unsafe { libc::sigwait(pipe, &mut signal) };
    }
}

/// Windows has no `poll` for pipes: a thread writes the input and another
/// reads stdout, and the deadline leaves them to end on their own.
#[cfg(not(unix))]
fn pump(
    child: &mut Child,
    stdin: Option<(ChildStdin, &[u8])>,
    limits: Limits,
    deadline: Instant,
) -> Result<Pumped, Error> {
    use std::sync::mpsc;

    enum Event {
        Written(std::io::Result<()>),
        Stdout(std::io::Result<Vec<u8>>),
    }
    let (events, received) = mpsc::channel();
    let mut pending = 0;
    if let Some((mut pipe, input)) = stdin {
        pending += 1;
        let input = input.to_vec();
        let events = events.clone();
        std::thread::spawn(move || {
            // Dropping the pipe closes it, so the program sees the end.
            let _ = events.send(Event::Written(pipe.write_all(&input)));
        });
    }
    let max = limits.max_output;
    if let Some(pipe) = child.stdout.take() {
        pending += 1;
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let read = pipe.take(max as u64 + 1).read_to_end(&mut out).map(|_| out);
            let _ = events.send(Event::Stdout(read));
        });
    }

    let (mut status, mut written, mut stdout) = (None, Ok(()), Vec::new());
    loop {
        if status.is_none() {
            status = child.try_wait().map_err(|e| stop(child, Error::Io(e)))?;
        }
        if let (Some(status), 0) = (status, pending) {
            return Ok((status, written, stdout));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(stop(child, Error::TimedOut(limits.timeout)));
        }
        // Check on the program now and then while its pipes are quiet.
        let wait = if status.is_none() {
            Duration::from_millis(10)
        } else {
            deadline - now
        };
        match received.recv_timeout(wait.min(deadline - now)) {
            Ok(Event::Written(result)) => (written, pending) = (result, pending - 1),
            Ok(Event::Stdout(result)) => {
                let out = result.map_err(|e| stop(child, Error::Io(e)))?;
                if out.len() > max {
                    return Err(stop(child, Error::TooMuchOutput(max)));
                }
                (stdout, pending) = (out, pending - 1);
            }
            Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {}
        }
    }
}

/// Kills and reaps `child`, which may have exited already, and returns `error`.
fn stop(child: &mut Child, error: Error) -> Error {
    let _ = child.kill();
    let _ = child.wait();
    error
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    fn limits(timeout_ms: u64, max_output: usize) -> Limits {
        Limits {
            timeout: Duration::from_millis(timeout_ms),
            max_output,
        }
    }

    /// A shell that notes its process id in a file, then runs `rest`; the
    /// returned check tells whether that process is gone, zombies included
    /// (a zombie keeps its `/proc` entry until it is reaped).
    fn noting_pid(name: &str, rest: &str) -> (Command, impl Fn() -> bool) {
        let file =
            std::env::temp_dir().join(format!("omnifob-process-{name}-{}", std::process::id()));
        let command = sh(&format!("echo $$ > '{}'; {rest}", file.display()));
        let gone = move || {
            let pid = std::fs::read_to_string(&file).unwrap();
            let _ = std::fs::remove_file(&file);
            // SAFETY: signal 0 only asks whether the process is there, which
            // an unreaped zombie still is.
            let there = unsafe { libc::kill(pid.trim().parse().unwrap(), 0) } == 0;
            !there && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        };
        (command, gone)
    }

    /// Runs the test `name` in a test process of its own, for a test that
    /// changes what the whole process shares: false here, where the caller
    /// returns, and true in that process, where the test goes on.
    fn alone(name: &str) -> bool {
        const ALONE: &str = "OMNIFOB_TEST_ALONE";
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("process::tests::{name}")])
            .args(["--test-threads=1", "--quiet"])
            .env(ALONE, "1")
            .status()
            .unwrap();
        assert!(status.success(), "{name}, run alone: {status}");
        false
    }

    #[test]
    fn returns_what_the_program_printed() {
        let done = run(
            &mut Command::new("cat"),
            Some(b"Zm9v\n"),
            limits(10_000, 64),
        )
        .unwrap();
        assert!(done.status.success());
        assert_eq!(done.stdout, b"Zm9v\n");

        let done = run(
            &mut sh("echo SYNTHETIC; echo SYNTHETIC >&2; exit 3"),
            None,
            limits(10_000, 64),
        )
        .unwrap();
        assert_eq!(done.status.code(), Some(3));
        // What it printed can be a secret.
        assert!(!format!("{done:?}").contains("SYNTHETIC"), "{done:?}");
        assert_eq!(done.success(), None);

        // More than a pipe holds, both ways, so neither side blocks for good.
        let input = vec![b'x'; 1 << 20];
        let done = run(
            &mut Command::new("cat"),
            Some(&input),
            limits(10_000, 2 << 20),
        )
        .unwrap();
        assert_eq!(done.stdout, input);
    }

    #[test]
    fn a_quick_program_returns_at_once() {
        // Whichever is noticed first, the exit or the end of the output,
        // nothing waits for the deadline.
        let started = Instant::now();
        for _ in 0..20 {
            let mut command = sh("cat > /dev/null; printf x");
            let done = run(&mut command, Some(b"in"), limits(10_000, 64)).unwrap();
            assert_eq!(done.stdout, b"x");
            let mut command = sh("cat > /dev/null");
            run_quietly(&mut command, Some(b"in"), Duration::from_secs(10)).unwrap();
        }
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn output_up_to_the_limit_is_kept() {
        for len in [0, 63, 64] {
            let script = format!("head -c {len} /dev/zero");
            let done = run(&mut sh(&script), None, limits(10_000, 64)).unwrap();
            assert_eq!(done.stdout.len(), len);
        }
        // Without a newline at the end, too.
        let done = run(&mut sh("printf abc"), None, limits(10_000, 64)).unwrap();
        assert_eq!(done.stdout, b"abc");
    }

    #[test]
    fn more_output_stops_the_program_at_once() {
        let (mut command, gone) = noting_pid("output", "head -c 65 /dev/zero; exec sleep 30");
        let started = Instant::now();
        let e = run(&mut command, None, limits(10_000, 64)).unwrap_err();
        assert!(matches!(e, Error::TooMuchOutput(64)), "{e:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(gone());
    }

    #[test]
    fn stderr_goes_nowhere() {
        // More than a pipe holds, so the program would block on a pipe.
        let done = run(
            &mut sh("head -c 1000000 /dev/zero >&2; echo done"),
            None,
            limits(10_000, 64),
        )
        .unwrap();
        assert_eq!(done.stdout, b"done\n");
    }

    #[test]
    fn a_hung_program_is_stopped_and_reaped() {
        let (mut command, gone) = noting_pid("hung", "exec sleep 30");
        let started = Instant::now();
        let e = run(&mut command, None, limits(300, 64)).unwrap_err();
        assert!(matches!(e, Error::TimedOut(_)), "{e:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(gone());
    }

    #[test]
    fn a_program_that_reads_nothing_is_reaped_and_named() {
        if !alone("a_program_that_reads_nothing_is_reaped_and_named") {
            return;
        }
        let input = vec![b'x'; 1 << 20];
        let (mut quits, gone) = noting_pid("quits", "exit 0");
        // SIGPIPE's default action, as `fob` sets it, must not end the test,
        // which has the process to itself.
        // SAFETY: no other thread of this process depends on the disposition.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        let ok = run(&mut quits, Some(&input), limits(10_000, 64));
        let failed = run(&mut sh("exit 4"), Some(&input), limits(10_000, 64));
        assert!(matches!(ok, Err(Error::Write(_))), "{ok:?}");
        assert!(gone());
        // The failure says more than the unread input.
        assert_eq!(failed.unwrap().status.code(), Some(4));
    }

    #[test]
    fn a_program_that_never_reads_is_stopped_at_the_deadline() {
        let input = vec![b'x'; 1 << 20];
        let (mut command, gone) = noting_pid("blocked", "exec sleep 30");
        let started = Instant::now();
        let e = run(&mut command, Some(&input), limits(300, 64));
        assert!(matches!(e, Err(Error::TimedOut(_))), "{e:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(gone());
    }

    #[test]
    fn a_grandchild_holding_the_pipe_does_not_hold_the_caller() {
        let file =
            std::env::temp_dir().join(format!("omnifob-process-grandchild-{}", std::process::id()));
        let script = format!("sleep 30 & echo $! > '{}'; exit 0", file.display());
        let started = Instant::now();
        let e = run(&mut sh(&script), None, limits(300, 64));
        assert!(matches!(e, Err(Error::TimedOut(_))), "{e:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        if let Ok(pid) = std::fs::read_to_string(&file) {
            // SAFETY: ends the test's own stray `sleep`.
            unsafe { libc::kill(pid.trim().parse().unwrap(), libc::SIGKILL) };
        }
        let _ = std::fs::remove_file(file);
    }

    /// A call that ran out of time keeps nothing of fob's: no thread waits
    /// on a pipe a grandchild still holds.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stopped_call_leaves_no_thread_behind() {
        if !alone("a_stopped_call_leaves_no_thread_behind") {
            return;
        }
        let threads = || std::fs::read_dir("/proc/self/task").unwrap().count();
        let before = threads();
        for _ in 0..3 {
            let e = run(&mut sh("sleep 1 & exit 0"), Some(b"in"), limits(50, 64));
            assert!(matches!(e, Err(Error::TimedOut(_))), "{e:?}");
        }
        assert_eq!(threads(), before);
    }

    #[test]
    fn a_quiet_program_may_leave_a_process_behind() {
        let file =
            std::env::temp_dir().join(format!("omnifob-process-quiet-{}", std::process::id()));
        // As `wl-copy` does: read the input, then keep serving it.
        let script = format!(
            "cat > /dev/null; sleep 30 & echo $! > '{}'; exit 0",
            file.display()
        );
        let started = Instant::now();
        let status = run_quietly(&mut sh(&script), Some(b"text"), Duration::from_secs(10));
        assert!(status.unwrap().success());
        assert!(started.elapsed() < Duration::from_secs(5));
        let pid = std::fs::read_to_string(&file).unwrap();
        // SAFETY: ends the test's own `sleep`.
        unsafe { libc::kill(pid.trim().parse().unwrap(), libc::SIGKILL) };
        let _ = std::fs::remove_file(file);

        let (mut hung, gone) = noting_pid("quiet-hung", "exec sleep 30");
        let e = run_quietly(&mut hung, Some(b"text"), Duration::from_millis(300));
        assert!(matches!(e, Err(Error::TimedOut(_))), "{e:?}");
        assert!(gone());
    }

    #[test]
    fn a_missing_program_cannot_start() {
        let e = run(
            &mut Command::new("omnifob-no-such-program"),
            None,
            limits(1_000, 64),
        );
        assert!(matches!(e, Err(Error::Start(_))), "{e:?}");
    }
}
