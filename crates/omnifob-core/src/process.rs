//! Short-lived helper programs, such as a clipboard tool, `git config` or
//! `powershell.exe` for Windows DPAPI: each runs within a deadline and with
//! bounded output, and is always reaped, whether it finishes, fails, prints
//! too much, stops reading its input or hangs.
//!
//! Long-lived programs are not run here: a browser outlives fob, and a
//! command integration's program keeps the terminal.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How long a helper may run and how much it may print.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// From the start until it has exited and its output is read.
    pub timeout: Duration,
    /// The most bytes of stdout kept; one more stops the program. Stderr is
    /// kept up to the same length, and the rest of it is read and dropped.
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

/// What a helper that exited left behind.
#[derive(Debug)]
pub struct Finished {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    /// At most [`Limits::max_output`] bytes of it.
    pub stderr: Vec<u8>,
}

impl Finished {
    /// Stdout, when the program succeeded.
    pub fn success(self) -> Option<Vec<u8>> {
        self.status.success().then_some(self.stdout)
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

enum Event {
    Written(std::io::Result<()>),
    Stdout(std::io::Result<Vec<u8>>),
    Stderr(std::io::Result<Vec<u8>>),
}

/// Runs `command` with `input`, if any, on its stdin (else no stdin), and
/// returns once it has exited and its output is read. The program is killed
/// and reaped when it prints more than allowed or runs out of time. A program
/// that exits without reading all its input gives [`Error::Write`] only when
/// it also succeeded, since its failure says more.
///
/// A grandchild that keeps the output pipes open cannot hold the caller past
/// the deadline: the threads reading them are left to end on their own.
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
    let output = || {
        if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        }
    };
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(output())
        .stderr(output());
    let mut child = command.spawn().map_err(Error::Start)?;
    let (events, received) = mpsc::channel();
    let mut pending = if capture { 2 } else { 0 };
    if let (Some(mut stdin), Some(input)) = (child.stdin.take(), input) {
        pending += 1;
        let input = input.to_vec();
        let events = events.clone();
        std::thread::spawn(move || {
            // Dropping `stdin` closes it, so the program sees the end.
            let _ = events.send(Event::Written(write_to_helper(&mut stdin, &input)));
        });
    }
    let max = limits.max_output;
    if let Some(stdout) = child.stdout.take() {
        let events = events.clone();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let read = stdout
                .take(max as u64 + 1)
                .read_to_end(&mut out)
                .map(|_| out);
            let _ = events.send(Event::Stdout(read));
        });
    }
    if let Some(mut stderr) = child.stderr.take() {
        let events = events.clone();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let read = (&mut stderr)
                .take(max as u64)
                .read_to_end(&mut out)
                .and_then(|_| std::io::copy(&mut stderr, &mut std::io::sink()))
                .map(|_| out);
            let _ = events.send(Event::Stderr(read));
        });
    }

    let (mut status, mut written) = (None, Ok(()));
    let (mut stdout, mut stderr) = (None, None);
    let status = loop {
        if status.is_none() {
            status = child
                .try_wait()
                .map_err(|e| stop(&mut child, Error::Io(e)))?;
        }
        if let (Some(status), 0) = (status, pending) {
            break status;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(stop(&mut child, Error::TimedOut(limits.timeout)));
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
                let out = result.map_err(|e| stop(&mut child, Error::Io(e)))?;
                if out.len() > max {
                    return Err(stop(&mut child, Error::TooMuchOutput(max)));
                }
                (stdout, pending) = (Some(out), pending - 1);
            }
            Ok(Event::Stderr(result)) => (stderr, pending) = (result.ok(), pending - 1),
            Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {}
        }
    };
    if status.success()
        && let Err(e) = written
    {
        return Err(Error::Write(e));
    }
    Ok(Finished {
        status,
        stdout: stdout.unwrap_or_default(),
        stderr: stderr.unwrap_or_default(),
    })
}

/// Kills and reaps `child`, which may have exited already, and returns `error`.
fn stop(child: &mut Child, error: Error) -> Error {
    let _ = child.kill();
    let _ = child.wait();
    error
}

/// Writes `bytes` to a helper's stdin so that a helper that exits without
/// reading fails the write with `BrokenPipe` instead of ending fob through
/// SIGPIPE, whose default action `fob` restores for its stdout's sake.
pub fn write_to_helper(stdin: &mut ChildStdin, bytes: &[u8]) -> std::io::Result<()> {
    // macOS sends a pipe's SIGPIPE to the process, where any thread may take
    // it, so the descriptor itself is told not to raise it.
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: `fcntl` on a descriptor this function borrows.
        if unsafe { libc::fcntl(stdin.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        stdin.write_all(bytes)
    }
    // Linux and the BSDs send it to the thread that wrote, so blocking it
    // there for the write, and discarding what the write left pending, is
    // enough.
    #[cfg(all(unix, not(target_os = "macos")))]
    // SAFETY: plain signal-mask calls on zero-initialised `sigset_t`s this
    // function owns; the mask is restored before it returns.
    unsafe {
        let mut pipe: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut pipe);
        libc::sigaddset(&mut pipe, libc::SIGPIPE);
        let pending = || {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigpending(&mut set) == 0 && libc::sigismember(&set, libc::SIGPIPE) == 1
        };
        let already = pending();
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::pthread_sigmask(libc::SIG_BLOCK, &pipe, &mut old);
        let result = stdin.write_all(bytes);
        if !already && pending() {
            let mut signal = 0;
            libc::sigwait(&pipe, &mut signal);
        }
        libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
        result
    }
    #[cfg(not(unix))]
    stdin.write_all(bytes)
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
            !std::path::Path::new(&format!("/proc/{}", pid.trim())).exists()
        };
        (command, gone)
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

        let done = run(&mut sh("echo nope >&2; exit 3"), None, limits(10_000, 64)).unwrap();
        assert_eq!(done.status.code(), Some(3));
        assert_eq!(done.stderr, b"nope\n");
        assert_eq!(done.success(), None);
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
    fn stderr_is_kept_up_to_the_limit_and_the_rest_is_read() {
        // More than a pipe holds, so the program would block if the rest
        // were not read.
        let done = run(
            &mut sh("head -c 1000000 /dev/zero >&2; echo done"),
            None,
            limits(10_000, 64),
        )
        .unwrap();
        assert_eq!(done.stderr.len(), 64);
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
        let input = vec![b'x'; 1 << 20];
        let (mut quits, gone) = noting_pid("quits", "exit 0");
        // SIGPIPE's default action, as `fob` sets it, must not end the test.
        // SAFETY: the test harness's own disposition is restored below.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        let ok = run(&mut quits, Some(&input), limits(10_000, 64));
        let failed = run(&mut sh("exit 4"), Some(&input), limits(10_000, 64));
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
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
