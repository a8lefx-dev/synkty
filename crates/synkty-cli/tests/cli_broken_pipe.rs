//! A closed stdout must end the process quietly, not with a Rust panic.
//!
//! `synkty help | head -1` is a normal thing to type. Rust starts every process with SIGPIPE
//! ignored, so the write that follows a reader's exit returns `EPIPE`, and `println!` turns that
//! into a panic with a backtrace — a stack dump in the middle of someone's pipeline.
//!
//! The read end is closed here before the child is spawned, so its very first write is EPIPE.
//! That removes the race a shell pipeline would have: there is no window in which the write
//! could fit into an already-open pipe buffer.

use std::io::Read;
use std::os::unix::io::FromRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

#[test]
fn a_closed_stdout_ends_the_process_without_a_panic() {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid, writable two-element array; `pipe` fills it on success.
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "pipe() failed");

    // Close the read end before the child exists: every write it makes is a broken pipe.
    // SAFETY: `fds[0]` is the descriptor `pipe` just created and nothing else owns it.
    unsafe { libc::close(fds[0]) };

    // SAFETY: `fds[1]` is a valid owned descriptor, and `Stdio` takes ownership of it.
    let stdout = unsafe { Stdio::from_raw_fd(fds[1]) };

    let mut child = Command::new(env!("CARGO_BIN_EXE_synkty"))
        .arg("help")
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn synkty");

    let status = child.wait().expect("wait for synkty");
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("stderr pipe")
        .read_to_string(&mut stderr)
        .expect("read stderr");

    assert!(
        !stderr.contains("panicked"),
        "a closed stdout produced a panic instead of a quiet exit:\n{stderr}"
    );

    // Dying from SIGPIPE is what every other Unix filter does, and it is what a shell reports
    // as 141. Exit 0 would be a lie about having written the output.
    assert_eq!(
        status.signal(),
        Some(libc::SIGPIPE),
        "expected termination by SIGPIPE, got {status:?} (stderr: {stderr})"
    );
    assert!(
        stderr.is_empty(),
        "a closed stdout should say nothing on stderr, got:\n{stderr}"
    );
}
