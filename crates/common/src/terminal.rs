//! What the command-line tools show on and read from an administrator's
//! terminal.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::{Context, Result, bail};

/// No password needs more, and standard input may be anything.
const MAX_SECRET_BYTES: usize = 4096;

/// Whether a terminal could take `c` as an instruction, or as a reason to
/// show the text around it in another order, rather than as text.
fn steers_terminal(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `text` on one line, safe to print whoever wrote it. The replies of remote
/// servers and the headers of messages can hold escape sequences that would
/// otherwise rewrite the screen, or the clipboard, of the admin reading them.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if steers_terminal(c) { ' ' } else { c })
        .collect()
}

/// The name of a file, which anybody may have chosen, as part of a text.
pub fn printable_path(path: &std::path::Path) -> String {
    printable(&path.display().to_string())
}

/// [`printable`] for text of several lines, such as an error report.
pub fn printable_lines(text: &str) -> String {
    text.lines().map(printable).collect::<Vec<_>>().join("\n")
}

/// Serialized JSON, safe to print. The serializer escapes only the ASCII
/// controls below space; the others can occur nowhere but inside a string,
/// where the escaped form means the same.
pub fn printable_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c != '\n' && steers_terminal(c) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Ask for a new password: twice and without showing it on a terminal,
/// otherwise as one line from standard input.
pub fn read_new_password(prompt: &str) -> Result<String> {
    let stdin = std::io::stdin();
    #[cfg(unix)]
    if stdin.is_terminal() {
        use std::os::fd::AsFd;
        let terminal = std::fs::File::from(stdin.as_fd().try_clone_to_owned()?);
        return hidden::ask(&terminal, &mut std::io::stderr(), prompt);
    }
    let _ = (prompt, stdin.is_terminal());
    Ok(read_line(&mut stdin.lock(), None)?.unwrap_or_default())
}

/// One line without its end, or `None` at the end of the input. `cancel`
/// also ends it, with an error.
fn read_line(input: &mut impl BufRead, cancel: Option<u8>) -> Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let read = match input.fill_buf() {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error).context("reading the password"),
        };
        if read.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let end = read
            .iter()
            .position(|byte| *byte == b'\n' || Some(*byte) == cancel);
        let ended_by = end.map(|at| read[at]);
        line.extend_from_slice(&read[..end.unwrap_or(read.len())]);
        let used = end.map_or(read.len(), |at| at + 1);
        input.consume(used);
        if ended_by.is_some() && ended_by == cancel {
            bail!("cancelled");
        }
        if line.len() > MAX_SECRET_BYTES {
            bail!("the password is longer than {MAX_SECRET_BYTES} bytes");
        }
        if ended_by.is_some() {
            break;
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("the password is not valid UTF-8"))
}

#[cfg(unix)]
mod hidden {
    use super::*;
    use std::fs::File;
    use std::io::BufReader;
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// What would end the process at the prompt.
    const FATAL: [libc::c_int; 4] = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];

    /// The terminal to restore when a signal arrives; null outside a prompt.
    /// What it points to is never freed, as a handler may still be reading it.
    static PROMPTING: AtomicPtr<(libc::c_int, libc::termios)> =
        AtomicPtr::new(std::ptr::null_mut());
    /// Signal handlers belong to the whole process: one prompt at a time.
    static ONE_PROMPT: Mutex<()> = Mutex::new(());

    /// Restore the terminal, then let the signal do what it would have done.
    extern "C" fn restore_and_end(signal: libc::c_int) {
        let prompting = PROMPTING.load(Ordering::Acquire);
        // SAFETY: only async-signal-safe calls, on data that is written
        // before the pointer to it is published. SA_RESETHAND has put the
        // default action back, which the raised signal gets on return.
        unsafe {
            if let Some((terminal, before)) = prompting.as_ref() {
                libc::tcsetattr(*terminal, libc::TCSANOW, before);
            }
            libc::raise(signal);
        }
    }

    /// Echo turned off, until this is dropped or a signal ends the process.
    struct EchoOff<'a> {
        terminal: &'a File,
        before: libc::termios,
        cancel: u8,
        handlers: Vec<(libc::c_int, libc::sigaction)>,
        _one_prompt: MutexGuard<'static, ()>,
    }

    impl<'a> EchoOff<'a> {
        fn new(terminal: &'a File) -> Result<Self> {
            let one_prompt = ONE_PROMPT.lock().unwrap_or_else(PoisonError::into_inner);
            // SAFETY: termios is plain data, filled in by tcgetattr before
            // it is used; the descriptor is open for as long as `terminal`.
            let mut settings: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(terminal.as_raw_fd(), &mut settings) } != 0 {
                return Err(std::io::Error::last_os_error()).context("reading terminal settings");
            }
            let before = settings;
            settings.c_lflag &= !libc::ECHO;
            settings.c_lflag |= libc::ICANON | libc::ECHONL;
            // Ctrl-C would end the process with the echo still off. Let it
            // end the line instead, so that this is restored first.
            let cancel = settings.c_cc[libc::VINTR];
            settings.c_lflag &= !libc::ISIG;
            settings.c_cc[libc::VEOL] = cancel;
            let mut echo = Self {
                terminal,
                before,
                cancel,
                handlers: Vec::new(),
                _one_prompt: one_prompt,
            };
            echo.catch_signals();
            // SAFETY: as above.
            if unsafe { libc::tcsetattr(terminal.as_raw_fd(), libc::TCSAFLUSH, &settings) } != 0 {
                return Err(std::io::Error::last_os_error()).context("turning off terminal echo");
            }
            Ok(echo)
        }

        fn catch_signals(&mut self) {
            let prompting = Box::new((self.terminal.as_raw_fd(), self.before));
            PROMPTING.store(Box::into_raw(prompting), Ordering::Release);
            for signal in FATAL {
                // SAFETY: both structures are plain data; the handler is
                // async-signal-safe.
                unsafe {
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction =
                        restore_and_end as extern "C" fn(libc::c_int) as libc::sighandler_t;
                    action.sa_flags = libc::SA_RESETHAND;
                    libc::sigemptyset(&mut action.sa_mask);
                    let mut old = MaybeUninit::<libc::sigaction>::uninit();
                    if libc::sigaction(signal, std::ptr::null(), old.as_mut_ptr()) != 0 {
                        continue;
                    }
                    let old = old.assume_init();
                    // Whoever has it ignored, such as nohup, wants that.
                    if old.sa_sigaction != libc::SIG_IGN
                        && libc::sigaction(signal, &action, std::ptr::null_mut()) == 0
                    {
                        self.handlers.push((signal, old));
                    }
                }
            }
        }
    }

    impl Drop for EchoOff<'_> {
        fn drop(&mut self) {
            // SAFETY: as in `new`.
            unsafe {
                libc::tcsetattr(self.terminal.as_raw_fd(), libc::TCSAFLUSH, &self.before);
                for (signal, old) in &self.handlers {
                    libc::sigaction(*signal, old, std::ptr::null_mut());
                }
            }
            PROMPTING.store(std::ptr::null_mut(), Ordering::Release);
        }
    }

    pub(super) fn ask(terminal: &File, prompts: &mut impl Write, prompt: &str) -> Result<String> {
        let echo = EchoOff::new(terminal)?;
        let mut input = BufReader::new(terminal);
        let mut line = |prompt: &str| -> Result<String> {
            write!(prompts, "{prompt}: ")?;
            prompts.flush()?;
            match read_line(&mut input, Some(echo.cancel)) {
                // Ctrl-Z or an arrow key, typed without seeing what it did.
                Ok(Some(line)) if line.contains(char::is_control) => {
                    bail!("the password holds a control character; nothing was changed")
                }
                Ok(Some(line)) => Ok(line),
                // Neither Ctrl-C nor Ctrl-D moved to a new line.
                Ok(None) => {
                    writeln!(prompts)?;
                    bail!("cancelled")
                }
                Err(error) => {
                    writeln!(prompts)?;
                    Err(error)
                }
            }
        };
        let password = line(prompt)?;
        if !password.is_empty() && line("The same again")? != password {
            bail!("the two passwords are not the same; nothing was changed");
        }
        Ok(password)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Read;
        use std::os::fd::FromRawFd;

        fn echoes(terminal: &File) -> bool {
            let mut settings: libc::termios = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::tcgetattr(terminal.as_raw_fd(), &mut settings) },
                0
            );
            settings.c_lflag & libc::ECHO != 0 && settings.c_lflag & libc::ISIG != 0
        }

        /// The two ends: what a person holds, and what the program sees.
        fn pseudo_terminal() -> (File, File) {
            let (mut master, mut slave) = (0, 0);
            assert_eq!(
                unsafe {
                    libc::openpty(
                        &mut master,
                        &mut slave,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                },
                0
            );
            unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) }
        }

        /// Type each answer when its prompt appears. Returns the result and
        /// everything the terminal showed.
        fn session(answers: &[&'static str]) -> (Result<String>, String) {
            let (mut master, terminal) = pseudo_terminal();
            assert!(echoes(&terminal));
            let answers = answers.to_vec();
            let typist = std::thread::spawn(move || {
                let mut shown = Vec::new();
                let mut answers = answers.into_iter();
                let mut buffer = [0; 256];
                // Reading fails once the other side is closed.
                while let Ok(count @ 1..) = master.read(&mut buffer) {
                    shown.extend_from_slice(&buffer[..count]);
                    if shown.ends_with(b": ")
                        && let Some(answer) = answers.next()
                    {
                        master.write_all(answer.as_bytes()).unwrap();
                    }
                }
                String::from_utf8(shown).unwrap()
            });
            let result = ask(&terminal, &mut &terminal, "Password");
            assert!(echoes(&terminal), "the echo is back on");
            drop(terminal);
            (result, typist.join().unwrap())
        }

        #[test]
        fn a_password_is_asked_twice_and_never_shown() {
            let (password, shown) = session(&["s3crét\n", "s3crét\n"]);
            assert_eq!(password.unwrap(), "s3crét");
            assert!(!shown.contains("s3cr"), "{shown:?}");
            assert_eq!(shown.matches(": ").count(), 2);
        }

        #[test]
        fn a_mistyped_or_cancelled_password_is_an_error() {
            let (result, shown) = session(&["s3cret\n", "s3cert\n"]);
            assert!(result.unwrap_err().to_string().contains("not the same"));
            assert!(!shown.contains("s3c"), "{shown:?}");
            for keys in ["s3cr\u{3}", "\u{3}", "\u{4}"] {
                let (result, shown) = session(&[keys]);
                assert_eq!(result.unwrap_err().to_string(), "cancelled", "{keys:?}");
                assert!(!shown.contains("s3c"), "{shown:?}");
            }
            // Ctrl-Z does not suspend here, and must not end up in it.
            let (result, _) = session(&["s3cret\u{1a}\n"]);
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("control character")
            );
        }

        const CHILD: &str = "RMAIL_TEST_PROMPT_CHILD";

        /// Not a test by itself: the process the next one ends.
        #[test]
        fn prompt_child() {
            if std::env::var_os(CHILD).is_some() {
                let _ = read_new_password("Password");
            }
        }

        #[test]
        fn a_signal_at_the_prompt_restores_the_terminal() {
            use std::os::unix::process::{CommandExt, ExitStatusExt};
            use std::time::{Duration, Instant};
            for signal in [libc::SIGTERM, libc::SIGHUP] {
                let (_master, terminal) = pseudo_terminal();
                let mut command = std::process::Command::new(std::env::current_exe().unwrap());
                command
                    .args(["--exact", "terminal::hidden::tests::prompt_child"])
                    .env(CHILD, "1")
                    .stdin(terminal.try_clone().unwrap())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                // An ignored signal is inherited, as from nohup, and would
                // never end the child.
                // SAFETY: signal() may be called between fork and exec.
                unsafe {
                    command.pre_exec(|| {
                        libc::signal(libc::SIGTERM, libc::SIG_DFL);
                        libc::signal(libc::SIGHUP, libc::SIG_DFL);
                        Ok(())
                    });
                }
                let mut child = command.spawn().unwrap();
                let deadline = Instant::now() + Duration::from_secs(60);
                let wait_a_little = |child: &mut std::process::Child, what: &str| {
                    if Instant::now() > deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("{what} within a minute");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                };
                while echoes(&terminal) {
                    assert!(child.try_wait().unwrap().is_none(), "never asked");
                    wait_a_little(&mut child, "did not ask");
                }
                assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
                let status = loop {
                    match child.try_wait().unwrap() {
                        Some(status) => break status,
                        None => wait_a_little(&mut child, "did not end"),
                    }
                };
                assert_eq!(status.signal(), Some(signal));
                assert!(echoes(&terminal), "the echo is back on after {signal}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_text_cannot_steer_the_terminal() {
        // Clear the screen, set the clipboard, a C1 introducer, reversed text.
        let hostile = "550 \u{1b}[2J\u{1b}]52;c;eA==\u{7}\u{9b}31m\u{202e}no\u{61c}\r\nüser";
        let shown = printable(hostile);
        assert!(!shown.chars().any(steers_terminal), "{shown:?}");
        assert!(shown.starts_with("550  [2J") && shown.ends_with("no   üser"));

        let json = serde_json::to_string_pretty(&serde_json::json!({ "error": hostile })).unwrap();
        let shown = printable_json(&json);
        assert!(!shown.chars().any(|c| c != '\n' && steers_terminal(c)));
        let back: serde_json::Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(back["error"], hostile);
    }

    #[test]
    fn piped_passwords_are_one_line_of_limited_length() {
        let read = |input: &[u8]| read_line(&mut &input[..], None);
        assert_eq!(read(b"s3cret\r\nmore\n").unwrap().unwrap(), "s3cret");
        assert_eq!(read(b"no end").unwrap().unwrap(), "no end");
        assert_eq!(read(b" \x03 \n").unwrap().unwrap(), " \u{3} ");
        assert_eq!(read(b"").unwrap(), None);
        assert!(read(b"\xff\n").is_err());
        assert!(read(&vec![b'x'; 2 * MAX_SECRET_BYTES]).is_err());
    }
}
