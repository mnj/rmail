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
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `text` on one line, safe to print whoever wrote it. The replies of remote
/// servers and the headers of messages can hold escape sequences that would
/// otherwise rewrite the screen, or the clipboard, of the admin reading them.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if steers_terminal(c) { ' ' } else { c })
        .collect()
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
    read_secret(prompt, true)
}

/// Ask for a password that something else will check, so once is enough.
pub fn read_password(prompt: &str) -> Result<String> {
    read_secret(prompt, false)
}

fn read_secret(prompt: &str, twice: bool) -> Result<String> {
    let stdin = std::io::stdin();
    #[cfg(unix)]
    if stdin.is_terminal() {
        use std::os::fd::AsFd;
        let terminal = std::fs::File::from(stdin.as_fd().try_clone_to_owned()?);
        return hidden::ask(&terminal, &mut std::io::stderr(), prompt, twice);
    }
    let _ = (prompt, twice, stdin.is_terminal());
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
    use std::os::fd::AsRawFd;

    /// Echo turned off, until this is dropped.
    struct EchoOff<'a> {
        terminal: &'a File,
        before: libc::termios,
        cancel: u8,
    }

    impl<'a> EchoOff<'a> {
        fn new(terminal: &'a File) -> Result<Self> {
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
            // SAFETY: as above.
            if unsafe { libc::tcsetattr(terminal.as_raw_fd(), libc::TCSAFLUSH, &settings) } != 0 {
                return Err(std::io::Error::last_os_error()).context("turning off terminal echo");
            }
            Ok(Self {
                terminal,
                before,
                cancel,
            })
        }
    }

    impl Drop for EchoOff<'_> {
        fn drop(&mut self) {
            // SAFETY: as in `new`.
            unsafe {
                libc::tcsetattr(self.terminal.as_raw_fd(), libc::TCSAFLUSH, &self.before);
            }
        }
    }

    pub(super) fn ask(
        terminal: &File,
        prompts: &mut impl Write,
        prompt: &str,
        twice: bool,
    ) -> Result<String> {
        let echo = EchoOff::new(terminal)?;
        let mut input = BufReader::new(terminal);
        let mut line = |prompt: &str| -> Result<String> {
            write!(prompts, "{prompt}: ")?;
            prompts.flush()?;
            match read_line(&mut input, Some(echo.cancel)) {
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
        if twice && !password.is_empty() && line("The same again")? != password {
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

        /// Type each answer when its prompt appears. Returns the result and
        /// everything the terminal showed.
        fn session(answers: &[&'static str], twice: bool) -> (Result<String>, String) {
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
            let (mut master, terminal) =
                unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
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
            let result = ask(&terminal, &mut &terminal, "Password", twice);
            assert!(echoes(&terminal), "the echo is back on");
            drop(terminal);
            (result, typist.join().unwrap())
        }

        #[test]
        fn a_password_is_asked_twice_and_never_shown() {
            let (password, shown) = session(&["s3crét\n", "s3crét\n"], true);
            assert_eq!(password.unwrap(), "s3crét");
            assert!(!shown.contains("s3cr"), "{shown:?}");
            assert_eq!(shown.matches(": ").count(), 2);

            let (password, shown) = session(&["s3cret\n"], false);
            assert_eq!(password.unwrap(), "s3cret");
            assert!(!shown.contains("s3cret"), "{shown:?}");
        }

        #[test]
        fn a_mistyped_or_cancelled_password_is_an_error() {
            let (result, shown) = session(&["s3cret\n", "s3cert\n"], true);
            assert!(result.unwrap_err().to_string().contains("not the same"));
            assert!(!shown.contains("s3c"), "{shown:?}");
            for keys in ["s3cr\u{3}", "\u{3}", "\u{4}"] {
                let (result, shown) = session(&[keys], true);
                assert_eq!(result.unwrap_err().to_string(), "cancelled", "{keys:?}");
                assert!(!shown.contains("s3c"), "{shown:?}");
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
        let hostile = "550 \u{1b}[2J\u{1b}]52;c;eA==\u{7}\u{9b}31m\u{202e}no\r\nüser";
        let shown = printable(hostile);
        assert!(!shown.chars().any(steers_terminal), "{shown:?}");
        assert!(shown.starts_with("550  [2J") && shown.ends_with("no  üser"));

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
