//! Commands that an administrator copies into a terminal, usually root's.
//!
//! The names in them may have been chosen by somebody else: whoever takes over
//! a service can make a folder with any name. Nobody knows which shell the
//! line ends up in either. So every value goes through [`word`], and where that
//! has no answer there is no command.

use std::path::Path;

use crate::terminal::printable;

/// `value` as one word that sh, bash, zsh and fish all take for the same, or
/// `None` when there is no such way to write it.
///
/// Within single quotes, a backslash is itself in sh and an escape in fish, so
/// `\'` ends the quotes in one and not in the other. A control character may
/// end the line, or press a key. What starts with a dash would be an option to
/// the command, whatever the quotes.
pub fn word(value: &str) -> Option<String> {
    if value.starts_with('-') || value.contains('\\') || printable(value) != value {
        return None;
    }
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"@._-/:+".contains(&b);
    if !value.is_empty() && value.bytes().all(plain) {
        return Some(value.to_string());
    }
    // Outside of quotes, `\'` is a quote to all of them.
    Some(format!("'{}'", value.replace('\'', "'\\''")))
}

/// [`word`] for a path, which may not even be text.
pub fn path(path: &Path) -> Option<String> {
    word(path.to_str()?)
}

/// `form` with the next of `values` in the place of every `{}`.
pub fn command(form: &str, values: &[&str]) -> Option<String> {
    let mut parts = form.split("{}");
    let mut line = parts.next().unwrap_or_default().to_string();
    let mut values = values.iter();
    for part in parts {
        line.push_str(&word(values.next()?)?);
        line.push_str(part);
    }
    Some(line)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::process::Command;

    use super::*;

    /// The shells of this machine that the lines are tried in.
    fn shells() -> Vec<&'static str> {
        let there = ["sh", "bash", "zsh", "fish"]
            .into_iter()
            .filter(|shell| Command::new(shell).args(["-c", ":"]).output().is_ok())
            .collect::<Vec<_>>();
        for shell in ["bash", "zsh", "fish"] {
            if !there.contains(&shell) {
                eprintln!("{shell} is not installed, and was left out");
            }
        }
        there
    }

    #[test]
    fn words_are_quoted_only_where_they_have_to_be() {
        assert_eq!(word("/srv/a-b_c.d").unwrap(), "/srv/a-b_c.d");
        assert_eq!(word("").unwrap(), "''");
        assert_eq!(word("/srv/$(x) 'y").unwrap(), "'/srv/$(x) '\\''y'");
        for refused in [
            "a\\'; touch pwned; echo #",
            "a\\\\",
            "a\nb",
            "a\rb",
            "a\u{1b}[2Jb",
            "a\0b",
            "a\u{9b}b",
            "a\u{202e}b",
            "-R",
        ] {
            assert_eq!(word(refused), None, "{refused:?}");
        }
        assert_eq!(path(Path::new(OsStr::from_bytes(b"/srv/\xff"))), None);
        assert_eq!(
            command("ls -- {} | grep {}", &["/a b", "c"]).unwrap(),
            "ls -- '/a b' | grep c"
        );
        assert_eq!(command("ls -- {} {}", &["/a", "\\"]), None);
        // A value is not looked at for more places.
        assert_eq!(command("x {} {}", &["{}", "b"]).unwrap(), "x '{}' b");
    }

    /// Whatever the name, a shell passes it on as it is, and does nothing else.
    #[test]
    fn no_name_gets_out_of_its_word_in_any_shell() {
        let dir = tempfile::tempdir().unwrap();
        let pieces = [
            "'",
            "\\",
            "\"",
            "$(touch pwned)",
            "`touch pwned`",
            "; touch pwned; ",
            "*",
            "~",
            "-R",
            "\n",
            " ",
            "#",
            "!!",
            "%",
            "{a,b}",
            "$HOME",
            "&",
            "|",
            ">",
            "^",
            "é",
            "?",
            "[a]",
            "=",
            "(touch pwned)",
            "\u{1b}",
            "\u{202e}",
            "\u{2028}",
        ];
        let mut names = Vec::new();
        for a in pieces {
            names.push(a.to_string());
            for b in pieces {
                names.push(format!("{a}{b}"));
                names.push(format!("a{b}{a}{b}"));
            }
        }
        let known = names
            .iter()
            .filter_map(|name| Some((name, word(name)?)))
            .collect::<Vec<_>>();
        assert!(known.len() > 500 && known.len() < names.len() * 3 / 4);
        for name in &names {
            let bad = name.starts_with('-') || name.contains(['\\', '\n', '\u{1b}', '\u{202e}']);
            assert_eq!(word(name).is_none(), bad, "{name:?}");
        }
        for shell in shells() {
            for some in known.chunks(100) {
                let line = some
                    .iter()
                    .map(|(_, word)| format!("printf '%s\\n' {word} && "))
                    .collect::<String>()
                    + "printf 'end\\n'";
                let output = Command::new(shell)
                    .arg("-c")
                    .arg(&line)
                    .current_dir(dir.path())
                    .env("HOME", dir.path())
                    .output()
                    .unwrap();
                let said = String::from_utf8(output.stdout).unwrap();
                let names = some.iter().map(|(name, _)| name.as_str());
                assert_eq!(
                    said.lines().collect::<Vec<_>>(),
                    names.chain(["end"]).collect::<Vec<_>>(),
                    "{shell}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            assert!(!dir.path().join("pwned").exists(), "{shell}");
        }
    }
}
