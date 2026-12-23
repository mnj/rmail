//! String arguments and the variable references in them (RFC 5229 section 3).

/// The highest `${n}` a script may use; wildcards past it are not kept.
pub(crate) const MAX_MATCH_VALUES: usize = 99;
const MAX_NAME_BYTES: usize = 128;

/// A string as written in the script, cut at its variable references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub(crate) pieces: Vec<Piece>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Piece {
    Literal(String),
    /// A variable by its lower-cased name.
    Variable(String),
    /// `${n}`, from the last successful `:matches`.
    Match(usize),
}

impl Text {
    pub(crate) fn literal(source: &str) -> Self {
        Self {
            pieces: vec![Piece::Literal(source.to_string())],
        }
    }

    /// Find the variable references in `source`. What only looks like one
    /// stays text; one in a namespace no extension here defines is an error.
    pub(crate) fn with_variables(source: &str) -> Result<Self, String> {
        let mut pieces = Vec::new();
        let mut literal = String::new();
        let mut rest = source;
        while let Some(start) = rest.find("${") {
            literal.push_str(&rest[..start]);
            let name = &rest[start + 2..];
            let end = name
                .bytes()
                .position(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'.'))
                .filter(|end| name.as_bytes()[*end] == b'}');
            let piece = match end {
                Some(end) => reference(&name[..end])?,
                None => None,
            };
            match (piece, end) {
                (Some(piece), Some(end)) => {
                    if !literal.is_empty() {
                        pieces.push(Piece::Literal(std::mem::take(&mut literal)));
                    }
                    pieces.push(piece);
                    rest = &name[end + 1..];
                }
                _ => {
                    literal.push_str("${");
                    rest = name;
                }
            }
        }
        literal.push_str(rest);
        if !literal.is_empty() || pieces.is_empty() {
            pieces.push(Piece::Literal(literal));
        }
        Ok(Self { pieces })
    }

    /// The string when it has no references.
    pub(crate) fn constant(&self) -> Option<&str> {
        match self.pieces.as_slice() {
            [Piece::Literal(text)] => Some(text),
            _ => None,
        }
    }

    /// The string as written, near enough to tell two apart.
    pub(crate) fn source(&self) -> String {
        self.pieces
            .iter()
            .map(|piece| match piece {
                Piece::Literal(text) => text.clone(),
                Piece::Variable(name) => format!("${{{name}}}"),
                Piece::Match(index) => format!("${{{index}}}"),
            })
            .collect()
    }
}

/// The variable `name` (what stands between the braces) refers to, `None`
/// when it is not a well-formed name.
fn reference(name: &str) -> Result<Option<Piece>, String> {
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
        return match name.trim_start_matches('0') {
            "" => Ok(Some(Piece::Match(0))),
            digits => digits
                .parse()
                .ok()
                .filter(|index| *index <= MAX_MATCH_VALUES)
                .map(|index| Some(Piece::Match(index)))
                .ok_or_else(|| format!("${{{name}}} is over the limit of {MAX_MATCH_VALUES}")),
        };
    }
    let Some((namespace, _)) = name.split_once('.') else {
        return Ok(is_variable_name(name).then(|| Piece::Variable(name.to_ascii_lowercase())));
    };
    let well_formed = is_variable_name(namespace)
        && name
            .split('.')
            .all(|part| is_variable_name(part) || is_number(part));
    if well_formed {
        Err(format!("unknown variable namespace \"{namespace}\""))
    } else {
        Ok(None)
    }
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// An identifier (RFC 5228 section 8.1), as `set` needs for its name.
pub(crate) fn is_variable_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
