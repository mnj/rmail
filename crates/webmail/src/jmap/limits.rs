//! What one request may copy and hold in memory: by result references, in its
//! answers, and through long lists of properties, conditions and comparators.
//! The limits are far above what clients need.

use std::cell::Cell;

use serde_json::{Map, Value};

use super::{MAX_SIZE_REQUEST, MethodError, max_size_upload};

/// What the result references of one request may copy. Written out, the same
/// arguments could not be longer.
const MAX_COPIED: usize = MAX_SIZE_REQUEST;
/// The longest path of a result reference.
const MAX_PATH: usize = 4096;
/// A filter of several hundred conditions.
const MAX_FILTER: usize = 64 * 1024;
const MAX_COMPARATORS: usize = 16;
/// Properties of one list. Clients ask for some dozens.
pub(crate) const MAX_PROPERTIES: usize = 256;
/// The longest id in `createdIds`; those of this server are shorter.
pub(crate) const MAX_ID: usize = 1024;

/// Room for a number of bytes, taken before they are copied or kept.
pub(crate) struct Room {
    left: Cell<usize>,
    full: Cell<bool>,
}

impl Room {
    pub fn new(bytes: usize) -> Self {
        Self {
            left: Cell::new(bytes),
            full: Cell::new(false),
        }
    }

    /// For what the result references of a request copy.
    pub fn for_references() -> Self {
        Self::new(MAX_COPIED)
    }

    /// For the answers of a request: the text of the largest message fits,
    /// and as much again.
    pub fn for_answers() -> Self {
        Self::new(max_size_upload().saturating_mul(2))
    }

    /// As much room as is left here, to try something out.
    pub fn rest(&self) -> Self {
        Self::new(self.left.get())
    }

    /// Take `bytes`; `false` when there is not that much left, from then on
    /// for anything.
    pub fn take(&self, bytes: usize) -> bool {
        match self.left.get().checked_sub(bytes) {
            Some(left) if !self.full.get() => {
                self.left.set(left);
                true
            }
            _ => {
                self.full.set(true);
                false
            }
        }
    }

    /// Whether there are `bytes` left, without taking them. If not, it is full.
    pub fn has(&self, bytes: usize) -> bool {
        if self.left.get() < bytes {
            self.full.set(true);
        }
        !self.full.get()
    }

    /// The length is looked at first, as it is known without reading the text.
    fn take_text(&self, text: &str) -> bool {
        self.take(text.len()) && self.take(json_size(text) - text.len())
    }

    /// Take what `value` occupies, its texts as they are written in JSON,
    /// which is never shorter. Looks at no more of it than there is room for.
    pub fn take_value(&self, value: &Value) -> bool {
        self.take(size_of::<Value>())
            && match value {
                Value::String(text) => self.take_text(text),
                Value::Array(items) => items.iter().all(|item| self.take_value(item)),
                Value::Object(map) => map.iter().all(|(key, value)| {
                    self.take(size_of::<String>()) && self.take_text(key) && self.take_value(value)
                }),
                _ => true,
            }
    }

    /// Whether something did not fit.
    pub fn is_full(&self) -> bool {
        self.full.get()
    }
}

/// How long `text` gets between the quotes of a JSON string: some control
/// characters take six bytes.
pub(crate) fn json_size(text: &str) -> usize {
    text.bytes()
        .map(|byte| match byte {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0..0x20 => 6,
            _ => 1,
        })
        .sum()
}

/// The error for a call whose answer, with those before it, takes up more
/// than a request may.
pub(crate) fn answers_too_large() -> MethodError {
    MethodError::with(
        "requestTooLarge",
        "the answers are too large for one request; send several, or ask for less in each",
    )
}

/// What a path leads to, not copied yet.
enum Found<'a> {
    One(&'a Value),
    /// The items of the array that a `*` makes.
    Many(Vec<&'a Value>),
}

fn find<'a>(value: &'a Value, path: &[String], room: &Room) -> Option<Found<'a>> {
    let Some((token, rest)) = path.split_first() else {
        return Some(Found::One(value));
    };
    match value {
        Value::Array(items) if token == "*" => {
            let place = size_of::<&Value>();
            let mut out = Vec::new();
            for item in items {
                if !room.take(place) {
                    return None;
                }
                match find(item, rest, room)? {
                    Found::One(Value::Array(inner)) => {
                        if !room.take(inner.len().saturating_mul(place)) {
                            return None;
                        }
                        out.extend(inner);
                    }
                    Found::One(other) => out.push(other),
                    Found::Many(inner) => out.extend(inner),
                }
            }
            Some(Found::Many(out))
        }
        Value::Array(items) => find(items.get(token.parse::<usize>().ok()?)?, rest, room),
        Value::Object(map) => find(map.get(token)?, rest, room),
        _ => None,
    }
}

/// A copy of what the JSON pointer `path`, with the `*` array wildcard of RFC
/// 8620 section 3.7, leads to in `value`. `None` when it leads to nothing, or
/// when there is no room for the copy, which is then not made.
pub(crate) fn copy_at(value: &Value, path: &str, room: &Room) -> Option<Value> {
    if path.len() > MAX_PATH {
        return None;
    }
    let tokens = match path {
        "" => Vec::new(),
        path => path
            .strip_prefix('/')?
            .split('/')
            .map(|token| token.replace("~1", "/").replace("~0", "~"))
            .collect(),
    };
    match find(value, &tokens, room)? {
        Found::One(value) => room.take_value(value).then(|| value.clone()),
        Found::Many(items) => (room.take(size_of::<Value>())
            && items.iter().all(|item| room.take_value(item)))
        .then(|| Value::Array(items.into_iter().cloned().collect())),
    }
}

/// Refuse a filter or sort that would make a lot of work of each object.
pub(crate) fn check_query(args: &Map<String, Value>) -> Result<(), MethodError> {
    if let Some(filter) = args.get("filter")
        && !Room::new(MAX_FILTER).take_value(filter)
    {
        return Err(MethodError::with(
            "unsupportedFilter",
            "the filter has too many conditions",
        ));
    }
    if let Some(Value::Array(sort)) = args.get("sort")
        && sort.len() > MAX_COMPARATORS
    {
        return Err(MethodError::with(
            "unsupportedSort",
            format!("at most {MAX_COMPARATORS} comparators"),
        ));
    }
    Ok(())
}
