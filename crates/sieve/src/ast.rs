//! Typed representation of a compiled script.

use crate::text::Text;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rel {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Ne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparator {
    AsciiCasemap,
    Octet,
    AsciiNumeric,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    Is,
    Contains,
    Matches,
    Count(Rel),
    Value(Rel),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub kind: MatchKind,
    pub cmp: Comparator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrPart {
    All,
    LocalPart,
    Domain,
    /// The local part up to the separator, and what follows it (RFC 5233).
    User,
    Detail,
}

/// Which of the named header fields a test looks at (RFC 5260 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldIndex {
    All,
    /// Counted from 1, at the top of the message or at its end.
    Nth {
        number: u64,
        from_end: bool,
    },
}

/// `:zone`, `:originalzone` or neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneArg {
    Local,
    Original,
    Offset(Text),
}

/// What tells one message from another in `duplicate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UniqueId {
    /// The content of this header field.
    Header(Text),
    Text(Text),
}

/// What the `body` test looks at (RFC 5173 section 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyPart {
    Raw,
    /// Parts of these types, decoded.
    Content(Vec<Text>),
    /// The text parts, decoded.
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Test {
    True,
    False,
    Not(Box<Test>),
    AllOf(Vec<Test>),
    AnyOf(Vec<Test>),
    Exists(Vec<Text>),
    Header {
        names: Vec<Text>,
        index: FieldIndex,
        keys: Vec<Text>,
        m: Match,
    },
    Address {
        part: AddrPart,
        names: Vec<Text>,
        index: FieldIndex,
        keys: Vec<Text>,
        m: Match,
    },
    Envelope {
        part: AddrPart,
        names: Vec<Text>,
        keys: Vec<Text>,
        m: Match,
    },
    /// `date`, or `currentdate` when there is no header.
    Date {
        header: Option<(Text, FieldIndex)>,
        zone: ZoneArg,
        part: Text,
        keys: Vec<Text>,
        m: Match,
    },
    Size {
        over: bool,
        limit: u64,
    },
    Body {
        what: BodyPart,
        keys: Vec<Text>,
        m: Match,
    },
    /// `duplicate` (RFC 7352).
    Duplicate {
        handle: Option<Text>,
        id: UniqueId,
        seconds: u32,
        last: bool,
    },
    /// Every one of these mailboxes exists (RFC 5490 section 3.1).
    MailboxExists(Vec<Text>),
    /// `specialuse_exists` (RFC 8579 section 3), of one mailbox or of any.
    SpecialUseExists {
        mailbox: Option<Text>,
        attributes: Vec<Text>,
    },
    /// `string` (RFC 5229 section 5).
    String {
        source: Vec<Text>,
        keys: Vec<Text>,
        m: Match,
    },
    HasFlag {
        /// Variables to look in; empty for the current flags.
        variables: Vec<String>,
        keys: Vec<Text>,
        m: Match,
    },
}

/// A `vacation` action, ready to be carried out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vacation {
    pub reason: String,
    pub subject: Option<String>,
    pub from: Option<String>,
    pub days: u32,
    pub addresses: Vec<String>,
    pub mime: bool,
    pub handle: Option<String>,
}

/// A `vacation` command as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VacationCmd {
    pub reason: Text,
    pub subject: Option<Text>,
    pub from: Option<Text>,
    pub days: u32,
    pub addresses: Vec<Text>,
    pub mime: bool,
    pub handle: Option<Text>,
}

/// What `set` does to a value before storing it (RFC 5229 section 4.1), in
/// the order they apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Modifier {
    Lower,
    Upper,
    LowerFirst,
    UpperFirst,
    QuoteWildcard,
    Length,
}

impl Modifier {
    /// Modifiers of one group exclude each other.
    pub fn group(self) -> u8 {
        match self {
            Self::Lower | Self::Upper => 40,
            Self::LowerFirst | Self::UpperFirst => 30,
            Self::QuoteWildcard => 20,
            Self::Length => 10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagChange {
    Set,
    Add,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    /// `if` and its `elsif`s in order, then `else`. A list, not one nested
    /// in the next: a script can have tens of thousands of them.
    If {
        branches: Vec<(Test, Vec<Cmd>)>,
        otherwise: Vec<Cmd>,
    },
    Keep {
        flags: Option<Vec<Text>>,
    },
    Discard,
    Stop,
    FileInto {
        folder: Text,
        /// Where to file instead when a mailbox has this attribute.
        special_use: Option<Text>,
        copy: bool,
        flags: Option<Vec<Text>>,
    },
    Redirect {
        address: Text,
        copy: bool,
    },
    /// `reject`, or `ereject` when `extended`.
    Reject {
        reason: Text,
        extended: bool,
    },
    Set {
        name: String,
        value: Text,
        modifiers: Vec<Modifier>,
    },
    Flags {
        change: FlagChange,
        /// The variable changed; the current flags when there is none.
        variable: Option<String>,
        flags: Vec<Text>,
    },
    Vacation(VacationCmd),
}
