use std::collections::{HashMap, HashSet};

use rmail_common::mime_section::{header_text, header_value};
use rmail_common::subject::base_subject;

use crate::sort::{normalized_string, sent_date};

/// References used per message, counted from the nearest ancestor back.
const MAX_REFERENCES: usize = 200;

/// Ancestors a message is given. Checking for loops walks them all, so an
/// endless chain is continued as a thread of its own.
const MAX_ANCESTORS: usize = 1_000;

#[derive(Debug, Clone)]
pub(crate) struct ThreadMessage {
    pub(crate) seq: u64,
    pub(crate) uid: u64,
    date: i64,
    subject: String,
    reply_or_forward: bool,
    message_id: Option<String>,
    references: Vec<String>,
}

impl ThreadMessage {
    pub(crate) fn from_message(seq: u64, uid: u64, internal_date: i64, data: &[u8]) -> Self {
        let raw_subject = header_text(data, "Subject").unwrap_or_default();
        let lowered = raw_subject.trim_start().to_ascii_lowercase();
        let reply_or_forward = ["re:", "fw:", "fwd:"]
            .iter()
            .any(|prefix| lowered.starts_with(prefix));
        let subject = normalized_string(base_subject(&raw_subject));
        let date = sent_date(data).unwrap_or(internal_date);
        let ids = |name| {
            header_value(data, name)
                .map(|value| extract_message_ids(&value))
                .unwrap_or_default()
        };
        let message_id = ids("Message-ID").into_iter().next();
        let mut references = ids("References");
        if references.is_empty() {
            references = ids("In-Reply-To");
        }
        references.drain(..references.len().saturating_sub(MAX_REFERENCES));
        Self {
            seq,
            uid,
            date,
            subject,
            reply_or_forward,
            message_id,
            references,
        }
    }
}

#[derive(Debug, Clone)]
struct Node {
    value: Option<(u64, u64)>,
    date: i64,
    subject: String,
    reply_or_forward: bool,
    parent: Option<usize>,
    children: Vec<usize>,
}

impl Node {
    fn dummy() -> Self {
        Self {
            value: None,
            date: 0,
            subject: String::new(),
            reply_or_forward: false,
            parent: None,
            children: Vec::new(),
        }
    }
}

pub(crate) fn ordered_subject(messages: &[ThreadMessage], uid_mode: bool) -> String {
    let mut sorted = messages.to_vec();
    sorted.sort_by(|left, right| {
        left.subject
            .cmp(&right.subject)
            .then(left.date.cmp(&right.date))
            .then(left.uid.cmp(&right.uid))
    });
    let mut groups: Vec<Vec<&ThreadMessage>> = Vec::new();
    for message in &sorted {
        if groups
            .last()
            .and_then(|group| group.first())
            .is_none_or(|first| first.subject != message.subject)
        {
            groups.push(Vec::new());
        }
        groups.last_mut().expect("group exists").push(message);
    }
    groups.sort_by(|left, right| {
        left[0]
            .date
            .cmp(&right[0].date)
            .then(left[0].uid.cmp(&right[0].uid))
    });
    let mut response = String::new();
    for group in groups {
        let ids = group
            .iter()
            .map(|message| if uid_mode { message.uid } else { message.seq })
            .collect::<Vec<_>>();
        match ids.as_slice() {
            [only] => response.push_str(&format!("({})", only)),
            [first, second] => response.push_str(&format!("({} {})", first, second)),
            [first, rest @ ..] => {
                response.push_str(&format!("({} ", first));
                for id in rest {
                    response.push_str(&format!("({})", id));
                }
                response.push(')');
            }
            [] => {}
        }
    }
    response
}

pub(crate) fn references(messages: &[ThreadMessage], uid_mode: bool) -> String {
    references_with_subject_merging(messages, uid_mode, true)
}

pub(crate) fn refs(messages: &[ThreadMessage], uid_mode: bool) -> String {
    references_with_subject_merging(messages, uid_mode, false)
}

fn references_with_subject_merging(
    messages: &[ThreadMessage],
    uid_mode: bool,
    merge_subjects: bool,
) -> String {
    let mut nodes = Vec::<Node>::new();
    let mut by_id = HashMap::<String, usize>::new();
    let mut used_message_ids = HashSet::new();

    for message in messages {
        let mut chain = Vec::new();
        for reference in &message.references {
            let index = *by_id.entry(reference.clone()).or_insert_with(|| {
                nodes.push(Node::dummy());
                nodes.len() - 1
            });
            if chain.last().copied() != Some(index) {
                chain.push(index);
            }
        }
        for pair in chain.windows(2) {
            link(&mut nodes, pair[0], pair[1]);
        }

        let index = if let Some(message_id) = message
            .message_id
            .as_ref()
            .filter(|message_id| used_message_ids.insert((*message_id).clone()))
        {
            *by_id.entry(message_id.clone()).or_insert_with(|| {
                nodes.push(Node::dummy());
                nodes.len() - 1
            })
        } else {
            nodes.push(Node::dummy());
            nodes.len() - 1
        };
        nodes[index].value = Some((message.seq, message.uid));
        nodes[index].date = message.date;
        nodes[index].subject = message.subject.clone();
        nodes[index].reply_or_forward = message.reply_or_forward;
        if let Some(parent) = chain.last().copied() {
            link(&mut nodes, parent, index);
        }
    }

    if merge_subjects {
        merge_roots_by_subject(&mut nodes);
    }
    let mut roots = (0..nodes.len())
        .filter(|index| nodes[*index].parent.is_none())
        .collect::<Vec<_>>();
    prune_nodes(&mut nodes, &mut roots);
    sort_tree(&mut nodes, &mut roots);
    render(&nodes, &roots, uid_mode)
}

/// Every node below `roots`, parents before their children. Threads can be
/// as deep as there are messages, so nothing here recurses over them.
fn parents_first(nodes: &[Node], roots: &[usize]) -> Vec<usize> {
    let mut order = roots.to_vec();
    let mut next = 0;
    while next < order.len() {
        order.extend_from_slice(&nodes[order[next]].children);
        next += 1;
    }
    order
}

fn link(nodes: &mut [Node], parent: usize, child: usize) {
    if nodes[child].parent.is_some() || !may_adopt(nodes, parent, child) {
        return;
    }
    nodes[child].parent = Some(parent);
    nodes[parent].children.push(child);
}

/// Whether `child` is neither `parent` nor one of its ancestors, of which
/// there must be fewer than [`MAX_ANCESTORS`].
fn may_adopt(nodes: &[Node], parent: usize, child: usize) -> bool {
    let mut node = parent;
    for _ in 0..MAX_ANCESTORS {
        if node == child {
            return false;
        }
        match nodes[node].parent {
            Some(next) => node = next,
            None => return true,
        }
    }
    false
}

fn merge_roots_by_subject(nodes: &mut [Node]) {
    let roots = (0..nodes.len())
        .filter(|index| nodes[*index].parent.is_none())
        .collect::<Vec<_>>();
    // Merging only touches roots already seen, so this stays valid.
    let representatives = representatives(nodes, &roots);
    let mut subjects = HashMap::<String, usize>::new();
    for root in roots {
        let Some(representative) = representatives[root] else {
            continue;
        };
        let subject = nodes[representative].subject.clone();
        let reply_or_forward = nodes[representative].reply_or_forward;
        if let Some(existing) = subjects.get(&subject).copied() {
            if nodes[existing].value.is_none() && nodes[root].value.is_none() {
                let children = std::mem::take(&mut nodes[root].children);
                for child in children {
                    nodes[child].parent = None;
                    link(nodes, existing, child);
                }
            } else if nodes[root].value.is_none()
                || (nodes[existing].reply_or_forward && !reply_or_forward)
            {
                link(nodes, root, existing);
                subjects.insert(subject, root);
            } else {
                link(nodes, existing, root);
            }
        } else {
            subjects.insert(subject, root);
        }
    }
}

/// For each node the one whose subject stands for its thread: itself, or
/// below a missing message the earliest child that has one.
fn representatives(nodes: &[Node], roots: &[usize]) -> Vec<Option<usize>> {
    let keys = sort_keys(nodes, roots);
    let mut found = vec![None; nodes.len()];
    for index in parents_first(nodes, roots).into_iter().rev() {
        let node = &nodes[index];
        found[index] = if node.value.is_some() {
            (!node.subject.is_empty()).then_some(index)
        } else {
            node.children
                .iter()
                .filter(|child| found[**child].is_some())
                .min_by_key(|child| keys[**child])
                .and_then(|child| found[*child])
        };
    }
    found
}

/// Drop missing messages, unless they hold several replies together.
fn prune_nodes(nodes: &mut [Node], roots: &mut Vec<usize>) {
    for index in parents_first(nodes, roots).into_iter().rev() {
        let children = std::mem::take(&mut nodes[index].children);
        nodes[index].children = pruned(nodes, children);
    }
    *roots = pruned(nodes, std::mem::take(roots));
}

/// `indices` without missing messages; their own children are pruned.
fn pruned(nodes: &[Node], indices: Vec<usize>) -> Vec<usize> {
    indices
        .into_iter()
        .filter_map(|index| {
            let node = &nodes[index];
            match node.children.as_slice() {
                [] if node.value.is_none() => None,
                [only] if node.value.is_none() => Some(*only),
                _ => Some(index),
            }
        })
        .collect()
}

fn sort_tree(nodes: &mut [Node], roots: &mut [usize]) {
    let keys = sort_keys(nodes, roots);
    roots.sort_by_key(|index| keys[*index]);
    for node in nodes {
        node.children.sort_by_key(|index| keys[*index]);
    }
}

/// The date and UID each node sorts by; a missing message takes those of its
/// earliest child.
fn sort_keys(nodes: &[Node], roots: &[usize]) -> Vec<(i64, u64)> {
    let mut keys = vec![(0, 0); nodes.len()];
    for index in parents_first(nodes, roots).into_iter().rev() {
        let node = &nodes[index];
        keys[index] = match node.value {
            Some((_, uid)) => (node.date, uid),
            None => node
                .children
                .iter()
                .map(|child| keys[*child])
                .min()
                .unwrap_or((0, 0)),
        };
    }
    keys
}

fn render(nodes: &[Node], roots: &[usize], uid_mode: bool) -> String {
    enum Step {
        /// A node in parentheses of its own.
        Branch(usize),
        /// What follows a message: its only reply, or a branch for each.
        Replies(usize),
        Close,
    }

    let id = |index: usize| {
        nodes[index]
            .value
            .map(|(seq, uid)| if uid_mode { uid } else { seq })
    };
    let mut output = String::new();
    let mut steps = roots
        .iter()
        .rev()
        .map(|root| Step::Branch(*root))
        .collect::<Vec<_>>();
    while let Some(step) = steps.pop() {
        let index = match step {
            Step::Close => {
                output.push(')');
                continue;
            }
            Step::Branch(index) => {
                output.push('(');
                steps.push(Step::Close);
                index
            }
            Step::Replies(index) => match nodes[index].children.as_slice() {
                [only] => *only,
                children => {
                    steps.extend(children.iter().rev().map(|child| Step::Branch(*child)));
                    continue;
                }
            },
        };
        if let Some(id) = id(index) {
            output.push_str(&id.to_string());
            if !nodes[index].children.is_empty() {
                output.push(' ');
            }
        }
        steps.push(Step::Replies(index));
    }
    output
}

fn extract_message_ids(value: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find('<') {
        let tail = &rest[start + 1..];
        let Some(end) = tail.find('>') else {
            break;
        };
        let id = tail[..end].trim();
        if !id.is_empty() && !id.bytes().any(|byte| byte.is_ascii_whitespace()) {
            ids.push(id.to_string());
        }
        rest = &tail[end + 1..];
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(seq: u64, raw: &[u8]) -> ThreadMessage {
        ThreadMessage::from_message(seq, seq, seq as i64, raw)
    }

    #[test]
    fn references_builds_nested_tree_and_prunes_missing_ancestors() {
        let messages = vec![
            message(1, b"Message-ID: <root@x>\r\nSubject: Topic\r\n\r\n"),
            message(2, b"Message-ID: <child@x>\r\nReferences: <root@x>\r\nSubject: Re: Topic\r\n\r\n"),
            message(3, b"Message-ID: <leaf@x>\r\nReferences: <missing@x> <child@x>\r\nSubject: Re: Topic\r\n\r\n"),
        ];
        assert_eq!(references(&messages, false), "(1 2 3)");
    }

    #[test]
    fn orderedsubject_groups_siblings_in_date_order() {
        let messages = vec![
            message(
                2,
                b"Date: Tue, 2 Jan 2024 00:00:00 +0000\r\nSubject: Re: Topic\r\n\r\n",
            ),
            message(
                1,
                b"Date: Mon, 1 Jan 2024 00:00:00 +0000\r\nSubject: Topic\r\n\r\n",
            ),
            message(
                3,
                b"Date: Wed, 3 Jan 2024 00:00:00 +0000\r\nSubject: Other\r\n\r\n",
            ),
        ];
        assert_eq!(ordered_subject(&messages, false), "(1 2)(3)");
    }

    #[test]
    fn refs_preserves_same_subject_roots_that_references_merges() {
        let messages = vec![
            message(1, b"Message-ID: <first@x>\r\nSubject: Topic\r\n\r\n"),
            message(2, b"Message-ID: <second@x>\r\nSubject: Re: Topic\r\n\r\n"),
        ];
        assert_eq!(references(&messages, false), "(1 2)");
        assert_eq!(refs(&messages, false), "(1)(2)");
    }

    #[test]
    fn a_missing_message_keeps_its_replies_together() {
        let messages = vec![
            message(
                1,
                b"Message-ID: <a@x>\r\nReferences: <gone@x>\r\nSubject: A\r\n\r\n",
            ),
            message(
                2,
                b"Message-ID: <b@x>\r\nReferences: <gone@x>\r\nSubject: B\r\n\r\n",
            ),
            message(
                3,
                b"Message-ID: <c@x>\r\nReferences: <gone@x> <b@x>\r\nSubject: B\r\n\r\n",
            ),
            message(
                4,
                b"Message-ID: <d@x>\r\nReferences: <gone@x> <b@x>\r\nSubject: B\r\n\r\n",
            ),
            message(
                5,
                b"Message-ID: <e@x>\r\nReferences:\r\n <gone@x>\r\n <d@x>\r\nSubject: B\r\n\r\n",
            ),
        ];
        assert_eq!(references(&messages, false), "((1)(2 (3)(4 5)))");
    }

    #[test]
    fn long_chains_are_threaded_without_recursion() {
        // In either order, and with a header listing far more ancestors than
        // are kept, on the stack a server task has.
        let count = 20_000u64;
        let reply = |seq: u64| {
            let raw = format!(
                "Message-ID: <{seq}@x>\r\nReferences: <{}@x>\r\nSubject: s\r\n\r\n",
                seq - 1
            );
            message(seq, raw.as_bytes())
        };
        let forward = (1..=count).map(reply).collect::<Vec<_>>();
        let backward = (1..=count).rev().map(reply).collect::<Vec<_>>();
        let ancestors = (0..100_000)
            .map(|id| format!("<{id}@y>"))
            .collect::<String>();
        let long = format!("Message-ID: <z@x>\r\nReferences: {ancestors}\r\n\r\n");
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let expected = (1..=count).map(|id| id.to_string()).collect::<Vec<_>>();
                assert_eq!(refs(&backward, false), format!("({})", expected.join(" ")));
                let split = refs(&forward, false);
                assert_eq!(
                    split.replace(")(", " "),
                    format!("({})", expected.join(" "))
                );
                references(&forward, true);
                assert_eq!(references(&[message(1, long.as_bytes())], false), "(1)");
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
