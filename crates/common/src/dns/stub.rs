//! A DNS server for tests, with answers made up by them.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Record types.
pub mod kind {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
}

/// What a [`Stub`] answers. Records belong to the name asked for unless they
/// name another one.
#[derive(Clone, Default)]
pub struct Reply {
    pub code: u8,
    /// Over UDP only: nothing but the hint to ask again over TCP.
    pub truncated: bool,
    /// Owner (empty for the name asked for), type, TTL and data.
    pub answers: Vec<(String, u16, u32, Vec<u8>)>,
    /// How long the absence of records may be kept, as an SOA record says.
    pub negative_ttl: Option<u32>,
    /// How late it is.
    pub after: Duration,
}

impl Reply {
    pub const SERVFAIL: u8 = 2;
    pub const NXDOMAIN: u8 = 3;
    pub const REFUSED: u8 = 5;

    /// Records of the type and name asked for.
    pub fn records(record_type: u16, data: impl IntoIterator<Item = Vec<u8>>) -> Self {
        let answers = data
            .into_iter()
            .map(|data| (String::new(), record_type, 60, data))
            .collect();
        Self {
            answers,
            ..Self::default()
        }
    }

    pub fn code(code: u8) -> Self {
        Self {
            code,
            ..Self::default()
        }
    }

    /// A name as it is in a packet.
    pub fn name(name: &str) -> Vec<u8> {
        let mut data = Vec::new();
        for label in name.split('.').filter(|label| !label.is_empty()) {
            data.push(label.len() as u8);
            data.extend_from_slice(label.as_bytes());
        }
        data.push(0);
        data
    }

    pub fn mx(preference: u16, host: &str) -> Vec<u8> {
        [&preference.to_be_bytes()[..], &Self::name(host)].concat()
    }

    pub fn txt(parts: &[&str]) -> Vec<u8> {
        parts
            .iter()
            .flat_map(|part| [&[part.len() as u8], part.as_bytes()].concat())
            .collect()
    }

    pub fn soa(negative_ttl: u32) -> Vec<u8> {
        let mut data = [Self::name("ns.test"), Self::name("admin.test")].concat();
        for number in [1, 3600, 600, 86400, negative_ttl] {
            data.extend_from_slice(&number.to_be_bytes());
        }
        data
    }

    fn packet(&self, query: &[u8], udp: bool) -> Vec<u8> {
        let end = question_end(query);
        let cut = udp && self.truncated;
        let answers = if cut { &[][..] } else { &self.answers[..] };
        let flags = [0x81 | if cut { 2 } else { 0 }, 0x80 | self.code];
        let mut packet = [&query[..2], &flags, &[0, 1]].concat();
        packet.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[0, u8::from(self.negative_ttl.is_some()), 0, 0]);
        packet.extend_from_slice(&query[12..end]);
        let mut record = |owner: &str, record_type: u16, ttl: u32, data: &[u8]| {
            match owner {
                "" => packet.extend_from_slice(&[0xc0, 12]),
                owner => packet.extend(Self::name(owner)),
            }
            packet.extend_from_slice(&record_type.to_be_bytes());
            packet.extend_from_slice(&[0, 1]);
            packet.extend_from_slice(&ttl.to_be_bytes());
            packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
            packet.extend_from_slice(data);
        };
        for (owner, record_type, ttl, data) in answers {
            record(owner, *record_type, *ttl, data);
        }
        if let Some(ttl) = self.negative_ttl {
            // The zone it belongs to is the top-level domain of every test.
            record("test", kind::SOA, ttl, &Self::soa(ttl));
        }
        packet
    }
}

/// Where the question in a DNS query ends.
fn question_end(query: &[u8]) -> usize {
    let mut at = 12;
    while query[at] != 0 {
        at += 1 + usize::from(query[at]);
    }
    at + 5
}

/// A question a [`Stub`] got: the name in lower case with its final dot, the
/// record type, and whether it came over UDP.
pub type Question = (String, u16, bool);

/// A DNS server on loopback, over UDP and TCP. `None` stays silent.
pub struct Stub {
    pub address: SocketAddr,
    asked: Arc<Mutex<Vec<Question>>>,
}

impl Stub {
    pub async fn start(
        answer: impl Fn(&str, u16) -> Option<Reply> + Send + Sync + 'static,
    ) -> Self {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (tcp, udp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            // The port may be in use for UDP.
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                break (tcp, udp);
            }
        };
        let address = tcp.local_addr().unwrap();
        let reply = {
            let asked = asked.clone();
            Arc::new(move |query: &[u8], udp: bool| {
                let end = question_end(query);
                let mut name = String::new();
                let mut at = 12;
                while query[at] != 0 {
                    let label = at + 1..at + 1 + usize::from(query[at]);
                    at = label.end;
                    name.push_str(std::str::from_utf8(&query[label]).unwrap());
                    name.push('.');
                }
                name.make_ascii_lowercase();
                let record_type = u16::from_be_bytes([query[end - 4], query[end - 3]]);
                asked.lock().unwrap().push((name.clone(), record_type, udp));
                let answer = answer(&name, record_type)?;
                Some((answer.packet(query, udp), answer.after))
            })
        };
        let over_tcp = reply.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let reply = over_tcp.clone();
                tokio::spawn(async move {
                    while let Ok(length) = stream.read_u16().await {
                        let mut query = vec![0; usize::from(length)];
                        stream.read_exact(&mut query).await.unwrap();
                        if let Some((packet, after)) = reply(&query, false) {
                            tokio::time::sleep(after).await;
                            let framed = [&(packet.len() as u16).to_be_bytes()[..], &packet];
                            let _ = stream.write_all(&framed.concat()).await;
                        }
                    }
                });
            }
        });
        tokio::spawn(async move {
            let udp = Arc::new(udp);
            let mut query = [0u8; 1500];
            while let Ok((length, peer)) = udp.recv_from(&mut query).await {
                if let Some((packet, after)) = reply(&query[..length], true) {
                    let udp = udp.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(after).await;
                        let _ = udp.send_to(&packet, peer).await;
                    });
                }
            }
        });
        Self { address, asked }
    }

    /// For the configuration of a resolver.
    pub fn server(&self) -> mail_auth::hickory_resolver::config::NameServerConfig {
        super::server(self.address.ip(), self.address.port())
    }

    /// The questions so far.
    pub fn asked(&self) -> Vec<Question> {
        self.asked.lock().unwrap().clone()
    }
}
