//! DNS over HTTPS, used when a proxy is set. Ordinary DNS uses UDP, which would
//! bypass the proxy and reveal the domains being looked up.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;

use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, Record, RecordType};
use tokio::sync::oneshot;

use crate::https::Connection;
use crate::proxy::Route;

pub const PROVIDER: &str = "Cloudflare";
const HOST: &str = "cloudflare-dns.com";
const PATH: &str = "/dns-query";
const WORKERS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    NoSuchDomain,
    Failed(String),
}

type Answer = Result<Vec<Record>, DnsError>;
type Job = (Name, RecordType, oneshot::Sender<Answer>);

/// A few threads that each keep one connection open, because connecting
/// through a proxy for every single query would be slow. They stop when the
/// last clone of the client is dropped.
#[derive(Clone)]
pub struct Client(Sender<Job>);

impl Client {
    pub fn new(route: &Route) -> Self {
        let (sender, receiver) = channel::<Job>();
        let receiver = Arc::new(Mutex::new(receiver));
        for _ in 0..WORKERS {
            let (receiver, route) = (receiver.clone(), route.clone());
            thread::spawn(move || work(&receiver, &route));
        }
        Self(sender)
    }

    pub async fn lookup(&self, name: Name, kind: RecordType) -> Answer {
        let stopped = || DnsError::Failed("the DNS worker stopped".into());
        let (reply, answer) = oneshot::channel();
        self.0.send((name, kind, reply)).map_err(|_| stopped())?;
        answer.await.map_err(|_| stopped())?
    }
}

fn work(jobs: &Mutex<Receiver<Job>>, route: &Route) {
    let mut connection = None;
    loop {
        // The lock is only held while waiting for a job, not while doing it.
        let job = jobs.lock().unwrap_or_else(|e| e.into_inner()).recv();
        let Ok((name, kind, reply)) = job else { return };
        let _ = reply.send(ask(&mut connection, route, name, kind));
    }
}

fn ask(
    connection: &mut Option<Connection>,
    route: &Route,
    name: Name,
    kind: RecordType,
) -> Answer {
    let failed = |e: String| DnsError::Failed(e);
    let mut message = Message::query();
    // The standard asks for zero, so that identical queries can be cached.
    message.metadata.id = 0;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, kind));
    let body = message.to_vec().map_err(|e| failed(e.to_string()))?;

    // The server may have closed a connection that sat idle, so retry once.
    let reused = connection.take().and_then(|mut open| {
        let response = open.post(PATH, "application/dns-message", &body).ok()?;
        Some((open, response))
    });
    let (open, response) = match reused {
        Some(done) => done,
        None => {
            let mut open = Connection::open(route, HOST, 443).map_err(failed)?;
            let response = open.post(PATH, "application/dns-message", &body).map_err(failed)?;
            (open, response)
        }
    };
    if response.status != 200 {
        return Err(failed(format!("{HOST} answered with error {}", response.status)));
    }
    if !response.closes {
        *connection = Some(open);
    }
    read_answer(&response.body)
}

fn read_answer(body: &[u8]) -> Answer {
    let message = Message::from_vec(body)
        .map_err(|e| DnsError::Failed(format!("unreadable DNS answer: {e}")))?;
    match message.metadata.response_code {
        ResponseCode::NoError => Ok(message.answers),
        ResponseCode::NXDomain => Err(DnsError::NoSuchDomain),
        code => Err(DnsError::Failed(format!("the DNS server answered: {code}"))),
    }
}
