//! Lab 023: rustls as a TLS 1.3 stack, and the reuse oracle.
//!
//!   lab server --port P [--groups g1,g2] [--oracle GROUP --rule RULE [--forms]] [--log FILE] [--max N]
//!   lab client --port P [--count N --gap-ms D --bind IP | --schedule FILE]
//!              [--groups g1,g2] [--oracle GROUP --rule RULE [--forms]] [--resume] [--log FILE]
//!
//! Without --oracle the endpoint is plain rustls with its default provider
//! (aws-lc-rs), as an application would use it. With --oracle, the provider
//! keeps a single key-exchange group, x25519 or x25519mlkem768, whose X25519
//! key follows RULE:
//!   fresh            a new key for every handshake (the control)
//!   count:K[:P]      a new key every K handshakes, P handshakes into the first window;
//!                    K = 0 never changes the key (one key for the whole process)
//!   epoch:T[:O]      a new key at every multiple of T ms since start, shifted by O ms
//!   ttl:T            a key lives T ms from its first use; the next handshake after
//!                    that makes a new one
//! In x25519mlkem768 a client reuses its whole share (ML-KEM-768 encapsulation key
//! and X25519 key) in the same windows; a server reuses its X25519 key and makes a
//! new ML-KEM ciphertext every time, as encapsulation must. Every handshake logs
//! which key it used ("gen", counted from 0), so the lab knows the truth.
//!
//! --forms writes the X25519 public key of handshake number c in form (5c mod 16)
//! of 16: the point plus the point of small order number (form mod 8) of
//! curve25519-dalek's EIGHT_TORSION, with the top bit of the last byte set for
//! forms 8 to 15. Every form gives every peer the same shared secret (RFC 7748,
//! sections 5 and 7), so the key is the same and the bytes are not. Form 0 is the
//! key as X25519 writes it. A control for the detector, after the review of lab
//! 024 found that comparing bytes misses a key rewritten this way.

use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use rand_core::OsRng;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, Error, NamedGroup, RootCertStore, ServerConfig, ServerConnection};
use serde_json::{json, Value};
use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::EdwardsPoint;
use x25519_dalek::{PublicKey, StaticSecret};

const X25519MLKEM768: u16 = 0x11ec; // RFC 10024, 7.1
const MLKEM768_EK: usize = 1184; // RFC 10024, 4.1
const MLKEM768_CT: usize = 1088; // RFC 10024, 4.2

fn now_unix() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Clone, Copy, Debug)]
enum Rule {
    Fresh,
    Count { k: u64, phase: u64 },
    Epoch { t_ms: u64, offset_ms: u64 },
    Ttl { t_ms: u64 },
}

fn parse_rule(s: &str) -> Rule {
    let p: Vec<&str> = s.split(':').collect();
    let n = |i: usize| p.get(i).map(|v| v.parse::<u64>().expect("number in rule")).unwrap_or(0);
    match p[0] {
        "fresh" => Rule::Fresh,
        "count" => Rule::Count { k: n(1), phase: n(2) },
        "epoch" => Rule::Epoch { t_ms: n(1), offset_ms: n(2) },
        "ttl" => Rule::Ttl { t_ms: n(1) },
        _ => panic!("unknown rule {s}"),
    }
}

struct Keys {
    gen: u64,
    rule_window: u64,
    created: Instant,
    x: StaticSecret,
    x_pub: [u8; 32],
    dk: Option<Arc<DecapsulationKey>>,
    ek: Vec<u8>,
}

struct State {
    t0: Instant,
    calls: u64,
    gens: u64,
    keys: Option<Keys>,
    last: Vec<Value>,
}

struct Oracle {
    rule: Rule,
    hybrid: bool,
    forms: bool,
    client: bool,
    state: Mutex<State>,
}

impl fmt::Debug for Oracle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oracle({:?}, hybrid={})", self.rule, self.hybrid)
    }
}

impl Oracle {
    /// The keys for one handshake, by the rule; records which ones were used.
    fn keys(&self) -> (StaticSecret, [u8; 32], Option<Arc<DecapsulationKey>>, Vec<u8>) {
        let mut st = self.state.lock().unwrap();
        let now = Instant::now();
        let call = st.calls;
        st.calls += 1;
        // Which window the rule puts this handshake in; None = always a new key.
        let want: Option<u64> = match self.rule {
            Rule::Fresh => None,
            Rule::Count { k: 0, .. } => Some(0),
            Rule::Count { k, phase } => Some((call + phase) / k),
            Rule::Epoch { t_ms, offset_ms } => Some(((now - st.t0).as_millis() as u64 + offset_ms) / t_ms),
            Rule::Ttl { t_ms } => match &st.keys {
                Some(k) if (now - k.created).as_millis() < t_ms as u128 => Some(k.rule_window),
                _ => None,
            },
        };
        let reuse = matches!((want, &st.keys), (Some(w), Some(k)) if k.rule_window == w);
        if !reuse {
            let gen = st.gens;
            st.gens += 1;
            let x = StaticSecret::random_from_rng(OsRng);
            let x_pub = PublicKey::from(&x).to_bytes();
            let (dk, ek) = if self.hybrid && self.client {
                let dk = DecapsulationKey::generate(&ML_KEM_768).expect("ML-KEM keygen");
                let ek = dk.encapsulation_key().unwrap().key_bytes().unwrap().as_ref().to_vec();
                (Some(Arc::new(dk)), ek)
            } else {
                (None, Vec::new())
            };
            st.keys = Some(Keys { gen, rule_window: want.unwrap_or(gen), created: now, x, x_pub, dk, ek });
        }
        let k = st.keys.as_ref().unwrap();
        let mut rec = json!({
            "call": call, "gen": k.gen, "t": now_unix(),
            "x25519": hex(&k.x_pub[..8]),
            "ek": if k.ek.is_empty() { Value::Null } else { Value::String(hex(&k.ek[..8])) },
        });
        let mut sent = k.x_pub;
        if self.forms {
            let form = (5 * call) % 16;
            sent = written(&k.x, form);
            if form == 0 {
                assert_eq!(sent, k.x_pub, "form 0 is the key as X25519 writes it");
            }
            rec["form"] = json!(form);
            rec["x25519_sent"] = json!(hex(&sent[..8]));
        }
        let out = (k.x.clone(), sent, k.dk.clone(), k.ek.clone());
        st.last.push(rec);
        out
    }

    fn take_last(&self) -> Vec<Value> {
        std::mem::take(&mut self.state.lock().unwrap().last)
    }
}

/// The X25519 public key of x in one of 16 forms (see --forms above).
fn written(x: &StaticSecret, form: u64) -> [u8; 32] {
    let point = EdwardsPoint::mul_base_clamped(x.to_bytes()) + EIGHT_TORSION[(form % 8) as usize];
    let mut b = point.to_montgomery().to_bytes();
    if form >= 8 {
        b[31] |= 0x80;
    }
    b
}

fn dh(x: &StaticSecret, peer: &[u8]) -> Result<[u8; 32], Error> {
    let p: [u8; 32] = peer.try_into().map_err(|_| Error::General("bad X25519 share length".into()))?;
    let s = x.diffie_hellman(&PublicKey::from(p));
    if !s.was_contributory() {
        return Err(Error::General("all-zero X25519 secret".into()));
    }
    Ok(*s.as_bytes())
}

struct Active {
    group: NamedGroup,
    x: StaticSecret,
    dk: Option<Arc<DecapsulationKey>>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        match &self.dk {
            None => Ok(SharedSecret::from(&dh(&self.x, peer)?[..])),
            Some(dk) => {
                // Server share: ML-KEM ciphertext, then X25519 (RFC 10024, 4.2).
                if peer.len() != MLKEM768_CT + 32 {
                    return Err(Error::General("bad hybrid server share length".into()));
                }
                let kem = dk
                    .decapsulate(Ciphertext::from(&peer[..MLKEM768_CT]))
                    .map_err(|_| Error::General("decapsulation".into()))?;
                // Shared secret: ML-KEM, then X25519 (RFC 10024, 4.3).
                let mut out = kem.as_ref().to_vec();
                out.extend_from_slice(&dh(&self.x, &peer[MLKEM768_CT..])?);
                Ok(SharedSecret::from(&out[..]))
            }
        }
    }
    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }
    fn group(&self) -> NamedGroup {
        self.group
    }
}

impl SupportedKxGroup for Oracle {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (x, x_pub, dk, ek) = self.keys();
        // Client share: ML-KEM encapsulation key, then X25519 (RFC 10024, 4.1).
        let pub_key = if self.hybrid { [ek, x_pub.to_vec()].concat() } else { x_pub.to_vec() };
        Ok(Box::new(Active { group: self.name(), x, dk, pub_key }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if !self.hybrid {
            let a = self.start()?;
            let (group, pub_key) = (a.group(), a.pub_key().to_vec());
            return Ok(CompletedKeyExchange { group, pub_key, secret: a.complete(peer)? });
        }
        if peer.len() != MLKEM768_EK + 32 {
            return Err(Error::General("bad hybrid client share length".into()));
        }
        let (x, x_pub, _, _) = self.keys();
        let ek = EncapsulationKey::new(&ML_KEM_768, &peer[..MLKEM768_EK])
            .map_err(|_| Error::General("bad encapsulation key".into()))?;
        let (ct, kem) = ek.encapsulate().map_err(|_| Error::General("encapsulation".into()))?;
        let mut secret = kem.as_ref().to_vec();
        secret.extend_from_slice(&dh(&x, &peer[MLKEM768_EK..])?);
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ct.as_ref(), &x_pub[..]].concat(),
            secret: SharedSecret::from(&secret[..]),
        })
    }

    fn name(&self) -> NamedGroup {
        if self.hybrid { NamedGroup::from(X25519MLKEM768) } else { NamedGroup::X25519 }
    }
}

struct Args(Vec<String>);
impl Args {
    fn get(&self, k: &str) -> Option<String> {
        self.0.iter().position(|a| a == k).and_then(|i| self.0.get(i + 1).cloned())
    }
    fn has(&self, k: &str) -> bool {
        self.0.iter().any(|a| a == k)
    }
    fn num(&self, k: &str, d: u64) -> u64 {
        self.get(k).map(|v| v.parse().expect("number")).unwrap_or(d)
    }
}

fn provider(a: &Args, client: bool) -> (CryptoProvider, Option<&'static Oracle>) {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(g) = a.get("--oracle") {
        let o: &'static Oracle = Box::leak(Box::new(Oracle {
            rule: parse_rule(&a.get("--rule").unwrap_or_else(|| "fresh".into())),
            hybrid: match g.as_str() {
                "x25519" => false,
                "x25519mlkem768" => true,
                _ => panic!("oracle group is x25519 or x25519mlkem768"),
            },
            client,
            forms: a.has("--forms"),
            state: Mutex::new(State { t0: Instant::now(), calls: 0, gens: 0, keys: None, last: Vec::new() }),
        }));
        p.kx_groups = vec![o];
        return (p, Some(o));
    }
    if let Some(list) = a.get("--groups") {
        let all = p.kx_groups.clone();
        p.kx_groups = list
            .split(',')
            .map(|want| {
                *all.iter()
                    .find(|g| format!("{:?}", g.name()).eq_ignore_ascii_case(want))
                    .unwrap_or_else(|| panic!("no group {want}"))
            })
            .collect();
    }
    (p, None)
}

fn log_line(out: &mut dyn Write, v: Value) {
    writeln!(out, "{v}").unwrap();
    out.flush().unwrap();
}

fn open_log(a: &Args) -> Box<dyn Write> {
    match a.get("--log") {
        Some(p) => Box::new(File::create(p).expect("log file")),
        None => Box::new(io::stdout()),
    }
}

fn drain(sock: &mut TcpStream) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1000)));
    let mut buf = [0u8; 4096];
    while let Ok(n) = sock.read(&mut buf) {
        if n == 0 {
            break;
        }
    }
}

fn server(a: &Args) {
    let (p, oracle) = provider(a, false);
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_file_iter(a.get("--cert").unwrap_or("/lab/pki/server.crt".into()))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_file(a.get("--key").unwrap_or("/lab/pki/server.key".into())).unwrap(),
        )
        .unwrap();
    if a.has("--no-tickets") {
        cfg.send_tls13_tickets = 0;
    }
    let cfg = Arc::new(cfg);
    let bind = a.get("--bind").unwrap_or("127.0.0.1".into());
    let port = a.num("--port", 4433);
    let listener = TcpListener::bind(format!("{bind}:{port}")).expect("bind");
    let mut log = open_log(a);
    let max = a.num("--max", 0);
    eprintln!("ready {bind}:{port}");
    let mut served = 0u64;
    for stream in listener.incoming() {
        let Ok(mut sock) = stream else { continue };
        let peer = sock.peer_addr().ok();
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = sock.set_nodelay(true);
        let t_start = now_unix();
        let mut conn = ServerConnection::new(cfg.clone()).unwrap();
        let mut err = None;
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut sock) {
                err = Some(e.to_string());
                break;
            }
        }
        let t_end = now_unix();
        let rec = json!({
            "role": "server", "stack": "rustls", "port": port,
            "peer": peer.map(|p| p.ip().to_string()), "peer_port": peer.map(|p| p.port()),
            "t_start": t_start, "t_end": t_end, "ok": err.is_none(), "err": err,
            "group": conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())),
            "kind": conn.handshake_kind().map(|k| format!("{k:?}")),
            "oracle": oracle.map(|o| Value::Array(o.take_last())),
        });
        if err.is_none() {
            conn.send_close_notify();
            let _ = conn.complete_io(&mut sock);
            let _ = sock.shutdown(Shutdown::Write);
            drain(&mut sock);
        }
        log_line(&mut log, rec);
        served += 1;
        if max > 0 && served >= max {
            break;
        }
    }
}

struct Item {
    t_ms: u64,
    bind: String,
    port: u16,
    tag: String,
}

fn schedule(a: &Args) -> Vec<Item> {
    if let Some(path) = a.get("--schedule") {
        // One line per connection: <t_ms from start> <source address> <port> <tag>
        return BufReader::new(File::open(path).expect("schedule"))
            .lines()
            .map(|l| l.unwrap())
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                Item { t_ms: f[0].parse().unwrap(), bind: f[1].into(), port: f[2].parse().unwrap(), tag: f.get(3).unwrap_or(&"probe").to_string() }
            })
            .collect();
    }
    let (n, gap) = (a.num("--count", 1), a.num("--gap-ms", 0));
    let bind = a.get("--bind").unwrap_or("127.0.0.1".into());
    let port = a.num("--port", 4433) as u16;
    (0..n).map(|i| Item { t_ms: i * gap, bind: bind.clone(), port, tag: "probe".into() }).collect()
}

fn connect(bind: &str, host: &str, port: u16) -> io::Result<TcpStream> {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    s.bind(&SocketAddr::new(bind.parse::<IpAddr>().unwrap(), 0).into())?;
    s.connect(&SocketAddr::new(host.parse::<IpAddr>().unwrap(), port).into())?;
    let t: TcpStream = s.into();
    t.set_nodelay(true)?;
    Ok(t)
}

fn client(a: &Args) {
    let (p, oracle) = provider(a, true);
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(a.get("--ca").unwrap_or("/lab/pki/ca.crt".into())).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !a.has("--resume") {
        cfg.resumption = rustls::client::Resumption::disabled();
    }
    let cfg = Arc::new(cfg);
    let host = a.get("--host").unwrap_or("127.0.0.1".into());
    let name = ServerName::try_from(a.get("--sni").unwrap_or("lab.test".into())).unwrap();
    let mut log = open_log(a);
    let start = Instant::now();
    for (i, it) in schedule(a).iter().enumerate() {
        let due = Duration::from_millis(it.t_ms);
        let el = start.elapsed();
        if due > el {
            std::thread::sleep(due - el);
        }
        let t_start = now_unix();
        let mut err = None;
        let mut sport = None;
        let mut group = None;
        let mut kind = None;
        match connect(&it.bind, &host, it.port) {
            Err(e) => err = Some(e.to_string()),
            Ok(mut sock) => {
                sport = sock.local_addr().ok().map(|s| s.port());
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let mut conn = ClientConnection::new(cfg.clone(), name.clone()).unwrap();
                while conn.is_handshaking() {
                    if let Err(e) = conn.complete_io(&mut sock) {
                        err = Some(e.to_string());
                        break;
                    }
                }
                group = conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
                kind = conn.handshake_kind().map(|k| format!("{k:?}"));
                if err.is_none() {
                    conn.send_close_notify();
                    let _ = conn.complete_io(&mut sock);
                    let _ = sock.shutdown(Shutdown::Write);
                    drain(&mut sock);
                }
            }
        }
        log_line(
            &mut log,
            json!({
                "role": "client", "stack": "rustls", "i": i, "tag": it.tag, "src": it.bind, "sport": sport,
                "port": it.port, "t_start": t_start, "t_end": now_unix(), "ok": err.is_none(), "err": err,
                "group": group, "kind": kind, "oracle": oracle.map(|o| Value::Array(o.take_last())),
            }),
        );
    }
}

fn main() {
    let a = Args(std::env::args().skip(1).collect());
    match a.0.first().map(|s| s.as_str()) {
        Some("server") => server(&a),
        Some("client") => client(&a),
        _ => {
            eprintln!("usage: lab server|client [options]");
            std::process::exit(2);
        }
    }
}
