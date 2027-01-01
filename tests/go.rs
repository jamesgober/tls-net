//! Interoperability with Go's crypto/tls, both ways: a Go client against a
//! tls-net server and a tls-net client against a Go server, over TLS 1.3 and
//! 1.2, with ALPN, resumption, mutual TLS, and channel binding. Opt-in (`TLS_NET_GO=1`),
//! because it builds `tests/interop/go` with the `go` tool; CI runs it on
//! Linux.

#![cfg(any(feature = "aws-lc", feature = "ring"))]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use common::{TcpClient, data, spawn_https};
use tls_net::{
    Alpn, CipherSuite, ClientAuth, Event, KeySource, Policy, ServerSession, TlsClient, TlsServer,
    TrustAnchors, Version,
};

fn enabled() -> bool {
    std::env::var_os("TLS_NET_GO").is_some()
}

fn path(name: &str) -> String {
    format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// The Go peer, built once per test binary.
fn peer() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(if cfg!(windows) {
            "tlspeer.exe"
        } else {
            "tlspeer"
        });
        let status = Command::new("go")
            .args(["build", "-o"])
            .arg(&out)
            .arg(".")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/interop/go"))
            .status()
            .expect("go");
        assert!(status.success(), "go build failed");
        out
    })
}

/// Runs the Go client to completion; one output line per connection.
fn go_client(addr: SocketAddr, extra: &[&str]) -> Vec<String> {
    let out = Command::new(peer())
        .args(["client", "-addr", &addr.to_string(), "-ca", &path("ca.pem")])
        .args(extra)
        .output()
        .expect("tlspeer");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A Go server on an ephemeral port, killed on drop.
struct GoServer {
    child: Child,
    addr: SocketAddr,
}

impl GoServer {
    fn start(extra: &[&str]) -> GoServer {
        let mut child = Command::new(peer())
            .args([
                "server",
                "-cert",
                &path("site.pem"),
                "-key",
                &path("site.key"),
            ])
            .args(extra)
            .stdout(Stdio::piped())
            .spawn()
            .expect("tlspeer");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let addr = line
            .trim()
            .strip_prefix("listening ")
            .unwrap_or_else(|| panic!("{line:?}"))
            .parse()
            .unwrap();
        GoServer { child, addr }
    }

    /// One exchange: handshake, a line out, the server's line back.
    fn ask(&self, client: &TlsClient) -> String {
        let sock = TcpStream::connect(self.addr).unwrap();
        let mut c = TcpClient::new(sock, client.connect("localhost").unwrap());
        c.handshake().unwrap();
        c.write(b"ping\n").unwrap();
        let reply = c.read(usize::MAX).unwrap();
        String::from_utf8_lossy(&reply).trim().to_owned()
    }
}

impl Drop for GoServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn site(policy: Policy) -> tls_net::ServerBuilder {
    TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .policy(policy)
}

fn trust() -> TrustAnchors {
    TrustAnchors::from_pem(&data("ca.pem")).unwrap()
}

#[test]
fn test_go_client_tls13_and_tls12() {
    if !enabled() {
        return;
    }
    let addr = spawn_https(site(Policy::compatible()).build().unwrap());
    let l13 = go_client(addr, &[]);
    assert!(
        l13[0].contains("version=TLS1.3") && l13[0].ends_with("reply=hello from tls-net"),
        "{l13:?}"
    );
    let l12 = go_client(addr, &["-max", "1.2"]);
    assert!(
        l12[0].contains("version=TLS1.2") && l12[0].ends_with("reply=hello from tls-net"),
        "{l12:?}"
    );
}

#[test]
fn test_go_client_tls12_refused_by_modern_t2() {
    if !enabled() {
        return;
    }
    let addr = spawn_https(site(Policy::modern()).build().unwrap());
    let lines = go_client(addr, &["-max", "1.2"]);
    assert!(lines[0].contains("error="), "{lines:?}");
}

#[test]
fn test_go_client_alpn_and_resumption() {
    if !enabled() {
        return;
    }
    let server = site(Policy::compatible())
        .alpn(&[Alpn::H2, Alpn::HTTP_1_1])
        .build()
        .unwrap();
    let addr = spawn_https(server);
    let lines = go_client(addr, &["-alpn", "h2,http/1.1", "-conns", "3"]);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines.iter().all(|l| l.contains("alpn=h2")), "{lines:?}");
    assert!(lines[0].contains("resumed=false"), "{lines:?}");
    assert!(
        lines[1..].iter().all(|l| l.contains("resumed=true")),
        "{lines:?}"
    );
}

/// Answers every connection with what `reply` reads from its session, once
/// the request is in.
fn serve(server: TlsServer, reply: fn(&ServerSession) -> String) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            answer(sock.unwrap(), server.accept().unwrap(), reply);
        }
    });
    addr
}

fn answer(mut sock: TcpStream, mut session: ServerSession, reply: fn(&ServerSession) -> String) {
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (mut inbuf, mut filled, mut out) = (vec![0u8; 64 * 1024], 0, vec![0u8; 64 * 1024]);
    let mut request = Vec::new();
    loop {
        let Ok(p) = session.step(&mut inbuf[..filled], &mut out) else {
            return;
        };
        let (consumed, written) = (p.consumed, p.written);
        let need = matches!(p.event, Event::NeedInput);
        if let Event::Data(d) = p.event {
            request.extend_from_slice(d);
        }
        sock.write_all(&out[..written]).unwrap();
        inbuf.copy_within(consumed..filled, 0);
        filled -= consumed;
        if request.windows(4).any(|w| w == b"\r\n\r\n") {
            let reply = reply(&session);
            let n = session.encrypt(reply.as_bytes(), &mut out).unwrap();
            sock.write_all(&out[..n]).unwrap();
            let n = session.close(&mut out).unwrap();
            sock.write_all(&out[..n]).unwrap();
            return;
        }
        if need && consumed == 0 && written == 0 {
            match sock.read(&mut inbuf[filled..]) {
                Ok(0) | Err(_) => return,
                Ok(k) => filled += k,
            }
        }
    }
}

/// The client certificate's first DNS name as tls-net saw it.
fn peer_name(session: &ServerSession) -> String {
    session
        .info()
        .and_then(|i| i.peer.as_ref().and_then(|p| p.dns_names.first().cloned()))
        .unwrap_or_else(|| "none".to_owned())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The TLS 1.3 suites, for both hashes.
const TLS13_SUITES: [CipherSuite; 3] = [
    CipherSuite::Tls13Aes128GcmSha256,
    CipherSuite::Tls13Aes256GcmSha384,
    CipherSuite::Tls13ChaCha20Poly1305Sha256,
];

/// RFC 9266 channel binding against Go's key schedule (D-163): what tls-net's
/// server derives is what the Go client exports, full and resumed.
#[test]
fn test_go_client_channel_binding_matches() {
    if !enabled() {
        return;
    }
    for suite in TLS13_SUITES {
        let server = site(Policy::modern().cipher_suites(&[suite]).unwrap())
            .channel_binding(true)
            .build()
            .unwrap();
        let addr = serve(server, |s| hex(&s.channel_binding().unwrap()));
        let lines = go_client(addr, &["-conns", "2"]);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].contains("resumed=true"), "{lines:?}");
        let values: Vec<&str> = lines
            .iter()
            .map(|l| {
                let (_, rest) = l.split_once("binding=").unwrap();
                let (go, ours) = rest.split_once(" reply=").unwrap();
                assert_eq!(go.len(), 64, "{l}");
                assert_eq!(go, ours, "{suite:?}");
                go
            })
            .collect();
        assert_ne!(values[0], values[1]);
    }
}

/// The same with tls-net as the client.
#[test]
fn test_go_server_channel_binding_matches() {
    if !enabled() {
        return;
    }
    let go = GoServer::start(&[]);
    for suite in TLS13_SUITES {
        let client = TlsClient::builder()
            .trust(trust())
            .policy(Policy::modern().cipher_suites(&[suite]).unwrap())
            .channel_binding(true)
            .build()
            .unwrap();
        let sock = TcpStream::connect(go.addr).unwrap();
        let mut c = TcpClient::new(sock, client.connect("localhost").unwrap());
        c.handshake().unwrap();
        let ours = hex(&c.session.channel_binding().unwrap());
        c.write(b"ping\n").unwrap();
        let reply = String::from_utf8(c.read(usize::MAX).unwrap()).unwrap();
        assert!(
            reply.contains(&format!("binding={ours} ")),
            "{suite:?}: {ours}, {reply}"
        );
    }
}

#[test]
fn test_go_client_certificate_reaches_tls_net_server() {
    if !enabled() {
        return;
    }
    let server = site(Policy::compatible())
        .client_auth(ClientAuth::required(trust()))
        .build()
        .unwrap();
    let addr = serve(server, peer_name);
    let lines = go_client(
        addr,
        &["-cert", &path("client.pem"), "-key", &path("client.key")],
    );
    assert!(lines[0].ends_with("reply=client.test"), "{lines:?}");
}

#[test]
fn test_go_server_tls13_tls12_and_alpn() {
    if !enabled() {
        return;
    }
    let go = GoServer::start(&["-alpn", "h2,http/1.1"]);
    let client = TlsClient::builder()
        .trust(trust())
        .alpn(&[Alpn::H2])
        .build()
        .unwrap();
    let reply = go.ask(&client);
    assert!(
        reply.starts_with("version=TLS1.3 alpn=h2 client=none") && reply.ends_with("echo=ping"),
        "{reply}"
    );
    let tls12 = TlsClient::builder()
        .trust(trust())
        .policy(
            Policy::client_default()
                .versions(&[Version::Tls12])
                .unwrap(),
        )
        .build()
        .unwrap();
    let reply = go.ask(&tls12);
    assert!(reply.starts_with("version=TLS1.2"), "{reply}");
}

#[test]
fn test_go_server_resumes_tls_net_client() {
    if !enabled() {
        return;
    }
    let go = GoServer::start(&[]);
    let client = TlsClient::builder()
        .trust(trust())
        .resumption(8)
        .build()
        .unwrap();
    let first = go.ask(&client);
    let second = go.ask(&client);
    assert!(first.contains("resumed=false"), "{first}");
    assert!(second.contains("resumed=true"), "{second}");
}

#[test]
fn test_go_server_requires_and_verifies_tls_net_client_certificate() {
    if !enabled() {
        return;
    }
    let go = GoServer::start(&["-clientca", &path("ca.pem")]);
    let client = TlsClient::builder()
        .trust(trust())
        .client_certificate(&data("client.pem"), KeySource::Pem(&data("client.key")))
        .unwrap()
        .build()
        .unwrap();
    let reply = go.ask(&client);
    assert!(reply.contains("client=client.test"), "{reply}");
    // Without a certificate the Go server refuses the handshake.
    let anonymous = TlsClient::builder().trust(trust()).build().unwrap();
    let sock = TcpStream::connect(go.addr).unwrap();
    let mut c = TcpClient::new(sock, anonymous.connect("localhost").unwrap());
    let refused = c
        .handshake()
        .and_then(|()| c.write(b"ping\n"))
        .and_then(|()| c.read(1));
    assert!(
        refused.is_err() || refused.as_ref().is_ok_and(Vec::is_empty),
        "{refused:?}"
    );
}
