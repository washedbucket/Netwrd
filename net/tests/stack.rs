//! The network stack end to end on this machine: the client against the server with keep-alive, chunked and gzip
//! bodies and redirects, TLS with a self-signed certificate, WebSocket both ways, and a tunnel through a SOCKS5 proxy.

use netwrd::client::{Client, Options};
use netwrd::http::Response;
use netwrd::server::{self, Limits, Reply};
use netwrd::ws::Message;
use netwrd::{Destination, Mode, Policy};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn allow_all() -> Policy {
    Policy { mode: Mode::Allow, ..Policy::default() }
}

async fn start(tls: Option<Arc<netwrd::tls::ServerSettings>>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = connections.clone();
    let limits = Limits { methods: &["GET", "POST", "HEAD", "PUT"], ..Limits::default() };
    tokio::spawn(server::serve(
        listener,
        tls,
        limits,
        move |request, peer| {
            let seen = seen.clone();
            async move {
                // The peer's port tells connections apart.
                seen.fetch_max(peer.port() as usize, Ordering::Relaxed);
                match request.path.as_str() {
                    "/hello" => Response::text(200, "hello").into(),
                    "/echo" => Response::new(200, "application/octet-stream", request.body).into(),
                    "/gzip" => {
                        let mut encoder =
                            extras::flate::write::GzEncoder::new(Vec::new(), extras::flate::Compression::default());
                        encoder.write_all(&b"squeezed ".repeat(1000)).unwrap();
                        Response::new(200, "text/plain", encoder.finish().unwrap())
                            .header("content-encoding", "gzip")
                            .into()
                    }
                    "/moved" => {
                        let mut response = Response::text(302, "");
                        response.location = Some("/hello".into());
                        response.into()
                    }
                    "/away" => {
                        let mut response = Response::text(302, "");
                        response.location = Some("https://example.com/".into());
                        response.into()
                    }
                    "/ws" => Reply::websocket(|mut ws| async move {
                        while let Ok(Some(message)) = ws.recv().await {
                            match message {
                                Message::Text(text) => {
                                    let _ = ws.send(Message::Text(text.to_uppercase())).await;
                                }
                                Message::Binary(data) => {
                                    let _ = ws.send(Message::Binary(data.into_iter().rev().collect())).await;
                                }
                                Message::Close(_) => break,
                                _ => {}
                            }
                        }
                    }),
                    _ => Response::text(404, "not found").into(),
                }
            }
        },
        std::future::pending(),
    ));
    (address, connections)
}

fn local_client() -> Client {
    Client::new(allow_all(), Destination::Loopback, Options::default())
}

#[tokio::test]
async fn requests_reuse_one_connection() {
    let (address, _) = start(None).await;
    let client = local_client();
    for _ in 0..5 {
        let response = client.get(&format!("http://{address}/hello")).send().await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.headers.get("x-content-type-options"), Some("nosniff"));
        assert_eq!(response.text(1024).await.unwrap(), "hello");
        assert_eq!(client.idle(), 1, "the connection went back to the pool");
    }
}

#[tokio::test]
async fn bodies_go_both_ways_and_gzip_is_decoded() {
    let (address, _) = start(None).await;
    let client = local_client();
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let back = client
        .post(&format!("http://{address}/echo"))
        .body(payload.clone())
        .send()
        .await
        .unwrap()
        .success()
        .await
        .unwrap()
        .bytes(1 << 20)
        .await
        .unwrap();
    assert_eq!(back, payload);
    let text = client.get(&format!("http://{address}/gzip")).send().await.unwrap().text(1 << 20).await.unwrap();
    assert_eq!(text, "squeezed ".repeat(1000));
    let limited = client.get(&format!("http://{address}/gzip")).send().await.unwrap().bytes(100).await;
    assert!(limited.is_err(), "the limit counts decoded bytes");
}

#[tokio::test]
async fn same_site_redirects_are_followed_and_others_refused() {
    let (address, _) = start(None).await;
    let client = local_client();
    let text = client.get(&format!("http://{address}/moved")).send().await.unwrap().text(1024).await.unwrap();
    assert_eq!(text, "hello");
    let error = client.get(&format!("http://{address}/away")).send().await.err().unwrap();
    assert!(format!("{error:#}").contains("another site"));
}

#[tokio::test]
async fn chunked_responses_are_read() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 1024];
        let _ = socket.read(&mut buffer).await.unwrap();
        socket.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5;note=1\r\nhello\r\n7\r\n, world\r\n0\r\nx-trailer: yes\r\n\r\n").await.unwrap();
    });
    let client = local_client();
    let text = client.get(&format!("http://{address}/")).send().await.unwrap().text(1024).await.unwrap();
    assert_eq!(text, "hello, world");
}

#[tokio::test]
async fn the_policy_is_checked_before_connecting() {
    let (address, _) = start(None).await;
    let client = Client::new(allow_all(), Destination::Public, Options::default());
    let error = client.get(&format!("http://{address}/hello")).send().await.err().unwrap();
    assert!(format!("{error:#}").contains("HTTPS"));
    let denied = Client::new(Policy::default(), Destination::Public, Options::default());
    let error = denied.get("https://example.com/").send().await.err().unwrap();
    assert!(format!("{error:#}").contains("denied"));
}

#[tokio::test]
async fn tls_works_with_a_trusted_self_signed_certificate() {
    let cert = include_bytes!("fixtures/localhost.crt");
    let key = include_bytes!("fixtures/localhost.key");
    let config = netwrd::tls::server_config(cert, key, &[netwrd::tls::HTTP1]).unwrap();
    let (address, _) = start(Some(config)).await;
    let roots = netwrd::tls::certificates(cert).unwrap();
    let mut options = Options::default();
    options.connect.tls = Some(netwrd::tls::client_with(&roots, &[netwrd::tls::HTTP1]).unwrap());
    let client = Client::new(allow_all(), Destination::Loopback, options);
    let url = format!("https://localhost:{}/hello", address.port());
    assert_eq!(client.get(&url).send().await.unwrap().text(1024).await.unwrap(), "hello");
    assert_eq!(client.get(&url).send().await.unwrap().text(1024).await.unwrap(), "hello");
    // Without the certificate among the roots the handshake fails.
    let strict = Client::new(allow_all(), Destination::Loopback, Options::default());
    assert!(strict.get(&url).send().await.is_err());
}

#[tokio::test]
async fn websocket_messages_go_both_ways() {
    let (address, _) = start(None).await;
    let client = local_client();
    let mut ws = netwrd::ws::connect(&client, &format!("ws://{address}/ws"), &[]).await.unwrap();
    ws.send(Message::Text("quiet".into())).await.unwrap();
    assert_eq!(ws.recv().await.unwrap(), Some(Message::Text("QUIET".into())));
    let big: Vec<u8> = (0..70_000u32).map(|i| i as u8).collect();
    ws.send(Message::Binary(big.clone())).await.unwrap();
    assert_eq!(ws.recv().await.unwrap(), Some(Message::Binary(big.into_iter().rev().collect())));
    ws.send(Message::Ping(b"are you there".to_vec())).await.unwrap();
    assert_eq!(ws.recv().await.unwrap(), Some(Message::Pong(b"are you there".to_vec())));
    ws.close(1000, "done").await.unwrap();
}

/// A minimal SOCKS5 server for the test: no sign-in, CONNECT to an IPv4 address or a name that means this machine.
async fn socks_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut hello = [0u8; 2];
                client.read_exact(&mut hello).await.unwrap();
                let mut methods = vec![0u8; hello[1] as usize];
                client.read_exact(&mut methods).await.unwrap();
                client.write_all(&[5, 0]).await.unwrap();
                let mut head = [0u8; 4];
                client.read_exact(&mut head).await.unwrap();
                let target = match head[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        client.read_exact(&mut ip).await.unwrap();
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        client.read_exact(&mut len).await.unwrap();
                        let mut name = vec![0u8; len[0] as usize];
                        client.read_exact(&mut name).await.unwrap();
                        assert_eq!(name, b"localhost");
                        "127.0.0.1".to_string()
                    }
                    _ => panic!("unexpected address type"),
                };
                let mut port = [0u8; 2];
                client.read_exact(&mut port).await.unwrap();
                let mut upstream = TcpStream::connect((target.as_str(), u16::from_be_bytes(port))).await.unwrap();
                client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    address
}

#[tokio::test]
async fn requests_go_through_a_socks5_proxy() {
    let (address, _) = start(None).await;
    let proxy = socks_server().await;
    let mut options = Options::default();
    options.connect.proxy = Some(netwrd::proxy::Proxy::parse(&format!("socks5h://{proxy}")).unwrap());
    let client = Client::new(allow_all(), Destination::Loopback, options);
    let text = client
        .get(&format!("http://localhost:{}/hello", address.port()))
        .send()
        .await
        .unwrap()
        .text(1024)
        .await
        .unwrap();
    assert_eq!(text, "hello");
    assert!(netwrd::proxy::Proxy::parse("socks5://8.8.8.8:1080").is_err(), "public proxies are refused");
}

#[tokio::test]
async fn the_server_refuses_oversized_and_unknown_requests() {
    let (address, _) = start(None).await;
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.write_all(b"DELETE /hello HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
    let mut answer = String::new();
    socket.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 405"), "{answer}");
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket
        .write_all(format!("GET /hello HTTP/1.1\r\nx-big: {}\r\n\r\n", "a".repeat(64 * 1024)).as_bytes())
        .await
        .unwrap();
    let mut answer = String::new();
    let _ = socket.read_to_string(&mut answer).await;
    assert!(answer.starts_with("HTTP/1.1 413") || answer.starts_with("HTTP/1.1 400"), "{answer}");
}

#[tokio::test]
async fn pipelined_requests_are_answered_in_order() {
    let (address, _) = start(None).await;
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.write_all(b"GET /hello HTTP/1.1\r\nhost: x\r\n\r\nPOST /echo HTTP/1.1\r\nhost: x\r\ncontent-length: 3\r\nconnection: close\r\n\r\nabc").await.unwrap();
    let mut answer = String::new();
    socket.read_to_string(&mut answer).await.unwrap();
    let first = answer.find("hello").unwrap();
    let second = answer.rfind("abc").unwrap();
    assert!(first < second);
    assert_eq!(answer.matches("HTTP/1.1 200").count(), 2);
}
