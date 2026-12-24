//! `SftpClient` against a server scripted per test: what a well-behaved server never does.

#![allow(clippy::expect_used, clippy::unwrap_used, reason = "test code")]

use std::time::Duration;

use ironssh_sftp::{FileAttributes, Hello, NameEntry, PacketReader, Request, Response, StatusCode, packet_type};
use ironssh_tokio::{OpenFlags, SftpClient, TokioError};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, BufStream, DuplexStream};
use tokio::sync::mpsc;

fn status(code: StatusCode) -> Response {
    Response::Status {
        code,
        message: String::new(),
        language_tag: String::new(),
    }
}

/// Answers each request with `answer`, and passes them all on.
fn spawn<A>(mut answer: A) -> (DuplexStream, mpsc::UnboundedReceiver<Request>)
where
    A: FnMut(&Request) -> Response + Send + 'static,
{
    let (client_end, mut stream) = tokio::io::duplex(1 << 20);
    let (seen, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut reader = PacketReader::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut started = false;
        loop {
            while let Some(packet) = reader.next_packet().expect("framing") {
                let reply = if started {
                    let (id, request) = Request::decode_packet(&packet).expect("request");
                    let reply = answer(&request).encode_packet(id);
                    let _ = seen.send(request);
                    reply
                } else {
                    started = true;
                    Hello::init().encode_packet(packet_type::VERSION)
                };
                if stream.write_all(&reply.expect("encode")).await.is_err() {
                    return;
                }
            }
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => reader.push(&buf[..n]),
            }
        }
    });
    (client_end, requests)
}

/// Round 5 bug: names with a slash went to the caller, who may join them to a local directory.
#[tokio::test]
async fn a_listed_name_with_a_slash_is_an_error() {
    let mut listed = false;
    let (stream, _requests) = spawn(move |request| match request {
        Request::Opendir { .. } => Response::Handle(b"d".to_vec()),
        Request::Readdir { .. } if !listed => {
            listed = true;
            Response::Name(vec![NameEntry {
                filename: "../.profile".into(),
                longname: String::new(),
                attrs: FileAttributes::default(),
            }])
        }
        Request::Readdir { .. } => status(StatusCode::EOF),
        _ => status(StatusCode::OK),
    });
    let client = SftpClient::start_on(stream).await.expect("start");
    let error = client.read_dir("/").await.expect_err("a path as a name");
    assert!(!matches!(error, TokioError::Sftp { .. }), "{error}");
}

/// Round 20 bug: an empty name, joined to its directory, is that directory again, so that a walk never ended.
#[tokio::test]
async fn an_empty_listed_name_is_an_error() {
    let (stream, _requests) = spawn(|request| match request {
        Request::Opendir { .. } => Response::Handle(b"d".to_vec()),
        Request::Readdir { .. } => Response::Name(vec![NameEntry {
            filename: String::new().into(),
            longname: String::new(),
            attrs: FileAttributes::default(),
        }]),
        _ => status(StatusCode::OK),
    });
    let client = SftpClient::start_on(stream).await.expect("start");
    let listed = tokio::time::timeout(Duration::from_secs(20), client.read_dir("/")).await;
    let error = listed.expect("listed forever").expect_err("no name");
    assert!(!matches!(error, TokioError::Sftp { .. }), "{error}");
}

/// Round 5 bug: the handle of an `open` given up (a timeout) stayed open on the server.
#[tokio::test]
async fn the_handle_of_an_open_given_up_is_closed() {
    let (stream, mut requests) = spawn(|request| match request {
        Request::Open { .. } => Response::Handle(b"lost".to_vec()),
        _ => status(StatusCode::OK),
    });
    let client = SftpClient::start_on(stream).await.expect("start");
    {
        let open = client.open("/f", OpenFlags::READ);
        tokio::pin!(open);
        core::future::poll_fn(|cx| {
            assert!(open.as_mut().poll(cx).is_pending());
            core::task::Poll::Ready(())
        })
        .await;
    }
    assert!(matches!(requests.recv().await, Some(Request::Open { .. })));
    let next = tokio::time::timeout(Duration::from_secs(60), requests.recv())
        .await
        .expect("nothing closes the handle");
    assert_eq!(
        next,
        Some(Request::Close {
            handle: b"lost".to_vec()
        })
    );
}

/// The same when the answer is there already, and only the caller has not looked at it yet.
#[tokio::test]
async fn the_handle_of_an_open_given_up_with_its_answer_is_closed() {
    let (stream, mut requests) = spawn(|request| match request {
        Request::Open { .. } => Response::Handle(b"lost".to_vec()),
        Request::Stat { .. } => Response::Attrs(FileAttributes::default()),
        _ => status(StatusCode::OK),
    });
    let client = SftpClient::start_on(stream).await.expect("start");
    {
        let open = client.open("/f", OpenFlags::READ);
        tokio::pin!(open);
        core::future::poll_fn(|cx| {
            assert!(open.as_mut().poll(cx).is_pending());
            core::task::Poll::Ready(())
        })
        .await;
        // The answers come in order.
        client.stat("/").await.expect("stat");
    }
    assert!(matches!(requests.recv().await, Some(Request::Open { .. })));
    assert!(matches!(requests.recv().await, Some(Request::Stat { .. })));
    let next = tokio::time::timeout(Duration::from_secs(60), requests.recv())
        .await
        .expect("nothing closes the handle");
    assert_eq!(
        next,
        Some(Request::Close {
            handle: b"lost".to_vec()
        })
    );
}

/// Round 5 bug: the client never flushed, so over a buffered stream it waited for answers to requests that
/// had not left.
#[tokio::test]
async fn requests_leave_a_buffered_stream() {
    let (stream, _requests) = spawn(|_| status(StatusCode::OK));
    tokio::time::timeout(Duration::from_secs(60), async {
        let client = SftpClient::start_on(BufStream::new(stream)).await.expect("start");
        client.remove("/f").await.expect("remove");
    })
    .await
    .expect("unflushed");
}

/// Round 5 bug: after a failed write (a full disk), the rest of the data was still sent.
#[tokio::test]
async fn a_failed_write_stops_the_others() {
    let (stream, mut requests) = spawn(|request| match request {
        Request::Open { .. } => Response::Handle(b"f".to_vec()),
        Request::Write { .. } => status(StatusCode::FAILURE),
        _ => status(StatusCode::OK),
    });
    let client = SftpClient::start_on(stream).await.expect("start");
    client
        .write_file("/f", &vec![0; 200 * 32 * 1024])
        .await
        .expect_err("a full disk");
    drop(client);
    let mut writes = 0;
    while let Some(request) = requests.recv().await {
        writes += usize::from(matches!(request, Request::Write { .. }));
    }
    assert!(writes < 40, "{writes} writes sent");
}

/// Round 13 bug: a server that ends a listing with an answer without names, as OpenSSH's client accepts, was asked
/// again forever.
#[tokio::test]
async fn an_answer_without_names_ends_a_listing() {
    let mut listed = false;
    let (stream, _requests) = spawn(move |request| match request {
        Request::Opendir { .. } => Response::Handle(b"d".to_vec()),
        Request::Readdir { .. } if !listed => {
            listed = true;
            Response::Name(vec![NameEntry {
                filename: "a".into(),
                longname: String::new(),
                attrs: FileAttributes::default(),
            }])
        }
        Request::Readdir { .. } => Response::Name(Vec::new()),
        _ => status(StatusCode::OK),
    });
    let client = SftpClient::start_on(stream).await.expect("start");
    let entries = tokio::time::timeout(Duration::from_secs(60), client.read_dir("/"))
        .await
        .expect("asked again forever")
        .expect("entries");
    assert_eq!(entries.len(), 1);
}

/// Round 13 bug: writing past the last offset there is panicked, or wrapped around to the start of the file.
#[tokio::test]
async fn a_write_past_the_last_offset_fails() {
    let (stream, mut requests) = spawn(|request| match request {
        Request::Open { .. } => Response::Handle(b"f".to_vec()),
        _ => status(StatusCode::OK),
    });
    let client = SftpClient::start_on(stream).await.expect("start");
    let file = client.open("/f", OpenFlags::WRITE).await.expect("open");
    let error = file
        .write_all(u64::MAX - 1000, &[0; 40 * 1024])
        .await
        .expect_err("no such offset");
    assert!(!matches!(error, TokioError::Sftp { .. }), "{error}");
    file.close().await.expect("close");
    drop(client);
    while let Some(request) = requests.recv().await {
        assert!(
            !matches!(
                request,
                Request::Write {
                    offset: 0..1_000_000,
                    ..
                }
            ),
            "wrapped around"
        );
    }
}

/// Only `read_to_end` checked the answers to its reads. More data than asked for overran the buffer of a caller of `read`, and
/// an answer without data had it ask for the same part forever.
#[tokio::test]
async fn a_read_answered_with_another_size_fails() {
    for size in [0, 11] {
        let (stream, _requests) = spawn(move |request| match request {
            Request::Open { .. } => Response::Handle(b"f".to_vec()),
            Request::Read { .. } => Response::Data(vec![0; size]),
            _ => status(StatusCode::OK),
        });
        let client = SftpClient::start_on(stream).await.expect("start");
        let file = client.open("/f", OpenFlags::READ).await.expect("open");
        file.read(0, 10).await.expect_err("another size");
    }
}

/// An answer of the wrong type ended up whole in the error, with the data of a file in it.
#[tokio::test]
async fn an_unexpected_answer_is_not_shown() {
    let (stream, _requests) = spawn(|_| Response::Data(b"hunter2".to_vec()));
    let client = SftpClient::start_on(stream).await.expect("start");
    let error = client.stat("/f").await.expect_err("data for attributes").to_string();
    assert!(error.contains("SSH_FXP_DATA"), "{error}");
    assert!(!error.contains("104, 117"), "{error}");
}
