//! A man in the middle that forges responses. The tests of ironsmb-async use it too (`#[path]`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ironsmb_tokio::pdu::{HEADER_SIZE, transport_frame, transport_frame_len};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// Relays one connection to `server`. Once the flag is set, each response is changed on its way: the last byte
/// flipped, the signature removed, and the `SessionId` replaced with one the client does not know.
pub(crate) async fn forging_relay(server: SocketAddr) -> (SocketAddr, Arc<AtomicBool>) {
    altering_relay(server, |frame| {
        // SMB2_FLAGS_SIGNED, SessionId, Signature, and the data.
        frame[16] &= !0x08;
        frame[40..48].copy_from_slice(&0xBAD0_BAD0_u64.to_le_bytes());
        frame[48..HEADER_SIZE].fill(0);
        if let Some(last) = frame[HEADER_SIZE..].last_mut() {
            *last ^= 0xFF;
        }
    })
    .await
}

/// Makes a READ or WRITE response say one byte more than it was asked for.
pub(crate) fn one_byte_more(frame: &mut Vec<u8>) {
    // READ: DataLength; WRITE: Count ([MS-SMB2] 2.2.20, 2.2.22).
    const COUNT: usize = HEADER_SIZE + 4;
    let command = u16::from_le_bytes([frame[12], frame[13]]);
    if command == 8 || command == 9 {
        frame[COUNT] += 1;
    }
    if command == 8 {
        frame.push(0);
    }
}

/// A READ response that carries half of the data it had.
pub(crate) fn half_the_data(frame: &mut Vec<u8>) {
    const COUNT: usize = HEADER_SIZE + 4;
    if frame[12] == 8 {
        let count = u32::from_le_bytes([frame[COUNT], frame[COUNT + 1], frame[COUNT + 2], frame[COUNT + 3]]);
        let half = count.div_ceil(2);
        frame[COUNT..COUNT + 4].copy_from_slice(&half.to_le_bytes());
        frame.truncate(frame.len() - (count - half) as usize);
    }
}

/// Relays one connection to `server`, and changes each response with `alter` once the flag is set.
pub(crate) async fn altering_relay(server: SocketAddr, alter: fn(&mut Vec<u8>)) -> (SocketAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let forging = Arc::new(AtomicBool::new(false));
    let armed = Arc::clone(&forging);
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.expect("accept");
        let server = TcpStream::connect(server).await.expect("connect");
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
        loop {
            let mut prefix = [0u8; 4];
            if from_server.read_exact(&mut prefix).await.is_err() {
                return;
            }
            let mut frame = vec![0u8; transport_frame_len(prefix).expect("length")];
            if from_server.read_exact(&mut frame).await.is_err() {
                return;
            }
            if armed.load(Ordering::SeqCst) {
                alter(&mut frame);
            }
            if to_client
                .write_all(&transport_frame(&frame).expect("frame"))
                .await
                .is_err()
            {
                return;
            }
        }
    });
    (addr, forging)
}

/// Ends SESSION_SETUP without the server's last token, and without the signature that would show it.
pub(crate) fn without_last_token(frame: &mut Vec<u8>) {
    let command = u16::from_le_bytes([frame[12], frame[13]]);
    if command == 1 && frame[8..12] == [0; 4] {
        frame[16] &= !0x08;
        frame[48..HEADER_SIZE].fill(0);
        // SecurityBufferLength, and the buffer.
        frame[HEADER_SIZE + 6..HEADER_SIZE + 8].fill(0);
        frame.truncate(HEADER_SIZE + 8);
    }
}

/// Takes the signature off IOCTL responses.
#[expect(clippy::ptr_arg, reason = "what `altering_relay` takes")]
pub(crate) fn unsigned_ioctls(frame: &mut Vec<u8>) {
    if u16::from_le_bytes([frame[12], frame[13]]) == 11 {
        frame[16] &= !0x08;
        frame[48..HEADER_SIZE].fill(0);
    }
}
