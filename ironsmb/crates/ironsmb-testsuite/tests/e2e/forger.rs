//! A man in the middle that forges responses. The tests of ironsmb-async use it too (`#[path]`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ironsmb_tokio::pdu::{HEADER_SIZE, transport_frame, transport_frame_len};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

/// The client's end of a relay to `server`. Once the flag is set, each response is changed on its way: the last byte
/// flipped, the signature removed, and the `SessionId` replaced with one the client does not know.
pub(crate) fn forging_relay(server: DuplexStream) -> (DuplexStream, Arc<AtomicBool>) {
    altering_relay(server, |frame| {
        // SMB2_FLAGS_SIGNED, SessionId, Signature, and the data.
        frame[16] &= !0x08;
        frame[40..48].copy_from_slice(&0xBAD0_BAD0_u64.to_le_bytes());
        frame[48..HEADER_SIZE].fill(0);
        if let Some(last) = frame[HEADER_SIZE..].last_mut() {
            *last ^= 0xFF;
        }
    })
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

/// Makes the output of an IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY or QUERY_INFO response 65537 bytes long.
pub(crate) fn longer_outputs(frame: &mut Vec<u8>) {
    const LONGER: usize = 65537;
    // OutputOffset and OutputCount of an IOCTL, OutputBufferOffset and OutputBufferLength of the others ([MS-SMB2]
    // 2.2.32, 2.2.34, 2.2.36, 2.2.38).
    let (offset, count) = match u16::from_le_bytes([frame[12], frame[13]]) {
        11 => (HEADER_SIZE + 32, HEADER_SIZE + 36),
        14..=16 => (HEADER_SIZE + 2, HEADER_SIZE + 4),
        _ => return,
    };
    if frame[8..12] == [0; 4] {
        let start = usize::from(u16::from_le_bytes([frame[offset], frame[offset + 1]]));
        frame.resize(start + LONGER, 0);
        frame[count..count + 4].copy_from_slice(&(LONGER as u32).to_le_bytes());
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

/// The client's end of a relay to `server`, which changes each response with `alter` once the flag is set.
pub(crate) fn altering_relay(server: DuplexStream, alter: fn(&mut Vec<u8>)) -> (DuplexStream, Arc<AtomicBool>) {
    let (end, client) = tokio::io::duplex(1 << 20);
    let forging = Arc::new(AtomicBool::new(false));
    let armed = Arc::clone(&forging);
    tokio::spawn(async move {
        let (mut from_client, mut to_client) = tokio::io::split(client);
        let (mut from_server, mut to_server) = tokio::io::split(server);
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
            let _ = to_server.shutdown().await;
        });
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
    (end, forging)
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

/// Makes the names of a QUERY_DIRECTORY response have a separator for each `#`.
#[expect(clippy::ptr_arg, reason = "what `altering_relay` takes")]
pub(crate) fn separators_in_names(frame: &mut Vec<u8>) {
    if u16::from_le_bytes([frame[12], frame[13]]) == 14 {
        for unit in frame[HEADER_SIZE + 8..].as_chunks_mut::<2>().0 {
            if *unit == [b'#', 0] {
                unit[0] = b'\\';
            }
        }
    }
}

/// The client's end of a relay to `server`, and the `CreateOptions` of each CREATE that goes through it.
pub(crate) fn create_options_relay(server: DuplexStream) -> (DuplexStream, Arc<Mutex<Vec<u32>>>) {
    // [MS-SMB2] 2.2.13.
    const CREATE_OPTIONS: usize = HEADER_SIZE + 40;
    let (end, client) = tokio::io::duplex(1 << 20);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let opens = Arc::clone(&seen);
    tokio::spawn(async move {
        let (mut from_client, mut to_client) = tokio::io::split(client);
        let (mut from_server, mut to_server) = tokio::io::split(server);
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
            let _ = to_client.shutdown().await;
        });
        let mut prefix = [0u8; 4];
        while from_client.read_exact(&mut prefix).await.is_ok() {
            let mut frame = vec![0u8; transport_frame_len(prefix).expect("length")];
            if from_client.read_exact(&mut frame).await.is_err() {
                return;
            }
            if u16::from_le_bytes([frame[12], frame[13]]) == 5 {
                let options = frame[CREATE_OPTIONS..CREATE_OPTIONS + 4].try_into().expect("4 bytes");
                opens.lock().expect("lock").push(u32::from_le_bytes(options));
            }
            if to_server
                .write_all(&transport_frame(&frame).expect("frame"))
                .await
                .is_err()
            {
                return;
            }
        }
    });
    (end, seen)
}
