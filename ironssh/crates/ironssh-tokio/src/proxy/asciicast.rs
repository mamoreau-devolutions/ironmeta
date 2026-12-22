//! Terminal session recording in the asciicast v2 format (one JSON header line, then one JSON array per
//! event), which players such as asciinema replay.

use std::io::{self, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ironssh_pdu::ChannelRequestKind;

use super::{DataStream, Direction};

/// Records one session channel as asciicast v2. Feed it what a [`ProxyFilter`](super::ProxyFilter) sees of
/// that channel: [`request`](Self::request) for its requests (`pty-req` gives the terminal size and type,
/// `window-change` a resize, `exec` the command) and [`data`](Self::data) for its data. The header is
/// written with the first event, or by [`finish`](Self::finish).
#[derive(Debug)]
pub struct AsciicastRecorder<W> {
    out: W,
    start: Instant,
    timestamp: u64,
    width: u32,
    height: u32,
    term: Option<String>,
    command: Option<String>,
    record_input: bool,
    header_written: bool,
    /// The end of a UTF-8 sequence split across data chunks, per stream (output, input, standard error).
    partial: [Vec<u8>; 3],
}

impl<W: Write> AsciicastRecorder<W> {
    /// Starts a recording now, of the output only; the terminal is 80x24 until `pty-req` says otherwise.
    pub fn new(out: W) -> Self {
        Self {
            out,
            start: Instant::now(),
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
            width: 80,
            height: 24,
            term: None,
            command: None,
            record_input: false,
            header_written: false,
            partial: [Vec::new(), Vec::new(), Vec::new()],
        }
    }

    /// Records what the client types too (`"i"` events). Off by default: input holds passwords typed at
    /// prompts.
    #[must_use]
    pub fn with_input(mut self) -> Self {
        self.record_input = true;
        self
    }

    /// A request on the channel.
    pub fn request(&mut self, request: &ChannelRequestKind) -> io::Result<()> {
        match request {
            ChannelRequestKind::Pty(pty) if !self.header_written => {
                self.width = pty.width_chars;
                self.height = pty.height_rows;
                self.term = Some(pty.term.clone());
            }
            ChannelRequestKind::Exec { command } if !self.header_written => self.command = Some(command.clone()),
            ChannelRequestKind::WindowChange {
                width_chars,
                height_rows,
                ..
            } => {
                let size = format!("{width_chars}x{height_rows}");
                self.event("r", &size)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Data on the channel: the server's output (standard error included) and, with
    /// [`with_input`](Self::with_input), the client's input.
    pub fn data(&mut self, direction: Direction, stream: DataStream, data: &[u8]) -> io::Result<()> {
        let (kind, index) = match direction {
            Direction::ToClient if stream == DataStream::Stderr => ("o", 2),
            Direction::ToClient => ("o", 0),
            Direction::ToServer if self.record_input => ("i", 1),
            Direction::ToServer => return Ok(()),
        };
        let text = self.take_text(index, data);
        if text.is_empty() {
            return Ok(());
        }
        self.event(kind, &text)
    }

    /// Writes the header if no event did, flushes, and gives the writer back.
    pub fn finish(mut self) -> io::Result<W> {
        self.header()?;
        // What was held back for a next chunk that never came.
        let partial = core::mem::take(&mut self.partial);
        for (kind, bytes) in ["o", "i", "o"].into_iter().zip(partial) {
            if !bytes.is_empty() {
                self.event(kind, &String::from_utf8_lossy(&bytes))?;
            }
        }
        self.out.flush()?;
        Ok(self.out)
    }

    /// The complete UTF-8 text of `data` after what was held back, holding back a split sequence at the end;
    /// invalid bytes become U+FFFD.
    fn take_text(&mut self, index: usize, data: &[u8]) -> String {
        let Some(partial) = self.partial.get_mut(index) else {
            return String::new();
        };
        partial.extend_from_slice(data);
        let mut complete = 0;
        while let Some(rest) = partial.get(complete..).filter(|rest| !rest.is_empty()) {
            match core::str::from_utf8(rest) {
                Ok(_) => complete = partial.len(),
                Err(error) => {
                    complete += error.valid_up_to();
                    match error.error_len() {
                        Some(invalid) => complete += invalid,
                        // A sequence cut at the end waits for the next chunk.
                        None => break,
                    }
                }
            }
        }
        let bytes: Vec<u8> = partial.drain(..complete).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn header(&mut self) -> io::Result<()> {
        if self.header_written {
            return Ok(());
        }
        self.header_written = true;
        let mut header = format!(
            "{{\"version\":2,\"width\":{},\"height\":{},\"timestamp\":{}",
            self.width, self.height, self.timestamp
        );
        if let Some(command) = &self.command {
            header.push_str(",\"command\":");
            header.push_str(&json_string(command));
        }
        if let Some(term) = &self.term {
            header.push_str(",\"env\":{\"TERM\":");
            header.push_str(&json_string(term));
            header.push('}');
        }
        header.push_str("}\n");
        self.out.write_all(header.as_bytes())
    }

    fn event(&mut self, kind: &str, text: &str) -> io::Result<()> {
        self.header()?;
        let elapsed = self.start.elapsed().as_secs_f64();
        let line = format!("[{elapsed:.6},\"{kind}\",{}]\n", json_string(text));
        self.out.write_all(line.as_bytes())
    }
}

/// `text` as a JSON string literal.
fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use ironssh_pdu::{PtyRequest, TerminalModes};

    use super::*;

    fn lines(out: &[u8]) -> Vec<String> {
        String::from_utf8(out.to_vec())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// An event line without its time: `"o","text"]`.
    fn event(line: &str) -> &str {
        line.split_once(',').unwrap().1
    }

    #[test]
    fn header_resize_output_and_escapes() {
        let mut recorder = AsciicastRecorder::new(Vec::new());
        recorder
            .request(&ChannelRequestKind::Pty(PtyRequest {
                term: "xterm-256color".to_owned(),
                width_chars: 100,
                height_rows: 30,
                width_pixels: 0,
                height_pixels: 0,
                modes: TerminalModes::default(),
            }))
            .unwrap();
        recorder.request(&ChannelRequestKind::Shell).unwrap();
        recorder
            .data(Direction::ToClient, DataStream::Data, b"$ \x1b[1m\"hi\"\\\r\n")
            .unwrap();
        recorder
            .data(Direction::ToServer, DataStream::Data, b"secret\n")
            .unwrap();
        recorder
            .request(&ChannelRequestKind::WindowChange {
                width_chars: 120,
                height_rows: 40,
                width_pixels: 0,
                height_pixels: 0,
            })
            .unwrap();
        recorder.data(Direction::ToClient, DataStream::Stderr, b"err").unwrap();
        let lines = lines(&recorder.finish().unwrap());
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].starts_with("{\"version\":2,\"width\":100,\"height\":30,\"timestamp\":"));
        assert!(lines[0].ends_with(",\"env\":{\"TERM\":\"xterm-256color\"}}"));
        assert_eq!(event(&lines[1]), r#""o","$ \u001b[1m\"hi\"\\\r\n"]"#);
        assert_eq!(event(&lines[2]), r#""r","120x40"]"#);
        assert_eq!(event(&lines[3]), r#""o","err"]"#);
    }

    #[test]
    fn utf8_split_across_chunks_input_and_exec() {
        let mut recorder = AsciicastRecorder::new(Vec::new()).with_input();
        recorder
            .request(&ChannelRequestKind::Exec {
                command: "top".to_owned(),
            })
            .unwrap();
        let text = "é€".as_bytes();
        recorder
            .data(Direction::ToClient, DataStream::Data, &text[..1])
            .unwrap();
        recorder
            .data(Direction::ToClient, DataStream::Data, &text[1..3])
            .unwrap();
        recorder
            .data(Direction::ToClient, DataStream::Data, &text[3..])
            .unwrap();
        recorder.data(Direction::ToServer, DataStream::Data, b"q").unwrap();
        recorder.data(Direction::ToClient, DataStream::Data, b"\xff!").unwrap();
        let lines = lines(&recorder.finish().unwrap());
        assert!(lines[0].contains(",\"command\":\"top\""), "{}", lines[0]);
        assert!(!lines[0].contains("env"));
        let events: Vec<&str> = lines[1..].iter().map(|line| event(line)).collect();
        assert_eq!(
            events,
            [r#""o","é"]"#, r#""o","€"]"#, r#""i","q"]"#, "\"o\",\"\u{fffd}!\"]"]
        );
    }

    #[test]
    fn a_character_split_after_an_invalid_byte_is_kept() {
        let mut recorder = AsciicastRecorder::new(Vec::new());
        for chunk in [&b"\xff\xe2\x82"[..], &b"\xac"[..], &b"x\xe2"[..]] {
            recorder.data(Direction::ToClient, DataStream::Data, chunk).unwrap();
        }
        let lines = lines(&recorder.finish().unwrap());
        let events: Vec<&str> = lines[1..].iter().map(|line| event(line)).collect();
        assert_eq!(
            events,
            [
                "\"o\",\"\u{fffd}\"]",
                r#""o","€"]"#,
                r#""o","x"]"#,
                "\"o\",\"\u{fffd}\"]"
            ]
        );
    }

    #[test]
    fn an_empty_session_still_has_a_header() {
        let lines = lines(&AsciicastRecorder::new(Vec::new()).finish().unwrap());
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("{\"version\":2,\"width\":80,\"height\":24,"));
    }

    /// Round 11 bug: standard error arriving in the middle of a character of the standard output broke it.
    #[test]
    fn a_character_split_around_standard_error() {
        let mut recorder = AsciicastRecorder::new(Vec::new());
        for (stream, data) in [
            (DataStream::Data, &b"caf\xc3"[..]),
            (DataStream::Stderr, b"oops"),
            (DataStream::Data, b"\xa9"),
        ] {
            recorder.data(Direction::ToClient, stream, data).expect("record");
        }
        let text = String::from_utf8(recorder.finish().expect("finish")).expect("UTF-8");
        assert!(text.contains('\u{e9}') && !text.contains('\u{fffd}'), "{text}");
    }
}
