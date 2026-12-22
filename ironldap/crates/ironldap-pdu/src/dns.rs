//! Domain names in labels, compressed as in DNS messages ([RFC 1035] 4.1.4), and the DNS messages of a query for
//! SRV records ([RFC 2782]): where the domain controllers of a domain are.
//!
//! [RFC 1035]: https://www.rfc-editor.org/rfc/rfc1035
//! [RFC 2782]: https://www.rfc-editor.org/rfc/rfc2782

use ironldap_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};

const CTX: &str = "DnsMessage";
const HEADER_LEN: usize = 12;
const MAX_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const CLASS_IN: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_SRV: u16 = 33;
/// The response code of a name that does not exist.
const NAME_ERROR: u8 = 3;

/// Reads the name at `position` of `message`, from whose start pointers count, and moves behind it: labels with dots
/// between them, empty for the root. `None` when it is malformed. With `allow_dots`, a label may have a dot in it,
/// which then reads as two labels: names that identify a host must not.
pub fn read_name(message: &[u8], position: &mut usize, allow_dots: bool) -> Option<String> {
    let mut name = String::new();
    let mut cursor = *position;
    let mut end = None;
    loop {
        let start = cursor;
        let len = usize::from(*message.get(cursor)?);
        cursor += 1;
        if len == 0 {
            *position = end.unwrap_or(cursor);
            return Some(name);
        }
        if len & 0xC0 == 0xC0 {
            let target = (len & 0x3F) << 8 | usize::from(*message.get(cursor)?);
            end = end.or(Some(cursor + 1));
            // Only backwards: pointers in a row then end, and a loop with labels in it goes over the maximum length.
            if target >= start {
                return None;
            }
            cursor = target;
            continue;
        }
        if len > MAX_LABEL_LEN || name.len() + len >= MAX_NAME_LEN {
            return None;
        }
        let label = message.get(cursor..cursor + len)?;
        let label = core::str::from_utf8(label).ok()?;
        if label.contains('\0') || (!allow_dots && label.contains('.')) {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        cursor += len;
    }
}

/// Writes a name without compression. An empty label, one over 63 bytes or a name over 255 is an error.
pub fn write_name(dst: &mut Vec<u8>, name: &str) -> EncodeResult<()> {
    let start = dst.len();
    for label in name.split('.').filter(|_| !name.is_empty()) {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|len| (1..=MAX_LABEL_LEN).contains(&usize::from(*len)))
            .ok_or_else(|| EncodeError::invalid_field(CTX, "name", format!("not a domain name: {name}")))?;
        dst.push(len);
        dst.extend_from_slice(label.as_bytes());
    }
    dst.push(0);
    if dst.len() - start > MAX_NAME_LEN {
        return Err(EncodeError::invalid_field(CTX, "name", "domain name too long"));
    }
    Ok(())
}

/// A server of a service ([RFC 2782]).
///
/// [RFC 2782]: https://www.rfc-editor.org/rfc/rfc2782
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    /// The name of the server.
    pub target: String,
    pub port: u16,
    /// Servers with the lowest value go first.
    pub priority: u16,
    /// The share of the clients that a server gets among those of its priority.
    pub weight: u16,
}

/// A query for the SRV records of a name such as `_ldap._tcp.dc._msdcs.example.com`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvQuery {
    name: String,
    message: Vec<u8>,
}

/// What the response to a query says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvResponse {
    /// The records; none when the name has none, or does not exist.
    pub records: Vec<SrvRecord>,
    /// The response was cut to fit a datagram: ask again over TCP.
    pub truncated: bool,
}

impl SrvQuery {
    /// `id` tells the response from others: draw it at random, so that nobody can answer in the server's place
    /// without seeing the query.
    pub fn new(id: u16, name: &str) -> EncodeResult<Self> {
        let name = name.strip_suffix('.').unwrap_or(name);
        let [high, low] = id.to_be_bytes();
        // Recursion desired, one question.
        let mut message = vec![high, low, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        write_name(&mut message, name)?;
        message.extend_from_slice(&TYPE_SRV.to_be_bytes());
        message.extend_from_slice(&CLASS_IN.to_be_bytes());
        Ok(Self {
            name: name.to_owned(),
            message,
        })
    }

    /// The bytes to send: as they are in a datagram, behind their length (two bytes, big-endian) over TCP.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Whether `message` answers this query, not another: its ID and its question are the same.
    pub fn is_answered_by(&self, message: &[u8]) -> bool {
        let mut position = HEADER_LEN;
        message.len() >= self.message.len()
            && message[..2] == self.message[..2]
            && message[2] & 0x80 != 0
            && message[4..6] == [0, 1]
            && read_name(message, &mut position, false).is_some_and(|name| name.eq_ignore_ascii_case(&self.name))
            && message[position..].starts_with(&self.message[self.message.len() - 4..])
    }

    /// Reads the response, which must be one ([`Self::is_answered_by`]). An error code of the server, such as a
    /// refusal, is an error.
    pub fn read(&self, message: &[u8]) -> DecodeResult<SrvResponse> {
        if !self.is_answered_by(message) {
            return Err(DecodeError::invalid_field(
                CTX,
                "question",
                "the answer to another query",
            ));
        }
        let code = message[3] & 0xF;
        if code != 0 && code != NAME_ERROR {
            let reason = format!("the DNS server refused the query for {}: code {code}", self.name);
            return Err(DecodeError::invalid_field(CTX, "code", reason));
        }
        if message[2] & 0x02 != 0 {
            return Ok(SrvResponse {
                records: Vec::new(),
                truncated: true,
            });
        }
        let (aliases, records) = answers(message)
            .ok_or_else(|| DecodeError::invalid_field(CTX, "answers", format!("malformed, for {}", self.name)))?;

        // The records of the name, or of what it is an alias of.
        let mut owners = vec![self.name.as_str()];
        let mut index = 0;
        while let Some(owner) = owners.get(index).copied() {
            for (alias, target) in &aliases {
                if alias.eq_ignore_ascii_case(owner) && !owners.iter().any(|known| known.eq_ignore_ascii_case(target)) {
                    owners.push(target);
                }
            }
            index += 1;
        }
        let is_owned = |name: &str| owners.iter().any(|owner| owner.eq_ignore_ascii_case(name));
        let records = records
            .iter()
            // An empty target says that there is no such service.
            .filter(|(owner, record)| is_owned(owner) && !record.target.is_empty())
            .map(|(_, record)| record.clone())
            .collect();
        Ok(SrvResponse {
            records,
            truncated: false,
        })
    }
}

/// Names and what they are aliases of; names and their SRV records.
type Answers = (Vec<(String, String)>, Vec<(String, SrvRecord)>);

fn answers(message: &[u8]) -> Option<Answers> {
    let u16_at = |at: usize| Some(u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]));
    let mut position = HEADER_LEN;
    read_name(message, &mut position, false)?;
    position += 4;
    let (mut aliases, mut records) = (Vec::new(), Vec::new());
    for _ in 0..u16_at(6)? {
        // The owner, type, class, time to live, and length of the data.
        let owner = read_name(message, &mut position, false)?;
        let kind = u16_at(position)?;
        let is_internet = u16_at(position + 2)? == CLASS_IN;
        let len = usize::from(u16_at(position + 8)?);
        position += 10;
        let end = position + len;
        if end > message.len() {
            return None;
        }
        if is_internet && kind == TYPE_CNAME {
            aliases.push((
                owner,
                read_name(message, &mut position, false).filter(|_| position == end)?,
            ));
        } else if is_internet && kind == TYPE_SRV {
            let (priority, weight, port) = (u16_at(position)?, u16_at(position + 2)?, u16_at(position + 4)?);
            position += 6;
            let target = read_name(message, &mut position, false).filter(|_| position == end)?;
            records.push((
                owner,
                SrvRecord {
                    target,
                    port,
                    priority,
                    weight,
                },
            ));
        }
        position = end;
    }
    Some((aliases, records))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "_ldap._tcp.dc._msdcs.example.com";

    #[test]
    fn names_that_loop() {
        let messages: [&[u8]; 9] = [
            &[0xC0, 0],
            &[1, b'a', 0xC0, 0],
            &[0xC0, 2, 0],
            &[0xC0],
            &[3, b'a'],
            &[64],
            &[1, 0xC0, 0],
            &[1, 0, 0],
            &[],
        ];
        for message in messages {
            assert_eq!(read_name(message, &mut 0, true), None, "{message:?}");
        }
        // A dot in a label would show another host than the one DNS means.
        assert_eq!(read_name(b"\x03a.b\0", &mut 0, false), None);
        assert_eq!(read_name(b"\x03a.b\0", &mut 0, true).as_deref(), Some("a.b"));
        for name in ["a..b", ".", &"a".repeat(64), &["abcdefg"; 40].join(".")] {
            assert!(write_name(&mut Vec::new(), name).is_err(), "{name}");
        }
    }

    fn answer(query: &SrvQuery) -> Vec<u8> {
        let mut answer = query.message().to_vec();
        answer.extend([0xC0, 12, 0, 33, 0, 1, 0, 0, 0, 9, 0, 12, 0, 1, 0, 2, 1, 133]);
        answer.extend([3, b'd', b'c', b'1', 0xC0, 33]);
        answer[2] |= 0x80;
        answer[7] = 1;
        answer
    }

    #[test]
    fn malformed_answers() {
        let query = SrvQuery::new(7, &format!("{NAME}.")).unwrap();
        let answer = answer(&query);
        let expected = SrvRecord {
            target: String::from("dc1.example.com"),
            port: 389,
            priority: 1,
            weight: 2,
        };
        assert_eq!(query.read(&answer).unwrap().records, [expected]);
        for len in 0..answer.len() {
            assert!(query.read(&answer[..len]).is_err(), "{len}");
        }
        // Another ID, another name, another type; and no response.
        for index in [1, 14, 12 + NAME.len() + 3] {
            let mut other = answer.clone();
            other[index] ^= 1;
            assert!(!query.is_answered_by(&other), "{index}");
        }
        assert!(!query.is_answered_by(query.message()));
        // Every byte with every value: nothing panics.
        for index in 0..answer.len() {
            for value in 0..=u8::MAX {
                let mut mutated = answer.clone();
                mutated[index] = value;
                let _ = query.read(&mutated);
            }
        }
    }

    #[test]
    fn aliases_and_codes() {
        let query = SrvQuery::new(1, "a.example").unwrap();
        let mut answer = query.message().to_vec();
        answer[2] |= 0x80;
        answer[7] = 4;
        // An alias of an alias, in another order; a loop; and a record of a name nobody asked for.
        let mut record = |owner: &str, kind: u8, data: &[u8], name: &str| {
            write_name(&mut answer, owner).unwrap();
            let mut data = data.to_vec();
            write_name(&mut data, name).unwrap();
            answer.extend([0, kind, 0, 1, 0, 0, 0, 0, 0, u8::try_from(data.len()).unwrap()]);
            answer.extend(data);
        };
        record("b.example", 5, &[], "a.EXAMPLE");
        record("A.example", 5, &[], "b.example");
        record("b.example", 33, &[0, 0, 0, 0, 0, 9], "x.example");
        record("c.example", 33, &[0, 0, 0, 0, 0, 9], "y.example");
        let response = query.read(&answer).unwrap();
        assert_eq!(response.records.len(), 1);
        assert_eq!(response.records[0].target, "x.example");
        for (byte, value, truncated) in [(3, 3, false), (2, 0x82, true)] {
            let mut other = query.message().to_vec();
            other[2] |= 0x80;
            other[byte] = value;
            let response = query.read(&other).unwrap();
            assert_eq!((response.records.len(), response.truncated), (0, truncated));
        }
        answer[3] = 5;
        assert!(query.read(&answer).unwrap_err().to_string().contains("code 5"));
    }
}
