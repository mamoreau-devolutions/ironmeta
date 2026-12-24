//! Where a reader is in the channels of its query.

use core::fmt;
use core::str::FromStr;

/// The version of the text.
const VERSION: &str = "1";

/// The last event that was read of each channel of a query.
///
/// Its text ([`fmt::Display`], [`FromStr`]) is for the caller to store. It belongs to the server and the query that it comes
/// from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bookmark {
    /// The channel of the last event is the first.
    pub(crate) positions: Vec<Position>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Position {
    pub(crate) channel: String,
    /// 0 is before the oldest one.
    pub(crate) record: u64,
    /// The time of that event, as the server writes it: a log that starts its numbers again has another event there. Empty
    /// when it is not known.
    pub(crate) time: String,
}

impl Bookmark {
    /// Goes after an event.
    pub(crate) fn advance(&mut self, position: Position) {
        self.positions.retain(|p| p.channel != position.channel);
        self.positions.insert(0, position);
    }

    /// The `BookmarkList` of [MS-EVEN6] 2.2.14; `None` when there is nothing to say.
    pub(crate) fn to_xml(&self) -> Option<String> {
        if self.positions.is_empty() {
            return None;
        }
        let mut xml = "<BookmarkList>".to_owned();
        for (i, position) in self.positions.iter().enumerate() {
            let channel = position
                .channel
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('\'', "&apos;");
            let current = if i == 0 { " IsCurrent='true'" } else { "" };
            xml.push_str(&format!(
                "<Bookmark Channel='{channel}' RecordId='{}'{current}/>",
                position.record
            ));
        }
        xml.push_str("</BookmarkList>");
        Some(xml)
    }
}

/// No name of a channel has a `|`.
impl fmt::Display for Bookmark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(VERSION)?;
        for p in &self.positions {
            write!(f, "|{}|{}|{}", p.channel, p.record, p.time)?;
        }
        Ok(())
    }
}

impl FromStr for Bookmark {
    type Err = InvalidBookmark;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.split('|');
        if parts.next() != Some(VERSION) {
            return Err(InvalidBookmark);
        }
        let mut positions = Vec::new();
        while let Some(channel) = parts.next() {
            let (Some(record), Some(time)) = (parts.next(), parts.next()) else {
                return Err(InvalidBookmark);
            };
            positions.push(Position {
                channel: channel.to_owned(),
                record: record.parse().map_err(|_| InvalidBookmark)?,
                time: time.to_owned(),
            });
        }
        Ok(Self { positions })
    }
}

/// A text that is not one of a [`Bookmark`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidBookmark;

impl fmt::Display for InvalidBookmark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not the text of a bookmark")
    }
}

impl std::error::Error for InvalidBookmark {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_xml() {
        let mut bookmark = Bookmark::default();
        assert_eq!((bookmark.to_string().as_str(), bookmark.to_xml()), ("1", None));
        for (channel, record) in [("System", 1), ("A/Operational", 7), ("System", 2)] {
            bookmark.advance(Position {
                channel: channel.to_owned(),
                record,
                time: "2026-12-24T12:00:00.0000000Z".to_owned(),
            });
        }
        let text = bookmark.to_string();
        assert_eq!(
            text,
            "1|System|2|2026-12-24T12:00:00.0000000Z|A/Operational|7|2026-12-24T12:00:00.0000000Z"
        );
        assert_eq!(text.parse(), Ok(bookmark.clone()));
        assert_eq!(
            bookmark.to_xml().as_deref(),
            Some(
                "<BookmarkList><Bookmark Channel='System' RecordId='2' IsCurrent='true'/>\
                 <Bookmark Channel='A/Operational' RecordId='7'/></BookmarkList>"
            )
        );
        for wrong in ["", "2", "1|System", "1|System|x|", "1|System|-1|"] {
            assert_eq!(wrong.parse::<Bookmark>(), Err(InvalidBookmark), "{wrong}");
        }
    }
}
