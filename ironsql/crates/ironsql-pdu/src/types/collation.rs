//! COLLATION rule and code page resolution ([MS-TDS] 2.2.5.1.2).

use encoding_rs::Encoding;
use ironsql_core::{DecodeResult, ReadCursor, WriteBuf};

/// A SQL Server collation, as carried on the wire (5 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Collation {
    /// LCID (20 bits), ColFlags (8 bits) and Version (4 bits).
    pub info: u32,
    pub sort_id: u8,
}

impl Default for Collation {
    /// `SQL_Latin1_General_CP1_CI_AS`, the SQL Server default.
    fn default() -> Self {
        Self {
            info: 0x00D0_0409,
            sort_id: 52,
        }
    }
}

/// The code page used to encode single-byte (non-Unicode) character data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodePage {
    Utf8,
    /// A Windows code page and its encoding, when supported.
    Windows(u16),
}

impl Collation {
    const UTF8_FLAG: u32 = 1 << 26;

    /// A raw collation (all zero), meaning "use the server default".
    pub const RAW: Self = Self { info: 0, sort_id: 0 };

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let info = src.read_u32()?;
        let sort_id = src.read_u8()?;
        Ok(Self { info, sort_id })
    }

    pub fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u32(self.info);
        dst.write_u8(self.sort_id);
    }

    pub fn from_bytes(bytes: [u8; 5]) -> Self {
        Self {
            info: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            sort_id: bytes[4],
        }
    }

    pub fn to_bytes(self) -> [u8; 5] {
        let info = self.info.to_le_bytes();
        [info[0], info[1], info[2], info[3], self.sort_id]
    }

    pub fn lcid(&self) -> u32 {
        self.info & 0x000F_FFFF
    }

    pub fn is_utf8(&self) -> bool {
        self.info & Self::UTF8_FLAG != 0
    }

    pub fn ignore_case(&self) -> bool {
        self.info & (1 << 20) != 0
    }

    pub fn is_binary(&self) -> bool {
        self.info & (3 << 24) != 0
    }

    /// Resolves the code page of the collation, as `COLLATIONPROPERTY(name, 'CodePage')` does.
    pub fn code_page(&self) -> CodePage {
        if self.is_utf8() {
            return CodePage::Utf8;
        }
        if self.sort_id != 0
            && let Some(cp) = sort_id_code_page(self.sort_id)
        {
            return CodePage::Windows(cp);
        }
        CodePage::Windows(lcid_code_page(self.lcid()))
    }

    /// Decodes character data in this collation's code page, replacing invalid sequences.
    pub fn decode_text(&self, data: &[u8]) -> String {
        match self.code_page() {
            CodePage::Windows(437) => decode_oem(data, CP437),
            CodePage::Windows(850) => decode_oem(data, CP850),
            CodePage::Utf8 => encoding_rs::UTF_8.decode_without_bom_handling(data).0.into_owned(),
            CodePage::Windows(cp) => code_page_encoding(cp).decode_without_bom_handling(data).0.into_owned(),
        }
    }

    /// Encodes text in this collation's code page; `None` when a character is not in it.
    pub fn encode_text(&self, text: &str) -> Option<Vec<u8>> {
        let encoding = match self.code_page() {
            CodePage::Windows(437) => return encode_oem(text, CP437),
            CodePage::Windows(850) => return encode_oem(text, CP850),
            CodePage::Utf8 => encoding_rs::UTF_8,
            CodePage::Windows(cp) => code_page_encoding(cp),
        };
        let (bytes, _, had_errors) = encoding.encode(text);
        (!had_errors).then(|| bytes.into_owned())
    }
}

/// Bytes 0x80 to 0xFF of OEM code page 437, which the WHATWG encodings lack: the `SQL_*_CP437_*` collations.
const CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»\
                     ░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀\
                     αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{A0}";

/// Bytes 0x80 to 0xFF of OEM code page 850: the `SQL_*_CP850_*` collations, `SQL_AltDiction_*` among others.
const CP850: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»\
                     ░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀\
                     ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{AD}±‗¾¶§÷¸°¨·¹³²■\u{A0}";

fn decode_oem(data: &[u8], high: &str) -> String {
    let high: Vec<char> = high.chars().collect();
    data.iter()
        .map(|&byte| match byte.checked_sub(0x80) {
            None => char::from(byte),
            Some(index) => high
                .get(usize::from(index))
                .copied()
                .unwrap_or(char::REPLACEMENT_CHARACTER),
        })
        .collect()
}

fn encode_oem(text: &str, high: &str) -> Option<Vec<u8>> {
    text.chars()
        .map(|c| {
            if c.is_ascii() {
                return u8::try_from(c).ok();
            }
            let index = high.chars().position(|other| other == c)?;
            u8::try_from(index + 0x80).ok()
        })
        .collect()
}

/// Maps a Windows code page to its encoding.
pub(crate) fn code_page_encoding(cp: u16) -> &'static Encoding {
    match cp {
        874 => encoding_rs::WINDOWS_874,
        932 => encoding_rs::SHIFT_JIS,
        936 => encoding_rs::GBK,
        949 => encoding_rs::EUC_KR,
        950 => encoding_rs::BIG5,
        1250 => encoding_rs::WINDOWS_1250,
        1251 => encoding_rs::WINDOWS_1251,
        1253 => encoding_rs::WINDOWS_1253,
        1254 => encoding_rs::WINDOWS_1254,
        1255 => encoding_rs::WINDOWS_1255,
        1256 => encoding_rs::WINDOWS_1256,
        1257 => encoding_rs::WINDOWS_1257,
        1258 => encoding_rs::WINDOWS_1258,
        65001 => encoding_rs::UTF_8,
        _ => encoding_rs::WINDOWS_1252,
    }
}

/// Code page for SQL sort orders (non-zero `SortId`).
fn sort_id_code_page(sort_id: u8) -> Option<u16> {
    Some(match sort_id {
        30..=34 => 437,
        40..=44 | 49 | 55..=61 => 850,
        50..=54 | 71..=75 | 183..=186 | 210..=217 => 1252,
        80..=96 => 1250,
        104..=108 => 1251,
        112..=114 | 120..=122 | 124 => 1253,
        128..=130 => 1254,
        136..=138 => 1255,
        144..=146 => 1256,
        152..=160 => 1257,
        192 | 193 | 200 => 932,
        194 | 195 | 201 => 949,
        196 | 197 | 202 => 950,
        198 | 199 | 203 => 936,
        204..=206 => 874,
        _ => return None,
    })
}

/// Code page for Windows collations (`SortId` 0), from the LCID's language.
fn lcid_code_page(lcid: u32) -> u16 {
    let lang = lcid & 0xFFFF;
    match lang {
        // Chinese variants.
        0x0804 | 0x1004 => return 936,
        0x0404 | 0x0C04 | 0x1404 => return 950,
        // Serbian / Bosnian (Cyrillic).
        0x0C1A | 0x1C1A | 0x201A | 0x301A => return 1251,
        // Azeri and Uzbek (Cyrillic).
        0x082C | 0x0843 => return 1251,
        _ => {}
    }
    match lang & 0x03FF {
        0x01 | 0x20 | 0x29 | 0x8C | 0x80 => 1256,
        0x02 | 0x19 | 0x22 | 0x23 | 0x2F | 0x3F | 0x40 | 0x44 | 0x50 | 0x6D | 0x85 => 1251,
        0x05 | 0x0E | 0x15 | 0x18 | 0x1A | 0x1B | 0x1C | 0x24 | 0x42 => 1250,
        0x08 => 1253,
        0x0D => 1255,
        0x11 => 932,
        0x12 => 949,
        0x1E => 874,
        0x1F | 0x2C | 0x43 => 1254,
        0x25..=0x27 => 1257,
        0x2A => 1258,
        _ => 1252,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_collation_is_cp1252() {
        let c = Collation::default();
        assert_eq!(c.to_bytes(), [0x09, 0x04, 0xD0, 0x00, 0x34]);
        assert_eq!(c.code_page(), CodePage::Windows(1252));
        assert!(c.ignore_case());
    }

    #[test]
    fn windows_collations() {
        // Japanese_CI_AS.
        let c = Collation {
            info: 0x00D0_0411,
            sort_id: 0,
        };
        assert_eq!(c.code_page(), CodePage::Windows(932));
        // Latin1_General_100_CI_AS_SC_UTF8.
        let c = Collation {
            info: 0x04D0_0409 | (2 << 28),
            sort_id: 0,
        };
        assert_eq!(c.code_page(), CodePage::Utf8);
    }

    /// Bytes of `varchar` data and their text, from SQL Server 2022 (`CAST(column AS nvarchar)`).
    #[test]
    fn oem_code_pages() {
        // SQL_Latin1_General_CP437_CI_AS and SQL_Latin1_General_CP850_CI_AS.
        let cp437 = Collation {
            info: 0x00D0_0409,
            sort_id: 32,
        };
        let cp850 = Collation {
            info: 0x00D0_0409,
            sort_id: 42,
        };
        let bytes = [b'A', 0x82, 0x9B, 0x9E, 0xB5, 0xD5, 0xE0, 0xEE, 0xFD, 0xFE, 0xFF];
        assert_eq!(cp437.decode_text(&bytes), "Aé¢₧╡╒αε²■\u{A0}");
        assert_eq!(cp850.decode_text(&bytes), "Aéø×ÁıÓ¯²■\u{A0}");
        let all: Vec<u8> = (0..=0xFF).collect();
        for collation in [cp437, cp850] {
            let text = collation.decode_text(&all);
            assert_eq!(text.chars().count(), 256);
            assert_eq!(collation.encode_text(&text).as_deref(), Some(all.as_slice()));
            // The euro sign came after both.
            assert_eq!(collation.encode_text("€"), None);
        }
    }

    /// `COLLATIONPROPERTY(name, 'CodePage')` of SQL Server 2022.
    #[test]
    fn turkmen_and_upper_sorbian() {
        let code_page = |lcid: u32| {
            Collation {
                info: 0x20D0_0000 | lcid,
                sort_id: 0,
            }
            .code_page()
        };
        assert_eq!(code_page(0x0442), CodePage::Windows(1250));
        assert_eq!(code_page(0x042E), CodePage::Windows(1252));
    }
}
