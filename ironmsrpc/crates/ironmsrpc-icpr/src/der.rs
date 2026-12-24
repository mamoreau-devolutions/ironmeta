//! DER as far as this crate needs it: to find the certificates of a CMS and the fields of a request that others sent,
//! and to write the CMS of a request on behalf of someone. `picky` does the rest.

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const NULL: u8 = 0x05;
pub(crate) const OID: u8 = 0x06;
pub(crate) const UTF8_STRING: u8 = 0x0C;
pub(crate) const BMP_STRING: u8 = 0x1E;
pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
/// `[n]`, constructed.
pub(crate) const fn context(number: u8) -> u8 {
    0xA0 | number
}

/// The contents octets of object identifiers.
pub(crate) mod oid {
    /// 1.2.840.113549.1.7.1
    pub(crate) const DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, 1];
    /// 1.2.840.113549.1.7.2
    pub(crate) const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, 2];
    /// 1.2.840.113549.1.9.3
    pub(crate) const CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 3];
    /// 1.2.840.113549.1.9.4
    pub(crate) const MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 4];
    /// 1.2.840.113549.1.9.14
    pub(crate) const EXTENSION_REQUEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 14];
    /// 1.2.840.113549.1.1.1
    pub(crate) const RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1];
    /// 1.2.840.10045.4.3.4
    #[cfg(feature = "server")]
    pub(crate) const ECDSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 4];
    /// 1.2.840.10045.3.1.7
    pub(crate) const P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7];
    /// 1.3.132.0.34
    pub(crate) const P384: &[u8] = &[0x2B, 0x81, 4, 0, 0x22];
    /// 1.3.132.0.35
    pub(crate) const P521: &[u8] = &[0x2B, 0x81, 4, 0, 0x23];
    /// 2.16.840.1.101.3.4.2.1
    pub(crate) const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
    /// 2.16.840.1.101.3.4.2.2
    pub(crate) const SHA384: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2];
    /// 2.16.840.1.101.3.4.2.3
    pub(crate) const SHA512: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3];
    /// 2.5.29.17
    pub(crate) const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
    /// 1.3.6.1.4.1.311.20.2.3
    pub(crate) const PRINCIPAL_NAME: &[u8] = &[0x2B, 6, 1, 4, 1, 0x82, 0x37, 20, 2, 3];
    /// 1.3.6.1.4.1.311.13.2.1
    pub(crate) const NAME_VALUE_PAIR: &[u8] = &[0x2B, 6, 1, 4, 1, 0x82, 0x37, 13, 2, 1];
    /// 1.3.6.1.4.1.311.20.2, the extension with the name of a template.
    pub(crate) const TEMPLATE_NAME: &[u8] = &[0x2B, 6, 1, 4, 1, 0x82, 0x37, 20, 2];
    /// 1.3.6.1.4.1.311.21.7, the extension with the identifier of a template.
    pub(crate) const TEMPLATE_ID: &[u8] = &[0x2B, 6, 1, 4, 1, 0x82, 0x37, 21, 7];
}

/// One element.
#[derive(Clone, Copy)]
pub(crate) struct Element<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    /// With its tag and length.
    pub(crate) whole: &'a [u8],
}

/// Reads elements one after the other. `None` for what is not DER, or not there.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn any(&mut self) -> Option<Element<'a>> {
        let (&tag, rest) = self.0.split_first()?;
        // Tags of more than one byte are used nowhere here.
        if tag & 0x1F == 0x1F {
            return None;
        }
        let (&first, rest) = rest.split_first()?;
        let (length, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let (bytes, rest) = rest.split_at_checked(usize::from(first & 0x7F))?;
            if bytes.is_empty() || bytes.len() > 4 {
                return None;
            }
            let length = bytes.iter().fold(0u32, |length, byte| length << 8 | u32::from(*byte));
            (usize::try_from(length).ok()?, rest)
        };
        let (content, rest) = rest.split_at_checked(length)?;
        let whole = self.0.get(..self.0.len() - rest.len())?;
        self.0 = rest;
        Some(Element { tag, content, whole })
    }

    /// The next element, which must have this tag.
    pub(crate) fn expect(&mut self, tag: u8) -> Option<Element<'a>> {
        self.any().filter(|element| element.tag == tag)
    }

    /// The next element if it has this tag; it stays otherwise.
    pub(crate) fn optional(&mut self, tag: u8) -> Option<Element<'a>> {
        (self.0.first() == Some(&tag)).then(|| self.any())?
    }

    /// What is in the next element, which must have this tag.
    pub(crate) fn enter(&mut self, tag: u8) -> Option<Self> {
        self.expect(tag).map(|element| Self(element.content))
    }
}

/// An element with this content, given in parts.
pub(crate) fn element(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];
    match u8::try_from(length) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let bytes = length.to_be_bytes();
            let bytes: Vec<u8> = bytes.into_iter().skip_while(|byte| *byte == 0).collect();
            #[expect(clippy::cast_possible_truncation, reason = "a usize has at most 8 bytes")]
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// A `SET OF`, whose elements DER sorts.
pub(crate) fn set_of(tag: u8, mut elements: Vec<Vec<u8>>) -> Vec<u8> {
    elements.sort();
    element(tag, &elements.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

/// The fields of a certificate that this crate looks at, with their tags.
pub(crate) struct CertificateFields<'a> {
    pub(crate) serial: &'a [u8],
    pub(crate) issuer: &'a [u8],
    pub(crate) subject: &'a [u8],
    /// The bits of the public key, without its algorithm.
    pub(crate) key: &'a [u8],
}

impl<'a> CertificateFields<'a> {
    pub(crate) fn read(certificate: &'a [u8]) -> Option<Self> {
        let mut outer = Reader::new(certificate);
        let mut tbs = outer.enter(SEQUENCE)?.enter(SEQUENCE)?;
        if !outer.is_empty() {
            return None;
        }
        let _version = tbs.optional(context(0));
        let serial = tbs.expect(INTEGER)?.whole;
        let _algorithm = tbs.expect(SEQUENCE)?;
        let issuer = tbs.expect(SEQUENCE)?.whole;
        let _validity = tbs.expect(SEQUENCE)?;
        let subject = tbs.expect(SEQUENCE)?.whole;
        Some(Self {
            serial,
            issuer,
            subject,
            key: public_key(tbs)?,
        })
    }
}

/// The bits of the `SubjectPublicKeyInfo` that comes next.
fn public_key(mut reader: Reader<'_>) -> Option<&[u8]> {
    let mut info = reader.enter(SEQUENCE)?;
    let _algorithm = info.expect(SEQUENCE)?;
    Some(info.expect(BIT_STRING)?.content)
}

/// The fields of a PKCS #10.
pub(crate) struct Pkcs10Fields<'a> {
    pub(crate) key: &'a [u8],
    /// The contents of the attributes, one after the other.
    pub(crate) attributes: Reader<'a>,
}

impl<'a> Pkcs10Fields<'a> {
    pub(crate) fn read(request: &'a [u8]) -> Option<Self> {
        let mut outer = Reader::new(request);
        let mut request = outer.enter(SEQUENCE)?;
        let mut info = request.enter(SEQUENCE)?;
        let _algorithm = request.expect(SEQUENCE)?;
        let _signature = request.expect(BIT_STRING)?;
        if !outer.is_empty() {
            return None;
        }
        let _version = info.expect(INTEGER)?;
        let _subject = info.expect(SEQUENCE)?;
        let key = public_key(info)?;
        let _key_info = info.expect(SEQUENCE)?;
        let attributes = match info.optional(context(0)) {
            Some(attributes) => Reader::new(attributes.content),
            None if info.is_empty() => Reader::new(&[]),
            None => return None,
        };
        Some(Self { key, attributes })
    }
}

/// The fields of a CMS `SignedData`.
pub(crate) struct SignedDataFields<'a> {
    pub(crate) content_type: &'a [u8],
    pub(crate) content: Option<&'a [u8]>,
    /// Each with its tag. What is not an X.509 certificate is left out.
    pub(crate) certificates: Vec<&'a [u8]>,
    /// What is in the `SET` of signers.
    pub(crate) signers: Reader<'a>,
}

impl<'a> SignedDataFields<'a> {
    pub(crate) fn read(cms: &'a [u8]) -> Option<Self> {
        let mut info = Reader::new(cms).enter(SEQUENCE)?;
        if info.expect(OID)?.content != oid::SIGNED_DATA {
            return None;
        }
        let mut data = info.enter(context(0))?.enter(SEQUENCE)?;
        let _version = data.expect(INTEGER)?;
        let _digests = data.expect(SET)?;
        let mut encapsulated = data.enter(SEQUENCE)?;
        let content_type = encapsulated.expect(OID)?.content;
        let content = match encapsulated.optional(context(0)) {
            Some(content) => Some(Reader::new(content.content).expect(OCTET_STRING)?.content),
            None => None,
        };
        let mut certificates = Vec::new();
        if let Some(set) = data.optional(context(0)) {
            let mut set = Reader::new(set.content);
            while !set.is_empty() {
                let choice = set.any()?;
                if choice.tag == SEQUENCE {
                    certificates.push(choice.whole);
                }
            }
        }
        let _crls = data.optional(context(1));
        Some(Self {
            content_type,
            content,
            certificates,
            signers: data.enter(SET)?,
        })
    }
}

/// An object identifier with dots.
pub(crate) fn oid_text(content: &[u8]) -> Option<String> {
    let mut arcs = Vec::new();
    let mut arc = 0u64;
    for byte in content {
        arc = arc.checked_mul(0x80)? | u64::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (arc / 40).min(2);
                arcs.push(first);
                arc -= first * 40;
            }
            arcs.push(arc);
            arc = 0;
        }
    }
    let ended = content.last().is_some_and(|byte| byte & 0x80 == 0);
    let text = arcs.iter().map(u64::to_string).collect::<Vec<_>>().join(".");
    ended.then_some(text)
}

/// The text of a `BMPString`.
pub(crate) fn bmp_text(content: &[u8]) -> Option<String> {
    let (units, []) = content.as_chunks::<2>() else {
        return None;
    };
    String::from_utf16(&units.iter().map(|unit| u16::from_be_bytes(*unit)).collect::<Vec<_>>()).ok()
}
