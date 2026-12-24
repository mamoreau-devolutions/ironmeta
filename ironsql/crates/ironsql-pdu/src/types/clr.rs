//! The text of the CLR types of SQL Server, as their `ToString()` gives it on the server ([MS-SSCLRT]).

use core::fmt::Write as _;
use core::ops::Range;

use ironsql_core::{DecodeError, DecodeResult, ReadCursor};

/// The text of a `geometry`, `geography` or `hierarchyid` value, as `ToString()` gives it on the server, such as
/// `POINT (1 2)` or `/1/3/`. `None` for any other type, whose format only its assembly knows.
///
/// Coordinates below 1E-13 or above 1E+30 may differ in their 17th digit: a few of the server's are not exact.
///
/// `type_name` is [`UdtInfo::type_name`](super::UdtInfo::type_name), and `value` the bytes of the value.
pub fn clr_text(type_name: &str, value: &[u8]) -> DecodeResult<Option<String>> {
    match type_name.to_ascii_lowercase().as_str() {
        "geometry" => Shapes::decode(value, false)?.text().map(Some),
        "geography" => Shapes::decode(value, true)?.text().map(Some),
        "hierarchyid" => hierarchy_text(value).map(Some),
        _ => Ok(None),
    }
}

const SPATIAL: &str = "spatial value";
const HIERARCHY: &str = "hierarchyid";

/// The encodings of the numbers of a path: the prefix, the least value, and the bits that follow, where `x` is one of the
/// value, and the others are constant.
const PATTERNS: [(&str, i64, &str); 13] = [
    (
        "000100",
        -281_479_271_682_120,
        "xxxxxxxxxxxxxx0xxxxxxxxxxxxxxxxxxxxx0xxxxxx0xxx0x1xxx",
    ),
    ("000101", -4_294_971_464, "xxxxxxxxxxxxxxxxxxx0xxxxxx0xxx0x1xxx"),
    ("000110", -4168, "xxxxx0xxx0x1xxx"),
    ("0010", -72, "xx0x1xxx"),
    ("00111", -8, "xxx"),
    ("01", 0, "xx"),
    ("100", 4, "xx"),
    ("101", 8, "xxx"),
    ("110", 16, "xx0x1xxx"),
    ("1110", 80, "xxx0xxx0x1xxx"),
    ("11110", 1104, "xxxxx0xxx0x1xxx"),
    ("111110", 5200, "xxxxxxxxxxxxxxxxxxx0xxxxxx0xxx0x1xxx"),
    (
        "111111",
        4_294_972_496,
        "xxxxxxxxxxxxxx0xxxxxxxxxxxxxxxxxxxxx0xxxxxx0xxx0x1xxx",
    ),
];

fn hierarchy_text(value: &[u8]) -> DecodeResult<String> {
    let invalid = || DecodeError::invalid_field(HIERARCHY, "path", "not a sequence of numbers");
    let end = value.len() * 8;
    let bit = |at: usize| value.get(at / 8).is_some_and(|byte| byte & (0x80 >> (at % 8)) != 0);
    // Zeros fill the last byte: every number has a bit set.
    let end = (0..end).rev().find(|&at| bit(at)).map_or(0, |last| last + 1);
    let matches = |at: usize, bits: &str| bits.bytes().zip(at..).all(|(b, at)| bit(at) == (b == b'1'));

    let mut text = String::from("/");
    let mut at = 0;
    while at < end {
        let (prefix, least, pattern) = PATTERNS
            .into_iter()
            .find(|(prefix, ..)| matches(at, prefix))
            .ok_or_else(invalid)?;
        at += prefix.len();
        let mut offset = 0;
        for expected in pattern.bytes() {
            match expected {
                b'x' => offset = offset << 1 | i64::from(bit(at)),
                _ if bit(at) != (expected == b'1') => return Err(invalid()),
                _ => {}
            }
            at += 1;
        }
        // A number followed by a dot is stored as the next one.
        let last = bit(at);
        at += 1;
        if at > end {
            return Err(invalid());
        }
        let number = least + offset - i64::from(!last);
        let _ = write!(text, "{number}{}", if last { '/' } else { '.' });
    }
    if text.ends_with('.') {
        return Err(invalid());
    }
    Ok(text)
}

/// A decoded `geometry` or `geography`.
struct Shapes {
    points: Vec<[f64; 2]>,
    /// Empty when no point has any; NaN for those without.
    z: Vec<f64>,
    m: Vec<f64>,
    figures: Vec<Figure>,
    shapes: Vec<Shape>,
    segments: Vec<u8>,
}

struct Figure {
    kind: FigureKind,
    points: Range<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FigureKind {
    Lines,
    Arcs,
    Segments,
}

struct Shape {
    parent: Option<usize>,
    figures: Range<usize>,
    kind: u8,
}

const POINT: u8 = 1;
const LINE_STRING: u8 = 2;
const MULTI_POINT: u8 = 4;
const COLLECTION: u8 = 7;
const NAMES: [&str; 11] = [
    "POINT",
    "LINESTRING",
    "POLYGON",
    "MULTIPOINT",
    "MULTILINESTRING",
    "MULTIPOLYGON",
    "GEOMETRYCOLLECTION",
    "CIRCULARSTRING",
    "COMPOUNDCURVE",
    "CURVEPOLYGON",
    "FULLGLOBE",
];

fn invalid(field: &'static str, reason: &'static str) -> DecodeError {
    DecodeError::invalid_field(SPATIAL, field, reason)
}

/// Reads a count of items of `size` bytes, which must be there.
fn count(src: &mut ReadCursor<'_>, size: usize) -> DecodeResult<usize> {
    usize::try_from(src.read_u32()?)
        .ok()
        .filter(|count| count.checked_mul(size).is_some_and(|len| len <= src.remaining().len()))
        .ok_or_else(|| invalid("count", "more than the value holds"))
}

/// Turns the starts of items into ranges that end where the next one starts, or at `end`. `None` is an empty item.
fn ranges(starts: &[Option<usize>], end: usize) -> DecodeResult<Vec<Range<usize>>> {
    let mut end = end;
    let mut ranges = starts
        .iter()
        .rev()
        .map(|start| {
            let start = start.unwrap_or(end);
            if start > end {
                return Err(invalid("offset", "out of order"));
            }
            Ok(start..core::mem::replace(&mut end, start))
        })
        .collect::<DecodeResult<Vec<_>>>()?;
    ranges.reverse();
    Ok(ranges)
}

/// Reads an offset, where -1 is none.
fn offset(src: &mut ReadCursor<'_>) -> DecodeResult<Option<usize>> {
    match src.read_i32()? {
        -1 => Ok(None),
        offset => usize::try_from(offset)
            .map(Some)
            .map_err(|_| invalid("offset", "negative")),
    }
}

impl Shapes {
    fn decode(value: &[u8], geography: bool) -> DecodeResult<Self> {
        const HAS_Z: u8 = 0x01;
        const HAS_M: u8 = 0x02;
        const SINGLE_POINT: u8 = 0x08;
        const SINGLE_LINE: u8 = 0x10;

        let mut src = ReadCursor::new(value);
        let _srid = src.read_i32()?;
        let version = src.read_u8()?;
        if !matches!(version, 1 | 2) {
            return Err(invalid("version", "unknown"));
        }
        let properties = src.read_u8()?;
        let single = match properties & (SINGLE_POINT | SINGLE_LINE) {
            0 => None,
            SINGLE_POINT => Some((1, POINT)),
            SINGLE_LINE => Some((2, LINE_STRING)),
            _ => return Err(invalid("properties", "both a point and a line")),
        };
        let len = match single {
            Some((len, _)) => len,
            None => count(&mut src, 16)?,
        };
        let mut points = Vec::new();
        for _ in 0..len {
            let (first, second) = (read_f64(&mut src)?, read_f64(&mut src)?);
            // A geography has the latitude first, but not in its text.
            points.push(if geography { [second, first] } else { [first, second] });
        }
        let mut measures = |flag: u8| -> DecodeResult<Vec<f64>> {
            let len = if properties & flag == 0 { 0 } else { len };
            (0..len).map(|_| read_f64(&mut src)).collect()
        };
        let (z, m) = (measures(HAS_Z)?, measures(HAS_M)?);

        let (figures, shapes, segments) = match single {
            Some((len, kind)) => (
                vec![Figure {
                    kind: FigureKind::Lines,
                    points: 0..len,
                }],
                vec![Shape {
                    parent: None,
                    figures: 0..1,
                    kind,
                }],
                Vec::new(),
            ),
            None => {
                let figures = decode_figures(&mut src, version, len)?;
                let shapes = decode_shapes(&mut src, figures.len())?;
                let segments = if src.remaining().is_empty() {
                    Vec::new()
                } else {
                    let len = count(&mut src, 1)?;
                    src.read_slice(len)?.to_vec()
                };
                (figures, shapes, segments)
            }
        };
        if !src.remaining().is_empty() {
            return Err(invalid("length", "bytes after the end"));
        }
        Ok(Self {
            points,
            z,
            m,
            figures,
            shapes,
            segments,
        })
    }

    fn text(&self) -> DecodeResult<String> {
        let mut out = String::new();
        let mut segments = self.segments.iter().copied();
        // The shapes around the current one, each with whether it already has a part.
        let mut open: Vec<(usize, bool)> = Vec::new();
        for (index, shape) in self.shapes.iter().enumerate() {
            while let Some(&(around, has_parts)) = open.last() {
                if shape.parent == Some(around) {
                    break;
                }
                open.pop();
                out.push_str(if has_parts { ")" } else { "EMPTY" });
            }
            let named = match open.last_mut() {
                Some((around, has_parts)) => {
                    out.push_str(if *has_parts { ", " } else { "(" });
                    *has_parts = true;
                    self.shapes.get(*around).is_none_or(|around| around.kind == COLLECTION)
                }
                None if index == 0 && shape.parent.is_none() => true,
                None => return Err(invalid("shape", "without a parent")),
            };
            if named {
                let name = NAMES
                    .get(usize::from(shape.kind).wrapping_sub(1))
                    .ok_or_else(|| invalid("shape", "of an unknown type"))?;
                out.push_str(name);
                if *name == "FULLGLOBE" {
                    continue;
                }
                out.push(' ');
            }
            if matches!(shape.kind, MULTI_POINT..=COLLECTION) {
                open.push((index, false));
            } else {
                self.shape(&mut out, shape, &mut segments)?;
            }
        }
        for (_, has_parts) in open.into_iter().rev() {
            out.push_str(if has_parts { ")" } else { "EMPTY" });
        }
        Ok(out)
    }

    /// The figures of a shape that is not made of others.
    fn shape(&self, out: &mut String, shape: &Shape, segments: &mut impl Iterator<Item = u8>) -> DecodeResult<()> {
        const POLYGON: u8 = 3;
        const CURVE_POLYGON: u8 = 10;

        let figures = self.figures.get(shape.figures.clone()).unwrap_or_default();
        let polygon = matches!(shape.kind, POLYGON | CURVE_POLYGON);
        if figures.is_empty() {
            out.push_str("EMPTY");
            return Ok(());
        }
        if !polygon && figures.len() != 1 {
            return Err(invalid("shape", "of more than one figure"));
        }
        if polygon {
            out.push('(');
        }
        for (i, figure) in figures.iter().enumerate() {
            if i != 0 {
                out.push_str(", ");
            }
            if polygon {
                // The name of a ring that is not made of lines.
                out.push_str(match figure.kind {
                    FigureKind::Lines => "",
                    FigureKind::Arcs => "CIRCULARSTRING ",
                    FigureKind::Segments => "COMPOUNDCURVE ",
                });
            }
            if figure.kind == FigureKind::Segments {
                self.segments(out, figure.points.clone(), segments)?;
            } else {
                self.points(out, figure.points.clone());
            }
        }
        if polygon {
            out.push(')');
        }
        Ok(())
    }

    /// A compound curve: runs of lines and of arcs, each from the last point of the one before.
    fn segments(
        &self,
        out: &mut String,
        points: Range<usize>,
        segments: &mut impl Iterator<Item = u8>,
    ) -> DecodeResult<()> {
        const LINE: u8 = 0;
        const ARC: u8 = 1;
        const FIRST_LINE: u8 = 2;
        const FIRST_ARC: u8 = 3;

        out.push('(');
        let mut start = points.start;
        let mut at = start;
        let mut run = None;
        while at + 1 < points.end {
            let (arc, first) = match segments.next() {
                Some(LINE) => (false, false),
                Some(ARC) => (true, false),
                Some(FIRST_LINE) => (false, true),
                Some(FIRST_ARC) => (true, true),
                _ => return Err(invalid("segment", "missing or of an unknown type")),
            };
            if first || run != Some(arc) {
                if run.is_some() {
                    self.points(out, start..at + 1);
                    out.push_str(", ");
                }
                if arc {
                    out.push_str("CIRCULARSTRING ");
                }
                run = Some(arc);
                start = at;
            }
            at += if arc { 2 } else { 1 };
        }
        if run.is_none() || at + 1 != points.end {
            return Err(invalid("segment", "that does not end with its figure"));
        }
        self.points(out, start..at + 1);
        out.push(')');
        Ok(())
    }

    fn points(&self, out: &mut String, range: Range<usize>) {
        out.push('(');
        for at in range.clone() {
            if at != range.start {
                out.push_str(", ");
            }
            let [x, y] = self.points.get(at).copied().unwrap_or_default();
            push_number(out, x);
            out.push(' ');
            push_number(out, y);
            let measure = |of: &[f64]| of.get(at).copied().filter(|value| !value.is_nan());
            let (z, m) = (measure(&self.z), measure(&self.m));
            match z {
                Some(z) => {
                    out.push(' ');
                    push_number(out, z);
                }
                None if m.is_some() => out.push_str(" NULL"),
                None => {}
            }
            if let Some(m) = m {
                out.push(' ');
                push_number(out, m);
            }
        }
        out.push(')');
    }
}

fn read_f64(src: &mut ReadCursor<'_>) -> DecodeResult<f64> {
    src.read_array().map(f64::from_le_bytes)
}

fn decode_figures(src: &mut ReadCursor<'_>, version: u8, points: usize) -> DecodeResult<Vec<Figure>> {
    let len = count(src, 5)?;
    let mut kinds = Vec::with_capacity(len);
    let mut starts = Vec::with_capacity(len);
    for _ in 0..len {
        // In version 1, 2 is an exterior ring.
        kinds.push(match (version, src.read_u8()?) {
            (1, 0..=2) | (_, 0 | 1) => FigureKind::Lines,
            (2, 2) => FigureKind::Arcs,
            (2, 3) => FigureKind::Segments,
            _ => return Err(invalid("figure", "of an unknown type")),
        });
        starts.push(offset(src)?);
    }
    let figures = kinds.into_iter().zip(ranges(&starts, points)?);
    Ok(figures.map(|(kind, points)| Figure { kind, points }).collect())
}

fn decode_shapes(src: &mut ReadCursor<'_>, figures: usize) -> DecodeResult<Vec<Shape>> {
    let len = count(src, 9)?;
    let mut heads = Vec::with_capacity(len);
    let mut starts = Vec::with_capacity(len);
    for _ in 0..len {
        let parent = offset(src)?;
        starts.push(offset(src)?);
        heads.push((parent, src.read_u8()?));
    }
    let shapes = heads.into_iter().zip(ranges(&starts, figures)?);
    Ok(shapes
        .map(|((parent, kind), figures)| Shape { parent, figures, kind })
        .collect())
}

/// Writes a number as .NET Framework does ("R"): 15 digits when they are enough, else 17.
fn push_number(out: &mut String, value: f64) {
    if value == 0.0 {
        // Also for -0.
        out.push('0');
        return;
    }
    if !value.is_finite() {
        out.push_str(match value {
            f64::INFINITY => "Infinity",
            f64::NEG_INFINITY => "-Infinity",
            _ => "NaN",
        });
        return;
    }
    let mut precision = 15;
    let mut digits = format!("{value:.14e}");
    if digits.parse() != Ok(value) {
        precision = 17;
        digits = format!("{value:.16e}");
    }
    let (mantissa, exponent) = digits.split_once('e').unwrap_or((&digits, "0"));
    let exponent: i32 = exponent.parse().unwrap_or_default();
    let (sign, mantissa) = mantissa.strip_prefix('-').map_or(("", mantissa), |rest| ("-", rest));
    let mantissa = mantissa.replace('.', "");
    let mantissa = mantissa.trim_end_matches('0');
    out.push_str(sign);
    let (whole, fraction) = mantissa.split_at(1);
    if exponent >= precision || exponent < -4 {
        out.push_str(whole);
        if !fraction.is_empty() {
            let _ = write!(out, ".{fraction}");
        }
        let _ = write!(out, "E{}{:02}", if exponent < 0 { '-' } else { '+' }, exponent.abs());
        return;
    }
    let Ok(exponent) = usize::try_from(exponent) else {
        let zeros = usize::try_from(-exponent - 1).unwrap_or_default();
        let _ = write!(out, "0.{:0<zeros$}{mantissa}", "");
        return;
    };
    if mantissa.len() <= exponent + 1 {
        let _ = write!(out, "{mantissa:0<width$}", width = exponent + 1);
    } else {
        let (whole, fraction) = mantissa.split_at(exponent + 1);
        let _ = write!(out, "{whole}.{fraction}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values of SQL Server 2022, with what their `ToString()` gave there.
    const SAMPLES: &str = include_str!("../../test_data/clr_text.txt");

    fn samples() -> impl Iterator<Item = (&'static str, Vec<u8>, &'static str)> {
        SAMPLES.lines().map(|line| {
            let mut parts = line.splitn(3, '|');
            let (name, hex, text) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
            let digit = |c: u8| u8::try_from(char::from(c).to_digit(16).unwrap()).unwrap();
            let bytes = hex
                .as_bytes()
                .chunks(2)
                .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
                .collect();
            (name, bytes, text)
        })
    }

    #[test]
    fn text_is_that_of_the_server() {
        for (name, bytes, text) in samples() {
            assert_eq!(clr_text(name, &bytes).unwrap().as_deref(), Some(text));
        }
        assert_eq!(clr_text("mine", &[1]), Ok(None));
    }

    /// A value cut or changed anywhere is an error or some text, without a panic.
    #[test]
    fn damaged_values_are_errors() {
        for (name, bytes, text) in samples() {
            for at in 0..bytes.len() {
                if name != "hierarchyid" {
                    assert!(clr_text(name, &bytes[..at]).is_err(), "{text} cut at {at}");
                }
                for flip in [0x01, 0x80, 0xFF] {
                    let mut bytes = bytes.clone();
                    bytes[at] ^= flip;
                    let _ = clr_text(name, &bytes);
                }
            }
        }
        for bytes in [&[0x01][..], &[0x60], &[0x3F]] {
            assert!(clr_text("hierarchyid", bytes).is_err(), "{bytes:?}");
        }
    }

    /// Collections in collections, as deep as a value can have them.
    #[test]
    fn nesting_needs_no_stack() {
        const DEPTH: usize = 100_000;
        let mut bytes = vec![0, 0, 0, 0, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(&u32::try_from(DEPTH).unwrap().to_le_bytes());
        for parent in -1..i32::try_from(DEPTH).unwrap() - 1 {
            bytes.extend_from_slice(&parent.to_le_bytes());
            bytes.extend_from_slice(&(-1i32).to_le_bytes());
            bytes.push(COLLECTION);
        }
        let text = clr_text("geometry", &bytes).unwrap().unwrap();
        assert!(text.ends_with(&")".repeat(DEPTH - 1)));
    }
}
