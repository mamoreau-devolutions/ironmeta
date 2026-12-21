//! LZ77 match finding shared by the compressors: a hash of the next three bytes leads to a chain of earlier
//! positions with the same hash ([MS-XCA] 2.1.4.1).

const HASH_BITS: u32 = 15;
const NONE: u32 = u32::MAX;

/// How many earlier positions a search looks at: more finds longer matches, slower.
const MAX_CHAIN: usize = 24;

/// Finds earlier occurrences of the bytes at a position.
pub(super) struct Matcher<'a> {
    data: &'a [u8],
    head: Vec<u32>,
    prev: Vec<u32>,
    /// Positions below this are in the hash chains.
    inserted: usize,
}

impl<'a> Matcher<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            head: vec![NONE; 1 << HASH_BITS],
            prev: vec![NONE; data.len()],
            inserted: 0,
        }
    }

    fn hash(&self, pos: usize) -> usize {
        let value =
            u32::from(self.data[pos]) | u32::from(self.data[pos + 1]) << 8 | u32::from(self.data[pos + 2]) << 16;
        (value.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
    }

    /// Adds every position before `pos` to the chains.
    pub(super) fn insert_until(&mut self, pos: usize) {
        let last = self.data.len().saturating_sub(2);
        while self.inserted < pos.min(last) {
            let hash = self.hash(self.inserted);
            self.prev[self.inserted] = self.head[hash];
            self.head[hash] = u32::try_from(self.inserted).unwrap_or(NONE);
            self.inserted += 1;
        }
        self.inserted = self.inserted.max(pos);
    }

    /// The longest match (length, distance) for the bytes at `pos`, at least 3 bytes long, at most `max_len` long
    /// and ending before `end`, from at most `max_distance` bytes back and not before `floor`.
    pub(super) fn find(
        &mut self,
        pos: usize,
        end: usize,
        max_len: usize,
        max_distance: usize,
        floor: usize,
    ) -> Option<(usize, usize)> {
        self.insert_until(pos);
        if pos + 3 > end {
            return None;
        }
        let limit = (end - pos).min(max_len);
        let mut candidate = self.head[self.hash(pos)];
        let mut best: Option<(usize, usize)> = None;
        for _ in 0..MAX_CHAIN {
            if candidate == NONE {
                break;
            }
            let start = candidate as usize;
            let distance = pos - start;
            if start < floor || distance > max_distance {
                break;
            }
            let len = self.data[start..]
                .iter()
                .zip(&self.data[pos..pos + limit])
                .take_while(|(a, b)| a == b)
                .count();
            if len >= 3 && best.is_none_or(|(best_len, _)| len > best_len) {
                best = Some((len, distance));
                if len == limit {
                    break;
                }
            }
            candidate = self.prev[start];
        }
        best
    }
}
