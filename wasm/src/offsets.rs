//! Byte offsets (sbpl spans) to UTF-16 offsets (JavaScript string indices).

use sbpl::Span;

/// A JS-side range: `[start, end)` in UTF-16 code units.
pub type Range = (u32, u32);

/// Maps every byte offset of a source string to its UTF-16 offset. Offsets
/// inside a multi-byte character map to that character's start.
pub struct Utf16Map {
    map: Vec<u32>,
}

impl Utf16Map {
    pub fn new(source: &str) -> Self {
        let mut map = Vec::with_capacity(source.len() + 1);
        let mut units = 0u32;
        for ch in source.chars() {
            for _ in 0..ch.len_utf8() {
                map.push(units);
            }
            units += ch.len_utf16() as u32;
        }
        map.push(units);
        Self { map }
    }

    pub fn offset(&self, byte: usize) -> u32 {
        self.map[byte.min(self.map.len() - 1)]
    }

    pub fn range(&self, span: Span) -> Range {
        (self.offset(span.start), self.offset(span.end))
    }

    /// Length of the source in UTF-16 code units.
    pub fn len(&self) -> u32 {
        *self.map.last().unwrap_or(&0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_multibyte_and_astral_characters() {
        let source = "aé😀b";
        let map = Utf16Map::new(source);
        assert_eq!(map.offset(0), 0);
        assert_eq!(map.offset(1), 1); // é starts
        assert_eq!(map.offset(3), 2); // 😀 starts
        assert_eq!(map.offset(7), 4); // b
        assert_eq!(map.len(), 5);
        assert_eq!(map.range(Span::new(1, 7)), (1, 4));
    }
}
