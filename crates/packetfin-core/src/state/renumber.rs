//! The frames a two-pass read filter selected, and their output numbers.
//!
//! Pass one records which file frames the read filter accepts; pass two
//! replays exactly those frames and numbers them consecutively. Links to a
//! frame the filter rejected still print, at the position the frame would
//! have had.

/// Words of the selection bitmap covered by one rank-directory entry.
const RANK_BLOCK_WORDS: usize = 8;

/// The file frames a read filter accepted, and the numbers they display as.
///
/// Accepted frames are numbered consecutively, so a reference to a frame the
/// filter did not accept still takes the position it would have had
/// (`1 + accepted frames before it`).
///
/// The selection is a bitmap over file frame numbers with a cumulative count
/// before every block of [`RANK_BLOCK_WORDS`] words: about 1.1 bits per file
/// frame up to the last accepted one, whatever the share accepted. A capture
/// record is at least sixteen bytes, so the map stays below one percent of
/// the input it describes and needs no budget of its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RenumberMap {
    /// Bit `n - 1` is set when file frame `n` was accepted.
    words: Vec<u64>,
    /// Accepted frames before each block of words.
    ranks: Vec<u64>,
    count: u64,
    last: Option<u64>,
}

impl RenumberMap {
    /// Build a map from accepted file frame numbers in any order.
    pub fn new(accepted: impl IntoIterator<Item = u64>) -> Self {
        let mut numbers: Vec<u64> = accepted.into_iter().collect();
        numbers.sort_unstable();
        let mut map = Self::default();
        for number in numbers {
            map.push(number);
        }
        map
    }

    /// Accept the next file frame.
    ///
    /// Frames arrive in increasing order, as a recording pass reads them; a
    /// number at or below the last one, zero, or past the address space is
    /// ignored and `false` returned.
    pub fn push(&mut self, file_frame: u64) -> bool {
        if self.last.is_some_and(|last| file_frame <= last) {
            return false;
        }
        let Some((word, bit)) = bit_position(file_frame) else {
            return false;
        };
        if word >= self.words.len() {
            self.words.resize(word.saturating_add(1), 0);
        }
        // Blocks from the previous last one up to this frame's start with
        // every frame accepted so far.
        let block = word / RANK_BLOCK_WORDS;
        if block >= self.ranks.len() {
            self.ranks.resize(block.saturating_add(1), self.count);
        }
        if let Some(slot) = self.words.get_mut(word) {
            *slot |= 1_u64 << bit;
        }
        self.count = self.count.saturating_add(1);
        self.last = Some(file_frame);
        true
    }

    /// Whether the read filter accepted file frame `file_frame`.
    pub fn contains(&self, file_frame: u64) -> bool {
        bit_position(file_frame)
            .and_then(|(word, bit)| Some(self.words.get(word)? & (1_u64 << bit) != 0))
            .unwrap_or(false)
    }

    /// The number of accepted frames.
    pub fn len(&self) -> u64 {
        self.count
    }

    /// Whether no frame was accepted.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The last accepted file frame.
    pub fn last(&self) -> Option<u64> {
        self.last
    }

    /// The displayed number for a one-based file frame number.
    pub fn output(&self, file_frame: u32) -> u32 {
        let before = self.accepted_before(u64::from(file_frame));
        u32::try_from(before).unwrap_or(u32::MAX).saturating_add(1)
    }

    /// The number of accepted frames below `file_frame`.
    fn accepted_before(&self, file_frame: u64) -> u64 {
        let Some((word, bit)) = bit_position(file_frame) else {
            return if file_frame == 0 { 0 } else { self.count };
        };
        let block = word / RANK_BLOCK_WORDS;
        let Some(&base) = self.ranks.get(block) else {
            return self.count;
        };
        let block_start = block.saturating_mul(RANK_BLOCK_WORDS);
        let whole: u64 = self
            .words
            .get(block_start..word.min(self.words.len()))
            .unwrap_or_default()
            .iter()
            .map(|word| u64::from(word.count_ones()))
            .sum();
        let partial = self.words.get(word).map_or(0, |word| {
            u64::from((word & ((1_u64 << bit) - 1)).count_ones())
        });
        base.saturating_add(whole).saturating_add(partial)
    }
}

/// The word and bit holding one-based file frame `file_frame`.
fn bit_position(file_frame: u64) -> Option<(usize, u32)> {
    let index = usize::try_from(file_frame.checked_sub(1)?).ok()?;
    Some((index / 64, u32::try_from(index % 64).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renumbering_counts_only_accepted_frames_before_the_reference() {
        let map = RenumberMap::new([2, 4]);
        assert_eq!(map.output(1), 1);
        assert_eq!(map.output(2), 1);
        assert_eq!(map.output(3), 2);
        assert_eq!(map.output(4), 2);
        assert_eq!(map.output(5), 3);
    }

    #[test]
    fn renumbering_counts_across_rank_blocks() {
        // Every third frame across several directory blocks, then one frame
        // far past the last block.
        let accepted: Vec<u64> = (1..=3_000).filter(|number| number % 3 == 0).collect();
        let far = 1_u64 << 20;
        let map = RenumberMap::new(accepted.iter().copied().chain([far]));
        assert_eq!(map.len(), 1_001);
        assert_eq!(map.last(), Some(far));
        for number in 1..=3_001_u32 {
            let before = u32::try_from((1..number).filter(|n| n % 3 == 0).count()).unwrap_or(0);
            assert_eq!(map.output(number), before + 1, "frame {number}");
            assert_eq!(map.contains(u64::from(number)), number % 3 == 0);
        }
        assert_eq!(map.output(u32::try_from(far).unwrap_or(0)), 1_001);
        assert_eq!(map.output(u32::MAX), 1_002);
        assert!(map.contains(far));
        assert!(!map.contains(0));
    }

    #[test]
    fn a_selection_takes_frames_once_and_in_order() {
        let mut map = RenumberMap::default();
        assert!(!map.push(0), "frame numbers are one-based");
        assert!(map.push(1));
        assert!(map.push(70));
        assert!(!map.push(70), "a repeated frame is not accepted twice");
        assert!(!map.push(5), "frames arrive in order");
        assert_eq!(map.len(), 2);
        assert!(map.contains(70) && !map.contains(5));
    }

    #[test]
    fn frames_past_the_32_bit_range_keep_their_own_bit() {
        // A frame number is never narrowed: frame 2^32 + 1 has a bit of its
        // own instead of sharing the last 32-bit frame's.
        let high = u64::from(u32::MAX) + 2;
        assert_eq!(
            bit_position(high),
            usize::try_from(high - 1).ok().map(|index| (index / 64, 0))
        );
        assert_eq!(bit_position(u64::from(u32::MAX)), Some((67_108_863, 62)));
    }
}
