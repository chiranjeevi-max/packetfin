//! Bit fields: the masks a field reads from its word and the bit patterns
//! the detail view prints before such a field.

use super::{Display, FieldDef, FieldType, true_false_name};
use crate::tree::{Field, FieldParent, Range, Value};

/// The bits of a `bits`-wide value under `mask`, most significant first:
/// `0` or `1` for a bit inside the mask and `.` outside it, in groups of
/// four counted from the most significant bit, so `bit_pattern(0x05, 0x7f,
/// 8)` is `.000 0101` and the 6-bit `bit_pattern(0x08, 0x08, 6)` is
/// `..1. ..`. A width over 64 bits shows the bits above 64 as outside.
pub fn bit_pattern(value: u64, mask: u64, bits: usize) -> String {
    let mut pattern = String::with_capacity(bits.saturating_add(bits / 4));
    for (printed, bit) in (0..bits).rev().enumerate() {
        if printed > 0 && printed % 4 == 0 {
            pattern.push(' ');
        }
        let bit_mask = u32::try_from(bit)
            .ok()
            .and_then(|shift| 1_u64.checked_shl(shift))
            .unwrap_or(0);
        pattern.push(match (mask & bit_mask != 0, value & bit_mask != 0) {
            (false, _) => '.',
            (true, true) => '1',
            (true, false) => '0',
        });
    }
    pattern
}

impl FieldDef {
    /// The width in bits of the word a masked field is read from: the width
    /// a boolean display names, otherwise the width of the integer type.
    pub fn mask_width(&self) -> usize {
        match self.display {
            Display::Boolean0 => 0,
            Display::Boolean6 => 6,
            Display::Boolean8 => 8,
            Display::Boolean12 => 12,
            Display::Boolean16 => 16,
            Display::Boolean24 => 24,
            Display::Boolean32 => 32,
            _ => match self.field_type {
                FieldType::Uint16 | FieldType::Int16 => 16,
                FieldType::Uint24 => 24,
                FieldType::Uint32 | FieldType::FrameNumber | FieldType::Int32 => 32,
                FieldType::Uint64 | FieldType::Int64 => 64,
                _ => 8,
            },
        }
    }

    /// This field's bits of `word`, the word it is read from, under its
    /// registered mask. A field without a mask owns none of the word's
    /// bits, so every position reads `.`.
    pub fn bit_pattern(&self, word: u64) -> String {
        bit_pattern(word, self.bitmask.unwrap_or(0), self.mask_width())
    }
}

/// Add the one-bit flag `definition` reads from `word`, shown as its bit
/// pattern, name and true or false word: `1... .... = Unicast flag: Unicast`.
pub(crate) fn add_flag_bit<'a>(
    parent: &'a mut impl FieldParent,
    definition: &'static FieldDef,
    range: Range,
    word: u64,
) -> &'a mut Field {
    let mask = definition.bitmask.unwrap_or(0);
    add_flag_bit_at(
        parent,
        definition,
        range,
        word,
        mask,
        definition.mask_width(),
    )
}

/// Add the unsigned field `definition` reads from `word` under its
/// registered mask: the masked bits shifted down to bit zero, shown as its
/// bit pattern, name and hex value with one digit for each four bits the
/// mask spans, so a two-bit field reads `11.. .... = Reserved: 0x3`.
///
/// Adds nothing when `definition` is not an unsigned integer field.
pub(crate) fn add_masked_hex<'a>(
    parent: &'a mut impl FieldParent,
    definition: &'static FieldDef,
    range: Range,
    word: u64,
) -> Option<&'a mut Field> {
    let mask = definition.bitmask.unwrap_or(0);
    let shift = mask.trailing_zeros();
    let value = (word & mask).checked_shr(shift).unwrap_or(0);
    let spanned = mask.checked_shr(shift).unwrap_or(0);
    let digits = usize::try_from(u64::BITS - spanned.leading_zeros())
        .unwrap_or(0)
        .div_ceil(4)
        .max(1);
    let field = parent.add_field(
        definition,
        range,
        Value::unsigned(definition.field_type, value)?,
    );
    field.showname = Some(format!(
        "{} = {}: 0x{value:0digits$x}",
        definition.bit_pattern(word),
        definition.name
    ));
    Some(field)
}

/// [`add_flag_bit`] for a flag at `mask` in a `width`-bit word, where a
/// layout puts it somewhere other than its registered position. A mask that
/// differs from the registered one is recorded on the field, so the
/// structured outputs read the bit the packet holds.
pub(crate) fn add_flag_bit_at<'a>(
    parent: &'a mut impl FieldParent,
    definition: &'static FieldDef,
    range: Range,
    word: u64,
    mask: u64,
    width: usize,
) -> &'a mut Field {
    let set = word & mask != 0;
    let (yes, no) = true_false_name(definition.abbrev).unwrap_or(("True", "False"));
    let field = parent.add_field(definition, range, Value::Boolean(set));
    field.showname = Some(format!(
        "{} = {}: {}",
        bit_pattern(word, mask, width),
        definition.name,
        if set { yes } else { no }
    ));
    if definition.bitmask != Some(mask) {
        field.mask_override = Some(mask);
    }
    field
}

#[cfg(test)]
mod tests {
    use super::bit_pattern;
    use crate::fields::{
        BFD_VERSION, DHCP_FLAGS_BC, DHCP_FLAGS_RESERVED, HTTP2_STREAMID, UNNAMED_CONTAINER,
    };

    #[test]
    fn bit_patterns_mark_the_masked_bits_in_groups_of_four() {
        assert_eq!(bit_pattern(0x85, 0x80, 8), "1... ....");
        assert_eq!(bit_pattern(0x05, 0x80, 8), "0... ....");
        assert_eq!(bit_pattern(0x85, 0x7f, 8), ".000 0101");
        assert_eq!(bit_pattern(0x8005, 0x7fff, 16), ".000 0000 0000 0101");
        assert_eq!(bit_pattern(0xffff_ffff, 0x8000_0000, 32).len(), 39);
        assert_eq!(bit_pattern(0, 0, 0), "");
        assert_eq!(bit_pattern(0x20, 0x20, 6), "1... ..");
        assert_eq!(bit_pattern(0x3d, 0x02, 6), ".... 0.");
        // Bits above 64 cannot be in a u64 mask.
        assert_eq!(bit_pattern(u64::MAX, u64::MAX, 68).get(..5), Some(".... "));
    }

    #[test]
    fn a_field_reads_its_registered_mask_at_its_word_width() {
        assert_eq!(DHCP_FLAGS_BC.mask_width(), 16);
        assert_eq!(DHCP_FLAGS_BC.bit_pattern(0x8005), "1... .... .... ....");
        assert_eq!(
            DHCP_FLAGS_RESERVED.bit_pattern(0x8005),
            ".000 0000 0000 0101"
        );
        assert_eq!(BFD_VERSION.bit_pattern(0x20), "001. ....");
        assert_eq!(HTTP2_STREAMID.mask_width(), 32);
        assert_eq!(UNNAMED_CONTAINER.bit_pattern(0xff), ".... ....");
    }
}
