//! One field value as a `-T fields` cell: the backslash escapes, the
//! spreadsheet formula guard of `-E escape_formulas` and the quoting of
//! `-E quote`.

use std::io::{self, Write};

use super::{FieldOutputOptions, FieldValues, Quote};

/// Escape a joined field value if it contains an escapable byte.
///
/// Values are formatted straight into their occurrence buffer. Only a value
/// that actually contains a byte needing an escape is copied through
/// `scratch`, so the common numeric and address values pay one scan and no
/// copy.
pub(super) fn escape_value(
    values: &mut FieldValues,
    scratch: &mut Vec<u8>,
    options: &FieldOutputOptions,
) {
    if !values.bytes.iter().any(|&byte| escapes(byte, options)) {
        return;
    }
    scratch.clear();
    scratch.reserve(values.bytes.len());
    for &byte in &values.bytes {
        push_escaped_byte(scratch, byte, options);
    }
    std::mem::swap(&mut values.bytes, scratch);
}

/// Whether a non-string value's rendered bytes can contain `separator`.
///
/// The fixed renderings use only decimal and lowercase hexadecimal digits,
/// `0x`, address and timestamp punctuation, and the words `True`, `False`,
/// `<MISSING>` and `<none>`. The ISO time renderings add the `+` offset
/// sign and the `Z` zone suffix (`IsoTime` and `IsoTimeZ`). String values
/// are always scanned for escapes, and a separator outside this set cannot
/// occur in any other rendering, so those values skip the scan entirely.
pub(super) fn fixed_values_may_contain(separator: u8) -> bool {
    matches!(
        separator,
        b'0'..=b'9'
            | b'a'..=b'f'
            | b'x'
            | b':'
            | b'.'
            | b'-'
            | b'+'
            | b'Z'
            | b'<'
            | b'>'
            | b'M'
            | b'I'
            | b'S'
            | b'N'
            | b'G'
            | b'T'
            | b'F'
            | b'r'
            | b'u'
            | b'l'
            | b's'
            | b'o'
            | b'n'
    )
}

/// Whether a rendered byte needs a backslash escape.
///
/// `-E escape=y` escapes the C control characters. A backslash is doubled
/// whenever escaping is on or values are unquoted; with `-E escape=n` and a
/// quote character it stays literal. The separator is escaped whenever
/// values are unquoted.
pub(super) fn escapes(byte: u8, options: &FieldOutputOptions) -> bool {
    (options.escape
        && matches!(
            byte,
            b'\x07' | b'\x08' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r'
        ))
        || (byte == b'\\' && (options.escape || options.quote == Quote::None))
        || (byte == options.separator && options.quote == Quote::None)
}

/// Append one byte to `out`, applying the field-output escaping rules.
fn push_escaped_byte(out: &mut Vec<u8>, byte: u8, options: &FieldOutputOptions) {
    if options.escape {
        let code = match byte {
            b'\x07' => Some(b'a'),
            b'\x08' => Some(b'b'),
            b'\t' => Some(b't'),
            b'\n' => Some(b'n'),
            b'\x0b' => Some(b'v'),
            b'\x0c' => Some(b'f'),
            b'\r' => Some(b'r'),
            _ => None,
        };
        if let Some(code) = code {
            out.push(b'\\');
            out.push(code);
            return;
        }
    }
    if byte == b'\\' && (options.escape || options.quote == Quote::None) {
        out.push(b'\\');
        out.push(byte);
        return;
    }
    if byte == options.separator && options.quote == Quote::None {
        out.push(b'\\');
        out.push(byte);
        return;
    }
    out.push(byte);
}

/// Whether a spreadsheet would evaluate a cell as a formula: its first
/// byte after any leading spaces is `=`, `+`, `-` or `@`. The check covers
/// the whole cell, so only its first occurrence counts.
pub(super) fn reads_as_formula(cell: &[u8]) -> bool {
    cell.iter()
        .find(|&&byte| byte != b' ')
        .is_some_and(|byte| matches!(byte, b'=' | b'+' | b'-' | b'@'))
}

/// The prefix `-E escape_formulas` puts before a formula cell. Unquoted
/// cells escape an apostrophe separator, so the prefix is escaped like the
/// cell's own bytes and cannot start a new column.
pub(super) fn formula_prefix(options: &FieldOutputOptions) -> &'static [u8] {
    if escapes(b'\'', options) {
        b"\\'"
    } else {
        b"'"
    }
}

/// Write one field value after `prefix`, duplicating any quote byte either
/// contains, so a prefix sits inside the quotes.
pub(super) fn write_value(
    writer: &mut impl Write,
    prefix: &[u8],
    bytes: &[u8],
    quote: Quote,
) -> io::Result<()> {
    let Some(quote) = quote.byte() else {
        writer.write_all(prefix)?;
        return writer.write_all(bytes);
    };
    writer.write_all(&[quote])?;
    for text in [prefix, bytes] {
        let mut parts = text.split(|&byte| byte == quote);
        if let Some(first) = parts.next() {
            writer.write_all(first)?;
        }
        for part in parts {
            writer.write_all(&[quote, quote])?;
            writer.write_all(part)?;
        }
    }
    writer.write_all(&[quote])
}

#[cfg(test)]
mod tests {
    use packetfin_core::Value;

    use super::{
        FieldOutputOptions, Quote, escapes, fixed_values_may_contain, formula_prefix,
        reads_as_formula, write_value,
    };

    #[test]
    fn fixed_value_renderings_only_need_scans_for_listed_separators() {
        use packetfin_core::Timestamp;
        use packetfin_core::fields::Display;

        let values = [
            Value::Uint8(0xab),
            Value::Uint16(0),
            Value::Uint24(0xabc),
            Value::Uint32(u32::MAX),
            Value::Uint64(u64::MAX),
            Value::Int8(-1),
            Value::Int16(i16::MIN),
            Value::Int32(-123),
            Value::Int64(i64::MIN),
            Value::Boolean(true),
            Value::Boolean(false),
            Value::None,
            Value::Missing,
            Value::Ethernet([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            Value::Eui64([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0, 1]),
            Value::Ipv4([1, 2, 3, 4]),
            Value::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            Value::Ipv6([0xff; 16]),
            Value::bytes(vec![]),
            Value::bytes(vec![0xab, 0xcd]),
            Value::AbsoluteTime(Timestamp {
                seconds: -1,
                nanos: 999_999_999,
            }),
        ];
        let displays = [
            Display::Decimal,
            Display::DecHex,
            Display::Hex,
            Display::HexDec,
            Display::Oui,
            Display::PortTcp,
            Display::PortUdp,
            Display::Boolean8,
            Display::Boolean12,
            Display::Boolean16,
            Display::Boolean32,
            Display::None,
            Display::BaseNone,
            Display::IsoTime,
            Display::IsoTimeZ,
        ];
        for value in &values {
            for display in displays {
                let rendered = value.formatted(display).to_string();
                for separator in 0..=u8::MAX {
                    if fixed_values_may_contain(separator) {
                        continue;
                    }
                    let options = FieldOutputOptions {
                        separator,
                        ..FieldOutputOptions::default()
                    };
                    assert!(
                        !rendered.bytes().any(|byte| escapes(byte, &options)),
                        "{value:?} as {display:?} contains an unlisted separator {separator}"
                    );
                }
            }
        }
    }

    #[test]
    fn formula_cells_are_recognised_by_their_first_byte() {
        for cell in [&b"=1+2"[..], b"+a", b"-1", b"@sum", b"  =x"] {
            assert!(reads_as_formula(cell), "{cell:?}");
        }
        for cell in [&b""[..], b"   ", b"a=b", b"'=x", b"0x0d", b"1,-2"] {
            assert!(!reads_as_formula(cell), "{cell:?}");
        }
    }

    #[test]
    fn a_formula_prefix_sits_inside_the_quotes() -> std::io::Result<()> {
        let mut out = Vec::new();
        write_value(&mut out, b"'", b"=a'b", Quote::Single)?;
        assert_eq!(out, b"'''=a''b'");
        out.clear();
        write_value(&mut out, b"'", b"=a\"b", Quote::Double)?;
        assert_eq!(out, b"\"'=a\"\"b\"");
        out.clear();
        write_value(&mut out, b"'", b"=a", Quote::None)?;
        assert_eq!(out, b"'=a");
        Ok(())
    }

    #[test]
    fn an_apostrophe_separator_escapes_the_formula_prefix() {
        let unquoted = FieldOutputOptions {
            separator: b'\'',
            ..FieldOutputOptions::default()
        };
        assert_eq!(formula_prefix(&unquoted), b"\\'");
        let quoted = FieldOutputOptions {
            quote: Quote::Double,
            ..unquoted
        };
        assert_eq!(formula_prefix(&quoted), b"'");
        assert_eq!(formula_prefix(&FieldOutputOptions::default()), b"'");
    }
}
