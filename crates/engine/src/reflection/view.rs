//! What a response reads as once the escapes in it are decoded, with where each byte came
//! from.
//!
//! Three kinds of escapes ([`Kind`]) are decoded, up to [`LAYERS`] times, in every order: a
//! value that went through encoders (a URL, in an HTML attribute, in a JSON string) comes back
//! as it was when they are undone last first, whatever it holds itself. A kind that has
//! nothing to decode ends its branch, so a response with escapes of one kind in one layer is
//! decoded once.

use zeroize::Zeroizing;

use super::Bytes;

/// How many layers of escapes are decoded.
pub(crate) const LAYERS: usize = 3;
/// The longest escape: a surrogate pair of JSON (`\uXXXX\uXXXX`).
const LONGEST_ESCAPE: usize = 12;
/// The most digits of a character reference: as many as the largest code point has.
const DECIMAL_DIGITS: usize = 7;
const HEX_DIGITS: usize = 6;

const _: () = assert!(LONGEST_ESCAPE > "&#;".len() + DECIMAL_DIGITS);

/// What writes an escape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `%41`, in either case.
    Percent,
    /// The escapes of a JSON string.
    Json,
    /// The character references of HTML and XML: the five names of XML, and numbers.
    Reference,
}

impl Kind {
    pub(crate) const ALL: [Self; 3] = [Self::Percent, Self::Json, Self::Reference];

    /// The byte every escape of this kind starts with.
    fn start(self) -> u8 {
        match self {
            Self::Percent => b'%',
            Self::Json => b'\\',
            Self::Reference => b'&',
        }
    }

    /// What the escape that `rest` starts with stands for, and its length.
    fn escape(self, rest: &[u8]) -> Option<(Text, usize)> {
        match (self, rest) {
            (Self::Percent, [b'%', hi, lo, ..]) => {
                hex_byte(*hi, *lo).map(|byte| (Text::byte(byte), 3))
            }
            (Self::Json, [b'\\', ..]) => json_escape(rest),
            (Self::Reference, [b'&', ..]) => reference(rest),
            _ => None,
        }
    }
}

/// Bytes as some layers read them.
#[derive(PartialEq)]
pub(crate) struct View {
    pub(crate) bytes: Bytes,
    /// The raw bytes each byte of `bytes` comes from, first and past the last; empty when
    /// they are the raw bytes themselves.
    spans: Vec<(u32, u32)>,
    /// How many bytes of `bytes` more raw bytes cannot change.
    settled: usize,
    /// Where the raw bytes start that more of them could change.
    settled_raw: usize,
}

impl View {
    /// The bytes as they came.
    pub(crate) fn raw(window: &[u8]) -> Self {
        Self {
            bytes: Zeroizing::new(window.to_vec()),
            spans: Vec::new(),
            settled: window.len(),
            settled_raw: window.len(),
        }
    }

    /// The bytes as they came and with every sequence of [`LAYERS`] kinds or fewer decoded; the
    /// first is the bytes as they came. Two sequences that read the same are one view.
    pub(crate) fn all(window: &[u8]) -> Vec<Self> {
        fn down(view: View, layers: usize, out: &mut Vec<View>) {
            let next: Vec<View> = if layers == 0 {
                Vec::new()
            } else {
                Kind::ALL.iter().filter_map(|k| view.decoded(*k)).collect()
            };
            if !out.contains(&view) {
                out.push(view);
            }
            for view in next {
                down(view, layers - 1, out);
            }
        }
        let mut out = Vec::new();
        down(Self::raw(window), LAYERS, &mut out);
        out
    }

    /// This view with the escapes of `kind` decoded once; `None` when there are none, and none
    /// that more bytes could complete.
    fn decoded(&self, kind: Kind) -> Option<Self> {
        let from = &self.bytes;
        let first = memchr::memchr(kind.start(), from)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(from.len()));
        let mut spans = Vec::with_capacity(from.len());
        // An escape could still be cut in the last bytes.
        let cut_from = from.len().saturating_sub(LONGEST_ESCAPE - 1);
        let mut settled = None;
        let mut i = 0;
        while let Some(&byte) = from.get(i) {
            let starts = i >= first && byte == kind.start();
            if settled.is_none() && ((starts && i >= cut_from) || i >= self.settled) {
                settled = Some((bytes.len(), self.span(i).0));
            }
            let rest = from.get(i..).unwrap_or_default();
            if starts && let Some((text, used)) = kind.escape(rest) {
                if settled.is_none() && i + used > self.settled {
                    settled = Some((bytes.len(), self.span(i).0));
                }
                let (start, end) = self.raw_span(i, used);
                bytes.extend_from_slice(text.as_slice());
                spans.resize(bytes.len(), (narrow(start), narrow(end)));
                i += used;
            } else {
                let (start, end) = self.span(i);
                bytes.push(byte);
                spans.push((narrow(start), narrow(end)));
                i += 1;
            }
        }
        let (settled, settled_raw) = settled.unwrap_or((bytes.len(), self.settled_raw));
        if bytes.len() == from.len() && settled == self.settled {
            return None;
        }
        Some(Self {
            bytes,
            spans,
            settled,
            settled_raw,
        })
    }

    /// The raw bytes byte `at` comes from.
    fn span(&self, at: usize) -> (usize, usize) {
        if self.spans.is_empty() {
            (at, at + 1)
        } else {
            let (start, end) = self.spans.get(at).copied().unwrap_or_default();
            (wide(start), wide(end))
        }
    }

    /// The raw bytes the `len` bytes from `at` come from.
    pub(crate) fn raw_span(&self, at: usize, len: usize) -> (usize, usize) {
        (self.span(at).0, self.span(at + len.saturating_sub(1)).1)
    }

    /// Where the raw bytes of byte `at` start; past the settled bytes, where those start that
    /// could change.
    pub(crate) fn raw_at(&self, at: usize) -> usize {
        if at >= self.settled {
            self.settled_raw
        } else {
            self.span(at).0
        }
    }

    /// The bytes more raw bytes cannot change.
    pub(crate) fn settled(&self) -> &[u8] {
        self.bytes.get(..self.settled).unwrap_or_default()
    }

    /// The first byte that comes from raw bytes past `raw`.
    pub(crate) fn first_past(&self, raw: usize) -> usize {
        if self.spans.is_empty() {
            raw.min(self.bytes.len())
        } else {
            self.spans.partition_point(|&(_, end)| wide(end) <= raw)
        }
    }
}

impl View {
    /// The last place at or before `raw` where a token of this view starts or ends.
    fn boundary(&self, raw: usize) -> usize {
        let next = self.first_past(raw);
        if self.spans.is_empty() || next >= self.bytes.len() {
            raw
        } else {
            self.span(next).0.min(raw)
        }
    }
}

/// Offsets in a window, which is far below 4 GiB, in half the room.
fn narrow(at: usize) -> u32 {
    u32::try_from(at).unwrap_or(u32::MAX)
}

fn wide(at: u32) -> usize {
    usize::try_from(at).unwrap_or(usize::MAX)
}

/// Where the raw bytes can be cut so that whatever ends after `end` (the end of what more bytes
/// cannot change, without one) and is at most `longest` bytes long in any view stays whole, and
/// a decoding that starts there goes on in step with this one. It
/// depends on the length of the secrets, never on what they are.
pub(crate) fn cut_before(views: &[View], end: Option<usize>, longest: usize) -> usize {
    let mut cut = views
        .iter()
        .map(|view| {
            let until = end.map_or(view.settled, |end| view.first_past(end).min(view.settled));
            view.raw_at(until.saturating_sub(longest.saturating_sub(1)))
        })
        .min()
        .unwrap_or(0);
    // Not inside an escape of any view.
    loop {
        let whole = views.iter().fold(cut, |cut, view| view.boundary(cut));
        if whole == cut {
            return cut;
        }
        cut = whole;
    }
}

/// `from` with the escapes of `kind` decoded once, or `None` when it holds none.
fn decode(from: &[u8], kind: Kind) -> Option<Bytes> {
    let mut next = memchr::memchr(kind.start(), from)?;
    let mut out = Zeroizing::new(Vec::with_capacity(from.len()));
    let mut i = 0;
    loop {
        out.extend_from_slice(from.get(i..next).unwrap_or_default());
        let rest = from.get(next..).unwrap_or_default();
        if let Some((text, used)) = kind.escape(rest) {
            out.extend_from_slice(text.as_slice());
            i = next + used;
        } else {
            out.push(kind.start());
            i = next + 1;
        }
        let rest = from.get(i..).unwrap_or_default();
        match memchr::memchr(kind.start(), rest) {
            Some(at) => next = i + at,
            None => {
                out.extend_from_slice(rest);
                break;
            }
        }
    }
    (out.len() < from.len()).then_some(out)
}

/// Whether `test` holds for `bytes` as they are or with any sequence of [`LAYERS`] kinds or
/// fewer decoded.
pub(crate) fn any(bytes: &[u8], test: &dyn Fn(&[u8]) -> bool) -> bool {
    fn down(bytes: &[u8], layers: usize, test: &dyn Fn(&[u8]) -> bool) -> bool {
        test(bytes)
            || (layers > 0
                && Kind::ALL.iter().any(|kind| {
                    decode(bytes, *kind).is_some_and(|next| down(&next, layers - 1, test))
                }))
    }
    down(bytes, LAYERS, test)
}

/// What one escape stands for: at most the four bytes of a character.
struct Text {
    bytes: [u8; 4],
    len: usize,
}

impl Text {
    fn byte(byte: u8) -> Self {
        Self {
            bytes: [byte, 0, 0, 0],
            len: 1,
        }
    }

    fn char(c: char) -> Self {
        let mut bytes = [0; 4];
        let len = c.encode_utf8(&mut bytes).len();
        Self { bytes, len }
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    let digit = |b: u8| char::from(b).to_digit(16);
    u8::try_from(digit(hi)? * 16 + digit(lo)?).ok()
}

/// The JSON string escape that `rest` starts with.
fn json_escape(rest: &[u8]) -> Option<(Text, usize)> {
    let simple = match rest.get(1)? {
        b @ (b'"' | b'\\' | b'/') => *b,
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'u' => {
            let high = number(rest.get(2..6)?, 16)?;
            if (0xd800..0xdc00).contains(&high)
                && let Some([b'\\', b'u', digits @ ..]) = rest.get(6..12)
                && let Some(low) = number(digits, 16)
                && (0xdc00..0xe000).contains(&low)
            {
                let code = 0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00);
                return char::from_u32(code).map(|c| (Text::char(c), 12));
            }
            return char::from_u32(high).map(|c| (Text::char(c), 6));
        }
        _ => return None,
    };
    Some((Text::byte(simple), 2))
}

/// The character reference that `rest` starts with: one of the five names XML defines, or a
/// number.
fn reference(rest: &[u8]) -> Option<(Text, usize)> {
    let end = rest
        .iter()
        .take(LONGEST_ESCAPE - 1)
        .position(|b| *b == b';')?;
    let c = match rest.get(1..end)? {
        b"amp" => '&',
        b"lt" => '<',
        b"gt" => '>',
        b"quot" => '"',
        b"apos" => '\'',
        [b'#', b'x' | b'X', digits @ ..] if digits.len() <= HEX_DIGITS => {
            char::from_u32(number(digits, 16)?)?
        }
        [b'#', digits @ ..] if digits.len() <= DECIMAL_DIGITS => {
            char::from_u32(number(digits, 10)?)?
        }
        _ => return None,
    };
    Some((Text::char(c), end + 1))
}

fn number(digits: &[u8], radix: u32) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |number, digit| {
        let digit = char::from(*digit).to_digit(radix)?;
        number.checked_mul(radix)?.checked_add(digit)
    })
}
