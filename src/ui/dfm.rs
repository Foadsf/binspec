//! Binary Delphi form files (`TPF0`), as `TWriter` streams them: the VCL and FireMonkey forms of
//! Delphi and C++Builder, and the LCL forms of Lazarus (LFM, LRS).
//!
//! A form is a tree of components. Each has a class, a name and a list of properties, of which
//! only those that differ from the default are stored. This module reads that format; `forms`
//! turns the result into the user interface model.

/// Nesting that no real form comes near, but a crafted file could use to exhaust the stack.
const MAX_DEPTH: usize = 64;

/// Components, properties and values that may be read from one file, over all its forms.
pub const BUDGET: usize = 2_000_000;

#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    /// `nil` or `Null`.
    Nil,
    Bool(bool),
    Int(i64),
    Real(f64),
    Text(String),
    /// An enumeration value, a colour, or the name of a component or method.
    Ident(String),
    Set(Vec<String>),
    List(Vec<Value<'a>>),
    /// Items of a `TCollection`, each with its own properties.
    Collection(Vec<Vec<(String, Value<'a>)>>),
    Binary(&'a [u8]),
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Component<'a> {
    pub class: String,
    pub name: String,
    /// Introduced by an ancestor form or frame; only the changes are stored.
    pub inherited: bool,
    /// A frame placed on a form.
    pub inline: bool,
    /// Place among the siblings, where that differs from the ancestor.
    pub position: Option<i64>,
    pub properties: Vec<(String, Value<'a>)>,
    pub children: Vec<Component<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// Offset from the start of the form's signature.
    pub offset: usize,
    pub what: &'static str,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at offset {:#x}", self.what, self.offset)
    }
}

/// What could be read; with an error, the part before it.
#[derive(Debug)]
pub struct Parsed<'a> {
    pub root: Component<'a>,
    /// Bytes read, with the signature.
    pub len: usize,
    pub error: Option<Error>,
}

impl<'a> Component<'a> {
    pub fn get(&self, name: &str) -> Option<&Value<'a>> {
        self.properties.iter().find(|p| p.0.eq_ignore_ascii_case(name)).map(|p| &p.1)
    }
}

impl Value<'_> {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            Value::Real(r) if r.abs() < 1e15 => Some(r.round() as i64),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) | Value::Ident(s) => Some(s),
            _ => None,
        }
    }
}

/// Text in the code page of the program's author: UTF-8 if it is valid, else Windows-1252.
pub(crate) fn decode(b: &[u8]) -> String {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—',
        '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
    ];
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => b.iter().map(|&c| if (0x80..0xa0).contains(&c) { HIGH[c as usize - 0x80] } else { c as char }).collect(),
    }
}

/// An 80-bit x87 number, rounded to the nearest `f64`.
fn extended(b: &[u8; 10]) -> f64 {
    let mantissa = u64::from_le_bytes(b[..8].try_into().unwrap());
    let top = u16::from_le_bytes([b[8], b[9]]);
    let exponent = (top & 0x7fff) as i32;
    let value = if mantissa == 0 {
        0.0
    } else if exponent == 0x7fff {
        if mantissa << 1 == 0 {
            f64::INFINITY
        } else {
            f64::NAN
        }
    } else {
        // Powers of two are built from their bits: `powi` may differ between platforms.
        let mut n = (exponent.max(1) - 16383 - 63).clamp(-2200, 2200);
        let mut v = mantissa as f64;
        while n != 0 {
            let step = n.clamp(-1022, 1023);
            v *= f64::from_bits(((step + 1023) as u64) << 52);
            n -= step;
        }
        v
    };
    if top & 0x8000 != 0 {
        -value
    } else {
        value
    }
}

struct Reader<'a, 'b> {
    b: &'a [u8],
    pos: usize,
    budget: &'b mut usize,
    /// Free Pascal numbers its string and integer types differently from 21 on.
    fpc: bool,
}

impl<'a> Reader<'a, '_> {
    fn fail<T>(&self, what: &'static str) -> Result<T, Error> {
        Err(Error { offset: self.pos, what })
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        match self.pos.checked_add(n).and_then(|end| self.b.get(self.pos..end)) {
            Some(s) => {
                self.pos += n;
                Ok(s)
            }
            None => self.fail("the form ends too early"),
        }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    fn peek(&self) -> Result<u8, Error> {
        match self.b.get(self.pos) {
            Some(b) => Ok(*b),
            None => self.fail("the form ends too early"),
        }
    }

    fn spend(&mut self) -> Result<(), Error> {
        if *self.budget == 0 {
            return self.fail("the forms of this file are too large");
        }
        *self.budget -= 1;
        Ok(())
    }

    fn short(&mut self) -> Result<String, Error> {
        let n = self.byte()? as usize;
        Ok(decode(self.take(n)?))
    }

    /// A 32-bit count, followed by that many units of `unit` bytes.
    fn long(&mut self, unit: usize) -> Result<&'a [u8], Error> {
        let n = u32::from_le_bytes(self.array()?) as usize;
        match n.checked_mul(unit) {
            Some(n) => self.take(n),
            None => self.fail("the form ends too early"),
        }
    }

    fn wide(&mut self) -> Result<String, Error> {
        let units: Vec<u16> = self.long(2)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// Is the next value an integer of the kinds that `TWriter.WriteInteger` uses?
    fn at_integer(&self) -> Result<bool, Error> {
        Ok(matches!(self.peek()?, 2..=4))
    }

    fn integer(&mut self) -> Result<i64, Error> {
        match self.value(0)? {
            Value::Int(n) => Ok(n),
            _ => self.fail("a number was expected"),
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value<'a>, Error> {
        if depth > MAX_DEPTH {
            return self.fail("values are nested too deeply");
        }
        self.spend()?;
        let kind = self.byte()?;
        Ok(match kind {
            0 | 13 => Value::Nil,
            1 => {
                let mut v = Vec::new();
                while self.peek()? != 0 {
                    v.push(self.value(depth + 1)?);
                }
                self.pos += 1;
                Value::List(v)
            }
            2 => Value::Int(self.byte()? as i8 as i64),
            3 => Value::Int(i16::from_le_bytes(self.array()?) as i64),
            4 => Value::Int(i32::from_le_bytes(self.array()?) as i64),
            5 => Value::Real(extended(&self.array()?)),
            6 => Value::Text(self.short()?),
            7 => Value::Ident(self.short()?),
            8 => Value::Bool(false),
            9 => Value::Bool(true),
            10 => Value::Binary(self.long(1)?),
            11 => {
                let mut v = Vec::new();
                while self.peek()? != 0 {
                    self.spend()?;
                    v.push(self.short()?);
                }
                self.pos += 1;
                Value::Set(v)
            }
            12 => Value::Text(decode(self.long(1)?)),
            14 => self.collection(depth)?,
            15 => Value::Real(f32::from_le_bytes(self.array()?) as f64),
            // A currency amount is a whole number of ten-thousandths.
            16 => Value::Real(i64::from_le_bytes(self.array()?) as f64 / 10_000.0),
            17 => Value::Real(f64::from_le_bytes(self.array()?)),
            18 => Value::Text(self.wide()?),
            19 => Value::Int(i64::from_le_bytes(self.array()?)),
            20 => Value::Text(decode(self.long(1)?)),
            21 if self.fpc => Value::Text(self.wide()?),
            22 if self.fpc => Value::Int(i64::from_le_bytes(self.array()?)),
            21 => Value::Real(f64::from_le_bytes(self.array()?)),
            _ => {
                self.pos -= 1;
                return self.fail("unknown type of value");
            }
        })
    }

    fn collection(&mut self, depth: usize) -> Result<Value<'a>, Error> {
        let mut items = Vec::new();
        while self.peek()? != 0 {
            self.spend()?;
            if self.at_integer()? {
                self.integer()?; // the item's position in the ancestor's collection
            }
            if self.byte()? != 1 {
                self.pos -= 1;
                return self.fail("a collection item was expected");
            }
            let mut properties = Vec::new();
            while self.peek()? != 0 {
                let name = self.short()?;
                properties.push((name, self.value(depth + 1)?));
            }
            self.pos += 1;
            items.push(properties);
        }
        self.pos += 1;
        Ok(Value::Collection(items))
    }

    /// Reads into `c`, so that what precedes an error is kept.
    fn component(&mut self, c: &mut Component<'a>, depth: usize) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return self.fail("components are nested too deeply");
        }
        self.spend()?;
        if self.peek()? & 0xf0 == 0xf0 {
            let flags = self.byte()?;
            c.inherited = flags & 1 != 0;
            c.inline = flags & 4 != 0;
            if flags & 2 != 0 {
                c.position = Some(self.integer()?);
            }
        }
        c.class = self.short()?;
        c.name = self.short()?;
        while self.peek()? != 0 {
            let name = self.short()?;
            let value = self.value(0)?;
            c.properties.push((name, value));
        }
        self.pos += 1;
        while self.peek()? != 0 {
            let mut child = Component::default();
            let r = self.component(&mut child, depth + 1);
            if !child.class.is_empty() {
                c.children.push(child);
            }
            r?;
        }
        self.pos += 1;
        Ok(())
    }
}

/// Reads the form whose signature is at the start of `b`; what follows the form is ignored.
/// `None` if there is no signature. `budget` limits the work over several calls.
pub fn parse<'a>(b: &'a [u8], budget: &mut usize) -> Option<Parsed<'a>> {
    if !b.starts_with(b"TPF0") {
        return None;
    }
    let mut read = |fpc: bool| {
        let mut r = Reader { b, pos: 4, budget: &mut *budget, fpc };
        let mut root = Component::default();
        let error = r.component(&mut root, 0).err();
        Parsed { root, len: r.pos, error }
    };
    let delphi = read(false);
    if delphi.error.is_none() {
        return Some(delphi);
    }
    let fpc = read(true);
    Some(if fpc.error.is_none() || fpc.len > delphi.len { fpc } else { delphi })
}

fn is_name(s: &str) -> bool {
    !s.is_empty() && !s.as_bytes()[0].is_ascii_digit() && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Complete forms anywhere in a file, with their offsets: form files themselves, Lazarus
/// resources in the data of a program, and resource sections of other formats than PE.
pub fn scan<'a>(data: &'a [u8], budget: &mut usize) -> Vec<(usize, Component<'a>)> {
    let mut found = Vec::new();
    let mut at = 0;
    while at + 4 <= data.len() {
        let Some(next) = data[at..].windows(4).position(|w| w == b"TPF0") else { break };
        at += next;
        match parse(&data[at..], budget) {
            Some(p) if p.error.is_none() && is_name(&p.root.class) && (p.root.name.is_empty() || is_name(&p.root.name)) => {
                found.push((at, p.root));
                at += p.len;
            }
            _ => at += 4,
        }
    }
    found
}

#[cfg(test)]
pub(crate) mod build {
    //! Writes the format, for tests.

    pub fn short(s: &str) -> Vec<u8> {
        let mut v = vec![s.len() as u8];
        v.extend(s.as_bytes());
        v
    }

    pub fn ident(s: &str) -> Vec<u8> {
        [vec![7], short(s)].concat()
    }

    pub fn text(s: &str) -> Vec<u8> {
        [vec![6], short(s)].concat()
    }

    pub fn int(n: i32) -> Vec<u8> {
        [vec![4], n.to_le_bytes().to_vec()].concat()
    }

    pub fn strings(items: &[&str]) -> Vec<u8> {
        let mut v = vec![1];
        items.iter().for_each(|s| v.extend(text(s)));
        v.push(0);
        v
    }

    /// One component; `children` are finished components.
    pub fn component(class: &str, name: &str, properties: &[(&str, Vec<u8>)], children: &[Vec<u8>]) -> Vec<u8> {
        let mut v = [short(class), short(name)].concat();
        for (n, value) in properties {
            v.extend(short(n));
            v.extend(value);
        }
        v.push(0);
        children.iter().for_each(|c| v.extend(c));
        v.push(0);
        v
    }

    pub fn form(root: Vec<u8>) -> Vec<u8> {
        [b"TPF0".to_vec(), root].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn read(b: &[u8]) -> Parsed<'_> {
        parse(b, &mut BUDGET.clone()).unwrap()
    }

    /// The value written with these bytes.
    fn one(bytes: &[u8]) -> Value<'static> {
        let f: &'static [u8] = Box::leak(form(component("TForm1", "Form1", &[("P", bytes.to_vec())], &[])).into_boxed_slice());
        let p = read(f);
        assert_eq!(p.error, None);
        assert_eq!(p.len, f.len());
        p.root.properties[0].1.clone()
    }

    #[test]
    fn every_type_of_value() {
        let text = |s: &str| Value::Text(s.into());
        assert_eq!(one(&[0]), Value::Nil);
        assert_eq!(one(&[13]), Value::Nil);
        assert_eq!(one(&[1, 2, 1, 6, 1, b'a', 0]), Value::List(vec![Value::Int(1), text("a")]));
        assert_eq!(one(&[2, 0xff]), Value::Int(-1));
        assert_eq!(one(&[3, 0, 0x80]), Value::Int(-32768));
        assert_eq!(one(&[4, 0, 0, 0, 0x80]), Value::Int(i32::MIN as i64));
        assert_eq!(one(&[6, 2, b'o', b'k']), text("ok"));
        assert_eq!(one(&[6, 3, b'4', b' ', 0xb0]), text("4 °"));
        assert_eq!(one(&[6, 1, 0x80]), text("€"));
        assert_eq!(one(&ident("clRed")), Value::Ident("clRed".into()));
        assert_eq!(one(&[8]), Value::Bool(false));
        assert_eq!(one(&[9]), Value::Bool(true));
        assert_eq!(one(&[10, 3, 0, 0, 0, 0, 1, 2]), Value::Binary(&[0, 1, 2]));
        assert_eq!(one(&[11, 1, b'a', 2, b'b', b'c', 0]), Value::Set(vec!["a".into(), "bc".into()]));
        assert_eq!(one(&[12, 2, 0, 0, 0, b'h', b'i']), text("hi"));
        assert_eq!(one(&[&[15][..], &1.5f32.to_le_bytes()].concat()), Value::Real(1.5));
        assert_eq!(one(&[&[16][..], &12_345i64.to_le_bytes()].concat()), Value::Real(1.2345));
        assert_eq!(one(&[&[17][..], &45_000.25f64.to_le_bytes()].concat()), Value::Real(45_000.25));
        assert_eq!(one(&[18, 2, 0, 0, 0, 0xb1, 0x03, b'x', 0]), text("αx"));
        assert_eq!(one(&[&[19][..], &i64::MIN.to_le_bytes()].concat()), Value::Int(i64::MIN));
        assert_eq!(one(&[20, 2, 0, 0, 0, 0xce, 0xb1]), text("α"));
        assert_eq!(one(&[&[21][..], &0.1f64.to_le_bytes()].concat()), Value::Real(0.1));
        // Two items, the second with its position in the ancestor.
        let items = [&[14, 1][..], &short("Width"), &[2, 50, 0], &[2, 1, 1], &short("Width"), &[2, 60, 0], &[0]].concat();
        let width = |n| vec![("Width".to_string(), Value::Int(n))];
        assert_eq!(one(&items), Value::Collection(vec![width(50), width(60)]));
    }

    #[test]
    fn extended_numbers() {
        let ext = |mantissa: u64, top: u16| {
            let mut b = [0; 10];
            b[..8].copy_from_slice(&mantissa.to_le_bytes());
            b[8..].copy_from_slice(&top.to_le_bytes());
            extended(&b)
        };
        assert_eq!(ext(0, 0), 0.0);
        assert_eq!(ext(1 << 63, 16383), 1.0);
        assert_eq!(ext(0xc000_0000_0000_0000, 0xc000), -3.0);
        assert_eq!(ext(0xcccc_cccc_cccc_cccd, 0x3ffb), 0.1);
        assert_eq!(ext(1 << 63, 0x7fff), f64::INFINITY);
        assert!(ext(0xc000_0000_0000_0000, 0x7fff).is_nan());
        assert_eq!(ext(1 << 63, 0x7ffe), f64::INFINITY);
        assert_eq!(ext(1 << 63, 1), 0.0);
        assert_eq!(one(&[&[5][..], &(1u64 << 63).to_le_bytes(), &16384u16.to_le_bytes()].concat()), Value::Real(2.0));
    }

    #[test]
    fn free_pascal_types_are_recognised() {
        let wide = [21, 1, 0, 0, 0, b'x', 0];
        let quad = [&[22][..], &7u64.to_le_bytes()].concat();
        let f = form(component("TForm1", "Form1", &[("Caption", wide.to_vec()), ("Tag", quad)], &[]));
        let p = read(&f);
        assert_eq!(p.error, None);
        assert_eq!(p.root.get("caption"), Some(&Value::Text("x".into())));
        assert_eq!(p.root.get("Tag"), Some(&Value::Int(7)));
    }

    #[test]
    fn components_with_filer_flags() {
        let button = component("TButton", "Button1", &[], &[]);
        let children = [
            [vec![0xf1], button.clone()].concat(),
            [vec![0xf3, 2, 5], button.clone()].concat(),
            [vec![0xf4], component("TFrame1", "Frame11", &[], &[button])].concat(),
        ];
        let f = form(component("TForm1", "Form1", &[], &children));
        let p = read(&f);
        assert_eq!(p.error, None);
        let c = &p.root.children;
        assert_eq!((c[0].inherited, c[0].inline, c[0].position), (true, false, None));
        assert_eq!((c[1].inherited, c[1].inline, c[1].position), (true, false, Some(5)));
        assert_eq!((c[2].inherited, c[2].inline, c[2].children.len()), (false, true, 1));
    }

    #[test]
    fn what_precedes_an_error_is_kept() {
        let mut f = form(component("TForm1", "Form1", &[("Left", int(3))], &[component("TEdit", "Edit1", &[("Tag", vec![99])], &[])]));
        let p = read(&f);
        assert_eq!(p.error, Some(Error { offset: f.len() - 4, what: "unknown type of value" }));
        assert_eq!(p.root.get("Left"), Some(&Value::Int(3)));
        assert_eq!(p.root.children[0].name, "Edit1");
        f.truncate(10);
        assert_eq!(read(&f).error.unwrap().what, "the form ends too early");
    }

    #[test]
    fn hostile_input_is_refused() {
        // Lengths beyond the end, and far beyond it.
        for v in [[10, 0xff, 0xff, 0xff, 0xff], [18, 0xff, 0xff, 0xff, 0xff], [12, 0, 0, 0, 0x80]] {
            assert!(read(&form(component("TForm1", "Form1", &[("P", v.to_vec())], &[]))).error.is_some());
        }
        // Lists in lists, and components in components.
        let f = form(component("TForm1", "Form1", &[("P", vec![1; 100_000])], &[]));
        assert_eq!(read(&f).error.unwrap().what, "values are nested too deeply");
        let f = [b"TPF0".to_vec(), [1, b'T', 1, b'a', 0].repeat(20_000)].concat();
        assert_eq!(read(&f).error.unwrap().what, "components are nested too deeply");
        // The budget holds for all forms together.
        let f = form(component("TForm1", "Form1", &[("P", [vec![1], vec![9; 100], vec![0]].concat())], &[]));
        let mut budget = 150;
        assert!(parse(&f, &mut budget).unwrap().error.is_none());
        assert_eq!(parse(&f, &mut budget).unwrap().error.unwrap().what, "the forms of this file are too large");
        assert_eq!(budget, 0);
        // Every truncation and every changed byte gives an answer.
        let f = form(component("TForm1", "Form1", &[("P", strings(&["a", "b"])), ("Q", int(7))], &[component("TA", "b", &[], &[])]));
        for i in 0..f.len() {
            assert!(i < 4 || read(&f[..i]).error.is_some());
            for x in [0, 1, 0x7f, 0xf7, 0xff] {
                let mut g = f.clone();
                g[i] = x;
                let _ = parse(&g, &mut BUDGET.clone());
            }
        }
    }

    #[test]
    fn forms_are_found_in_other_data() {
        let f = form(component("TForm1", "Form1", &[], &[]));
        let data = [b"xxTPF0\xf2\xa8\0".to_vec(), f.clone(), b"TPF0".to_vec(), f].concat();
        let found = scan(&data, &mut BUDGET.clone());
        assert_eq!(found.iter().map(|f| f.0).collect::<Vec<_>>(), [9, 32]);
        assert_eq!(found[1].1.class, "TForm1");
    }
}
