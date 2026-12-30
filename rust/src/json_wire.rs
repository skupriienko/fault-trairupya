use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn to_canonical_json(&self) -> String {
        match self {
            Self::Null => "null".to_string(),
            Self::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Self::Num(n) => n.to_string(),
            Self::Str(s) => json_escape_ascii(s),
            Self::Arr(items) => {
                let parts: Vec<String> = items.iter().map(Self::to_canonical_json).collect();
                format!("[{}]", parts.join(","))
            }
            Self::Obj(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{}:{}", json_escape_ascii(k), v.to_canonical_json()))
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }
}

pub fn json_escape_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        append_escaped_char(&mut out, ch);
    }
    out.push('"');
    out
}

fn append_escaped_char(out: &mut String, ch: char) {
    let code = ch as u32;
    match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{0008}' => out.push_str("\\b"),
        '\u{000C}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        _ if (0x20..=0x7E).contains(&code) => out.push(ch),
        _ if code <= 0xFFFF => out.push_str(&format!("\\u{code:04x}")),
        _ => {
            let u = code - 0x10000;
            let hi = 0xD800 + (u >> 10);
            let lo = 0xDC00 + (u & 0x3FF);
            out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
        }
    }
}

pub fn has_bidi_or_nul(s: &str) -> bool {
    s.chars().any(|ch| {
        let c = ch as u32;
        c == 0 || (0x202A..=0x202E).contains(&c) || (0x2066..=0x2069).contains(&c)
    })
}

pub struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    pub fn parse_root(&mut self) -> Result<JsonVal, String> {
        let v = self.parse_val()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters after JSON value".to_string());
        }
        Ok(v)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    pub fn parse_val(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err("unexpected end of JSON".to_string());
        };
        match b {
            b'"' => self.parse_str().map(JsonVal::Str),
            0x7B => self.parse_obj(),
            b'[' => self.parse_arr(),
            b't' => self.consume_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.consume_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.consume_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => Err(format!("unexpected byte 0x{b:02x}")),
        }
    }

    fn consume_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "utf8 err")?;
        let n = s.parse::<i64>().map_err(|_| "invalid integer")?;
        Ok(JsonVal::Num(n))
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let ch = self.parse_escape()?;
                out.push(ch);
            } else {
                self.pos -= 1;
                let ch = self.next_utf8_char()?;
                out.push(ch);
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn next_utf8_char(&mut self) -> Result<char, String> {
        let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| "invalid utf-8")?;
        let ch = rest.chars().next().ok_or_else(|| "eof".to_string())?;
        self.pos += ch.len_utf8();
        Ok(ch)
    }

    fn parse_escape(&mut self) -> Result<char, String> {
        let Some(&esc) = self.bytes.get(self.pos) else {
            return Err("unterminated escape".to_string());
        };
        self.pos += 1;
        match esc {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000C}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => self.parse_unicode_escape(),
            _ => Err("unsupported JSON escape".to_string()),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "short \\u escape".to_string())?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid hex")?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| "invalid \\u hex".to_string())
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let hi = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&hi) {
            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                return Err("missing low surrogate".to_string());
            }
            self.pos += 2;
            let lo = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&lo) {
                return Err("invalid low surrogate".to_string());
            }
            let cp = 0x10000 + (((hi - 0xD800) as u32) << 10) + ((lo - 0xDC00) as u32);
            return char::from_u32(cp).ok_or_else(|| "bad codepoint".to_string());
        }
        char::from_u32(hi as u32).ok_or_else(|| "invalid surrogate".to_string())
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&0x7D) {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            let (key, val) = self.parse_obj_member()?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&0x7D) => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected comma or closing object delimiter".to_string()),
            }
        }
    }

    fn parse_obj_member(&mut self) -> Result<(String, JsonVal), String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected object key string".to_string());
        }
        let key = self.parse_str()?;
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b':') {
            return Err("expected ':'".to_string());
        }
        self.pos += 1;
        let val = self.parse_val()?;
        Ok((key, val))
    }
}

pub fn as_str<'a>(obj: &'a BTreeMap<String, JsonVal>, key: &str) -> &'a str {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => s.as_str(),
        _ => "",
    }
}

pub fn as_opt_i64(obj: &BTreeMap<String, JsonVal>, key: &str) -> Option<i64> {
    match obj.get(key) {
        Some(JsonVal::Num(n)) => Some(*n),
        _ => None,
    }
}

pub fn as_bool_or(obj: &BTreeMap<String, JsonVal>, key: &str, default: bool) -> bool {
    match obj.get(key) {
        Some(JsonVal::Bool(b)) => *b,
        _ => default,
    }
}
