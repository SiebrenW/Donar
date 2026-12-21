//! `{:#?}` output of the codec types as JSON, so a test can look into a received message without a typed model of every
//! message. Structs become objects, lists and tuples arrays, `Some(x)` is `x`, `None` is null, a unit variant is its
//! name and a variant with data is `{"Name": data}`.

use serde_json::{Map, Number, Value, json};

pub fn parse(text: &str) -> Result<Value, String> {
    let mut parser = Parser { chars: text.chars().collect(), pos: 0 };
    let value = parser.value()?;
    parser.space();
    if parser.pos < parser.chars.len() {
        return Err(format!("trailing text at {}", parser.pos));
    }
    Ok(value)
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn space(&mut self) {
        while self.chars.get(self.pos).is_some_and(|c| c.is_whitespace()) {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.space();
        self.chars.get(self.pos).copied()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.eat(c) { Ok(()) } else { Err(format!("expected '{c}' at {}", self.pos)) }
    }

    fn value(&mut self) -> Result<Value, String> {
        match self.peek().ok_or("unexpected end")? {
            '"' => self.string().map(Value::String),
            '[' => {
                self.pos += 1;
                self.items(']')
            }
            '(' => {
                self.pos += 1;
                self.items(')')
            }
            c if c == '-' || c.is_ascii_digit() => self.number(),
            c if c.is_alphabetic() || c == '_' => self.named(),
            c => Err(format!("unexpected '{c}' at {}", self.pos)),
        }
    }

    fn items(&mut self, close: char) -> Result<Value, String> {
        let mut items = Vec::new();
        while !self.eat(close) {
            items.push(self.value()?);
            if !self.eat(',') {
                self.expect(close)?;
                break;
            }
        }
        Ok(Value::Array(items))
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            let c = *self.chars.get(self.pos).ok_or("unterminated string")?;
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = *self.chars.get(self.pos).ok_or("unterminated string")?;
                    self.pos += 1;
                    out.push(match e {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        other => other,
                    });
                }
                c => out.push(c),
            }
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        while self.chars.get(self.pos).is_some_and(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E')) {
            self.pos += 1;
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        if let Ok(n) = text.parse::<i64>() {
            return Ok(json!(n));
        }
        if let Ok(n) = text.parse::<u64>() {
            return Ok(json!(n));
        }
        let f: f64 = text.parse().map_err(|_| format!("number {text}"))?;
        Number::from_f64(f).map(Value::Number).ok_or_else(|| format!("number {text}"))
    }

    fn named(&mut self) -> Result<Value, String> {
        let start = self.pos;
        while self.chars.get(self.pos).is_some_and(|c| c.is_alphanumeric() || *c == '_' || *c == ':') {
            self.pos += 1;
        }
        let name: String = self.chars[start..self.pos].iter().collect();
        match name.as_str() {
            "true" => return Ok(json!(true)),
            "false" => return Ok(json!(false)),
            "None" => return Ok(Value::Null),
            _ => {}
        }
        if self.eat('{') {
            let mut object = Map::new();
            while !self.eat('}') {
                let key_start = self.pos;
                self.space();
                let key_start = key_start.max(self.pos);
                while self.chars.get(self.pos).is_some_and(|c| c.is_alphanumeric() || *c == '_') {
                    self.pos += 1;
                }
                let key: String = self.chars[key_start..self.pos].iter().collect();
                self.expect(':')?;
                object.insert(key, self.value()?);
                if !self.eat(',') {
                    self.expect('}')?;
                    break;
                }
            }
            return Ok(Value::Object(object));
        }
        if self.eat('(') {
            let mut inner = self.items(')')?;
            let single = inner.as_array().is_some_and(|a| a.len() == 1);
            if single {
                inner = inner[0].take();
            }
            return Ok(if name == "Some" { inner } else { json!({ name: inner }) });
        }
        Ok(Value::String(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structs_options_lists_and_variants() {
        let text = "ServiceDiscoveryRes {\n    response_code: Ok,\n    payment: [\n        ExternalPayment,\n    ],\n    scope: Some(\n        \"abc\",\n    ),\n    none: None,\n    n: -3,\n    f: 1.5,\n    unit: Rational { value: 4, exponent: -1 },\n    v: Id(\n        7,\n    ),\n    bytes: [1, 2],\n}";
        let v = parse(text).unwrap();
        assert_eq!(v["response_code"], "Ok");
        assert_eq!(v["payment"][0], "ExternalPayment");
        assert_eq!(v["scope"], "abc");
        assert!(v["none"].is_null());
        assert_eq!(v["n"], -3);
        assert_eq!(v["f"], 1.5);
        assert_eq!(v["unit"]["exponent"], -1);
        assert_eq!(v["v"]["Id"], 7);
        assert_eq!(v["bytes"][1], 2);
    }

    #[test]
    fn text_that_is_no_debug_output_is_an_error() {
        assert!(parse("{ a").is_err());
        assert!(parse("").is_err());
    }
}
