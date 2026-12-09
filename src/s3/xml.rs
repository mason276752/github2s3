//! Tiny XML writer and a record-oriented reader for S3 request bodies.

use super::S3Error;
use quick_xml::events::Event;
use std::collections::HashMap;

pub const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {
                out.push_str(&format!("&#x{:X};", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

pub struct Xml {
    buf: String,
    stack: Vec<&'static str>,
}

impl Xml {
    pub fn new(root: &'static str) -> Self {
        let mut x = Xml {
            buf: String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"),
            stack: vec![],
        };
        x.buf.push_str(&format!("<{root} xmlns=\"{NS}\">"));
        x.stack.push(root);
        x
    }
    pub fn open(&mut self, tag: &'static str) -> &mut Self {
        self.buf.push_str(&format!("<{tag}>"));
        self.stack.push(tag);
        self
    }
    pub fn close(&mut self) -> &mut Self {
        let tag = self.stack.pop().expect("unbalanced xml");
        self.buf.push_str(&format!("</{tag}>"));
        self
    }
    pub fn elem(&mut self, tag: &str, text: &str) -> &mut Self {
        self.buf
            .push_str(&format!("<{tag}>{}</{tag}>", escape(text)));
        self
    }
    pub fn finish(mut self) -> Vec<u8> {
        while !self.stack.is_empty() {
            self.close();
        }
        self.buf.into_bytes()
    }
}

pub type Record = HashMap<String, String>;

/// Parse `body` and return the leaf values of each `record` element (e.g.
/// every `<Object>` of a `<Delete>` request), plus top-level leaf values.
pub fn parse_records(body: &[u8], record: &str) -> Result<(Vec<Record>, Record), S3Error> {
    let malformed = |m: String| {
        S3Error::new(
            400,
            "MalformedXML",
            format!("The XML you provided was not well-formed: {m}"),
        )
    };
    let mut reader = quick_xml::Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut records = Vec::new();
    let mut top = HashMap::new();
    let mut current: Option<HashMap<String, String>> = None;
    let mut text = String::new();
    loop {
        match reader
            .read_event_into(&mut buf)
            .map_err(|e| malformed(e.to_string()))?
        {
            Event::Start(e) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == record {
                    current = Some(HashMap::new());
                }
                text.clear();
            }
            Event::Text(t) => text.push_str(&t.unescape().map_err(|e| malformed(e.to_string()))?),
            Event::CData(t) => text.push_str(&String::from_utf8_lossy(&t)),
            Event::End(e) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == record {
                    if let Some(r) = current.take() {
                        records.push(r);
                    }
                } else if let Some(r) = current.as_mut() {
                    r.insert(name, std::mem::take(&mut text));
                } else {
                    top.insert(name, std::mem::take(&mut text));
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok((records, top))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_delete_request() {
        let body = br#"<?xml version="1.0" encoding="UTF-8"?>
<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Quiet>true</Quiet>
<Object><Key>a &amp; b.txt</Key></Object><Object><Key>c/d</Key><VersionId>x</VersionId></Object></Delete>"#;
        let (recs, top) = parse_records(body, "Object").unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0]["Key"], "a & b.txt");
        assert_eq!(recs[1]["Key"], "c/d");
        assert_eq!(top["Quiet"], "true");
    }

    #[test]
    fn writes_xml() {
        let mut x = Xml::new("Root");
        x.elem("Key", "a<b>&\u{1}")
            .open("Inner")
            .elem("X", "1")
            .close();
        let s = String::from_utf8(x.finish()).unwrap();
        assert!(s.ends_with("<Key>a&lt;b&gt;&amp;&#x1;</Key><Inner><X>1</X></Inner></Root>"));
    }
}
