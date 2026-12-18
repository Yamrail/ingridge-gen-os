#![forbid(unsafe_code)]

//! Typed, length-prefixed canonical byte encoder (injective up to SHA-256 across all fields).

pub fn enc(buf: &mut Vec<u8>, name: &str, tag: u8, val: &[u8]) {
    buf.extend_from_slice(&(name.len() as u64).to_be_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.push(tag);
    buf.extend_from_slice(&(val.len() as u64).to_be_bytes());
    buf.extend_from_slice(val);
}

pub fn enc_s(buf: &mut Vec<u8>, name: &str, v: &str) {
    enc(buf, name, b'S', v.as_bytes());
}

pub fn enc_o(buf: &mut Vec<u8>, name: &str, v: &Option<String>) {
    match v {
        None => enc(buf, name, b'N', b""),
        Some(s) => enc(buf, name, b'O', s.as_bytes()),
    }
}

pub fn enc_v(buf: &mut Vec<u8>, name: &str, v: &[String]) {
    let mut inner = Vec::new();
    inner.extend_from_slice(&(v.len() as u64).to_be_bytes());
    for item in v {
        inner.extend_from_slice(&(item.len() as u64).to_be_bytes());
        inner.extend_from_slice(item.as_bytes());
    }
    enc(buf, name, b'V', &inner);
}

pub fn enc_b(buf: &mut Vec<u8>, name: &str, v: bool) {
    enc(buf, name, b'B', if v { b"1" } else { b"0" });
}

pub fn enc_u64(buf: &mut Vec<u8>, name: &str, v: u64) {
    enc(buf, name, b'U', &v.to_be_bytes());
}

pub fn enc_section(buf: &mut Vec<u8>, name: &str, mut items: Vec<Vec<u8>>) {
    items.sort();
    buf.extend_from_slice(&(name.len() as u64).to_be_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(&(items.len() as u64).to_be_bytes());
    for it in items {
        buf.extend_from_slice(&(it.len() as u64).to_be_bytes());
        buf.extend_from_slice(&it);
    }
}
