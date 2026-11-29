//! Pure-Rust Solana JSON-RPC client (`getLatestBlockhash`, `getAccountInfo`, `sendTransaction`, `getSignatureStatuses`)
//! backed by a lightweight std-only recursive-descent JSON parser.

use std::thread;
use std::time::Duration;

use odin_core::base58::decode_exact;
use odin_core::Pubkey;

use crate::wire::{decode_base64, encode_base64, json_rpc_send_tx_payload, submit_rpc_json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcAccount {
    pub owner: Pubkey,
    pub lamports: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => {
                entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
            }
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    pub fn compact_string(&self) -> String {
        match self {
            JsonValue::Null => "null".to_string(),
            JsonValue::Bool(b) => b.to_string(),
            JsonValue::Number(n) => n.clone(),
            JsonValue::String(s) => format!("\"{}\"", escape_json_str(s)),
            JsonValue::Array(arr) => {
                let items: Vec<String> = arr.iter().map(JsonValue::compact_string).collect();
                format!("[{}]", items.join(","))
            }
            JsonValue::Object(entries) => {
                let pairs: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("\"{}\":{}", escape_json_str(k), v.compact_string()))
                    .collect();
                format!("{{{}}}", pairs.join(","))
            }
        }
    }
}

pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON bytes at offset {}", parser.pos));
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Result<u8, String> {
        if self.pos >= self.bytes.len() {
            return Err("unexpected end of JSON input".to_string());
        }
        let b = self.bytes[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek().ok_or_else(|| "empty JSON value".to_string())? {
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected JSON token '{}' at {}", other as char, self.pos)),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(format!("expected '{}' at {}", String::from_utf8_lossy(expected), self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next()? != b'"' {
            return Err("expected '\"'".to_string());
        }
        let mut out = String::new();
        loop {
            let b = self.next()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next()?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut hex = [0u8; 4];
                            for slot in &mut hex {
                                *slot = self.next()?;
                            }
                            let hex_str = std::str::from_utf8(&hex)
                                .map_err(|_| "invalid unicode escape".to_string())?;
                            let code = u16::from_str_radix(hex_str, 16)
                                .map_err(|_| format!("invalid unicode escape \\u{hex_str}"))?;
                            if let Some(ch) = char::from_u32(u32::from(code)) {
                                out.push(ch);
                            } else {
                                out.push('\u{FFFD}');
                            }
                        }
                        other => return Err(format!("invalid JSON escape '\\{}'", other as char)),
                    }
                }
                _ => {
                    self.pos -= 1;
                    let rem = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = rem
                        .chars()
                        .next()
                        .ok_or_else(|| "unterminated JSON string".to_string())?;
                    if ch == '"' || ch == '\\' {
                        continue;
                    }
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut saw_digit = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit()
                || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-')
            {
                if b.is_ascii_digit() {
                    saw_digit = true;
                }
                self.pos += 1;
            } else {
                break;
            }
        }
        if !saw_digit {
            return Err(format!("invalid JSON number at offset {start}"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 number".to_string())?;
        Ok(JsonValue::Number(s.to_string()))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.next()?; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b']' => return Ok(JsonValue::Array(items)),
                other => return Err(format!("expected ',' or ']', got '{}'", other as char)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.next()?; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next()? != b':' {
                return Err(format!("expected ':' after key '{key}'"));
            }
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b'}' => return Ok(JsonValue::Object(entries)),
                other => return Err(format!("expected ',' or '}}', got '{}'", other as char)),
            }
        }
    }
}

fn rpc_call(rpc_url: &str, body: &str) -> Result<JsonValue, String> {
    let raw = submit_rpc_json(rpc_url, body)?;
    let trimmed = raw.trim();
    let json_start = trimmed.find('{').ok_or_else(|| {
        format!("RPC returned non-JSON response: {}", &trimmed[..trimmed.len().min(200)])
    })?;
    let val = parse_json(&trimmed[json_start..])?;
    if let Some(err) = val.get("error") {
        if !err.is_null() {
            return Err(format!("RPC error: {}", err.compact_string()));
        }
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| format!("RPC response missing 'result': {trimmed}"))
}

pub fn fetch_latest_blockhash(rpc_url: &str) -> Result<[u8; 32], String> {
    let req = r#"{"jsonrpc":"2.0","id":1,"method":"getLatestBlockhash","params":[{"commitment":"confirmed"}]}"#;
    let res = rpc_call(rpc_url, req)?;
    let bh = res
        .get("value")
        .and_then(|v| v.get("blockhash"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("getLatestBlockhash missing value.blockhash: {}", res.compact_string()))?;
    decode_exact::<32>(bh).map_err(|e| format!("invalid blockhash '{bh}': {e:?}"))
}

pub fn fetch_account(rpc_url: &str, pubkey: &Pubkey) -> Result<Option<RpcAccount>, String> {
    let req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getAccountInfo\",\"params\":[\"{pubkey}\",{{\"encoding\":\"base64\",\"commitment\":\"confirmed\"}}]}}"
    );
    let res = rpc_call(rpc_url, &req)?;
    let value = res
        .get("value")
        .ok_or_else(|| format!("getAccountInfo missing value: {}", res.compact_string()))?;
    if value.is_null() {
        return Ok(None);
    }
    let owner_str = value
        .get("owner")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "getAccountInfo value missing owner".to_string())?;
    let owner = Pubkey::from_base58(owner_str)
        .map_err(|e| format!("invalid owner '{owner_str}': {e:?}"))?;
    let lamports = value
        .get("lamports")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| "getAccountInfo value missing lamports".to_string())?;
    let data_val = value
        .get("data")
        .ok_or_else(|| "getAccountInfo value missing data".to_string())?;
    let data_b64 = if let Some(s) = data_val.as_str() {
        s
    } else if let Some(arr) = data_val.as_array() {
        arr.first()
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "getAccountInfo data[0] missing base64 string".to_string())?
    } else {
        return Err("unexpected getAccountInfo data format".to_string());
    };
    let data = decode_base64(data_b64)?;
    Ok(Some(RpcAccount {
        owner,
        lamports,
        data,
    }))
}

pub fn send_and_confirm_wire_tx(rpc_url: &str, wire_tx: &[u8]) -> Result<String, String> {
    let payload = json_rpc_send_tx_payload(&encode_base64(wire_tx));
    let res = rpc_call(rpc_url, &payload)?;
    let sig = res
        .as_str()
        .ok_or_else(|| format!("sendTransaction returned non-string result: {}", res.compact_string()))?
        .to_string();

    let status_req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getSignatureStatuses\",\"params\":[[\"{}\"],{{\"searchTransactionHistory\":true}}]}}",
        escape_json_str(&sig)
    );

    const MAX_POLLS: usize = 25;
    for attempt in 0..MAX_POLLS {
        let status_res = rpc_call(rpc_url, &status_req)?;
        let entry = status_res
            .get("value")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .ok_or_else(|| format!("getSignatureStatuses malformed: {}", status_res.compact_string()))?;

        if !entry.is_null() {
            if let Some(err) = entry.get("err") {
                if !err.is_null() {
                    return Err(format!(
                        "transaction {sig} failed execution: {}",
                        err.compact_string()
                    ));
                }
            }
            let conf_status = entry
                .get("confirmationStatus")
                .and_then(JsonValue::as_str);
            if matches!(conf_status, None | Some("confirmed") | Some("finalized")) {
                return Ok(sig);
            }
        }
        if attempt + 1 < MAX_POLLS {
            thread::sleep(Duration::from_millis(if attempt < 5 { 40 } else { 200 }));
        }
    }

    Err(format!("transaction {sig} was not confirmed within polling window"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_parser_extracts_nested_solana_responses() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":300},"value":{"blockhash":"11111111111111111111111111111111","lastValidBlockHeight":42}}}"#;
        let parsed = parse_json(raw).unwrap();
        let bh = parsed
            .get("result")
            .and_then(|r| r.get("value"))
            .and_then(|v| v.get("blockhash"))
            .and_then(JsonValue::as_str)
            .unwrap();
        assert_eq!(bh, "11111111111111111111111111111111");

        let acct = r#"{"jsonrpc":"2.0","id":1,"result":{"value":{"data":["AQIDBA==","base64"],"executable":false,"lamports":123456,"owner":"11111111111111111111111111111111"}}}"#;
        let parsed_acct = parse_json(acct).unwrap();
        let data_b64 = parsed_acct
            .get("result")
            .and_then(|r| r.get("value"))
            .and_then(|v| v.get("data"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(JsonValue::as_str)
            .unwrap();
        assert_eq!(decode_base64(data_b64).unwrap(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn json_parser_handles_escapes_and_null() {
        let raw = r#"{"error":null,"msg":"line1\n\"quoted\"\\end","arr":[true,false,-7]}"#;
        let parsed = parse_json(raw).unwrap();
        assert!(parsed.get("error").unwrap().is_null());
        assert_eq!(
            parsed.get("msg").unwrap().as_str().unwrap(),
            "line1\n\"quoted\"\\end"
        );
    }
}
