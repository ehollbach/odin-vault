//! Pure-Rust Solana legacy wire transaction compiler, Base64/Hex codecs, and JSON-RPC client.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::rc::Rc;

use odin_core::Pubkey;
use odin_vault::instructions::BuiltIx;
use odin_vault::sbf::CpiAccountMeta;

use crate::crypto::SolanaKeypair;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    fn decode_char(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if !cleaned.len().is_multiple_of(4) {
        return Err(format!("invalid base64 length {}", cleaned.len()));
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let num_chunks = cleaned.len() / 4;
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == num_chunks;
        let a = decode_char(chunk[0])
            .ok_or_else(|| format!("invalid base64 byte '{}'", chunk[0] as char))?;
        let b = decode_char(chunk[1])
            .ok_or_else(|| format!("invalid base64 byte '{}'", chunk[1] as char))?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if is_last => {
                out.push((a << 2) | (b >> 4));
            }
            (c2, b'=') if is_last && c2 != b'=' => {
                let c = decode_char(c2)
                    .ok_or_else(|| format!("invalid base64 byte '{}'", c2 as char))?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (c2, c3) if c2 != b'=' && c3 != b'=' => {
                let c = decode_char(c2)
                    .ok_or_else(|| format!("invalid base64 byte '{}'", c2 as char))?;
                let d = decode_char(c3)
                    .ok_or_else(|| format!("invalid base64 byte '{}'", c3 as char))?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
            _ => return Err("invalid base64 padding".to_string()),
        }
    }
    Ok(out)
}

pub fn encode_hex(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn encode_compact_u16(mut val: usize, out: &mut Vec<u8>) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(elem);
            break;
        } else {
            elem |= 0x80;
            out.push(elem);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct AccountFlags {
    is_signer: bool,
    is_writable: bool,
}

/// Compiles a legacy Solana transaction `Message` byte vector from one or more `BuiltIx`s.
pub fn compile_legacy_message(
    fee_payer: Pubkey,
    recent_blockhash: [u8; 32],
    instructions: &[&BuiltIx],
) -> (Vec<u8>, Vec<Pubkey>, u8) {
    let mut map: BTreeMap<Pubkey, AccountFlags> = BTreeMap::new();
    map.insert(
        fee_payer,
        AccountFlags {
            is_signer: true,
            is_writable: true,
        },
    );

    for ix in instructions {
        map.entry(ix.program_id).or_default();
        for meta in &ix.accounts {
            let entry = map.entry(meta.pubkey).or_default();
            entry.is_signer |= meta.is_signer;
            entry.is_writable |= meta.is_writable;
        }
    }

    // Solana legacy account ordering:
    // 1. fee_payer (always writable signer)
    // 2. other writable signers
    // 3. readonly signers
    // 4. writable non-signers
    // 5. readonly non-signers
    let mut writable_signers = vec![fee_payer];
    let mut readonly_signers = Vec::new();
    let mut writable_nonsigners = Vec::new();
    let mut readonly_nonsigners = Vec::new();

    for (pk, flags) in &map {
        if *pk == fee_payer {
            continue;
        }
        match (flags.is_signer, flags.is_writable) {
            (true, true) => writable_signers.push(*pk),
            (true, false) => readonly_signers.push(*pk),
            (false, true) => writable_nonsigners.push(*pk),
            (false, false) => readonly_nonsigners.push(*pk),
        }
    }

    let num_required_signatures = (writable_signers.len() + readonly_signers.len()) as u8;
    let num_readonly_signed = readonly_signers.len() as u8;
    let num_readonly_unsigned = readonly_nonsigners.len() as u8;

    let mut keys = Vec::with_capacity(map.len());
    keys.extend(writable_signers);
    keys.extend(readonly_signers);
    keys.extend(writable_nonsigners);
    keys.extend(readonly_nonsigners);

    let index_of = |pk: &Pubkey| -> u8 {
        keys.iter()
            .position(|k| k == pk)
            .expect("account key missing") as u8
    };

    let mut msg = Vec::new();
    msg.push(num_required_signatures);
    msg.push(num_readonly_signed);
    msg.push(num_readonly_unsigned);
    encode_compact_u16(keys.len(), &mut msg);
    for pk in &keys {
        msg.extend_from_slice(&pk.0);
    }
    msg.extend_from_slice(&recent_blockhash);
    encode_compact_u16(instructions.len(), &mut msg);
    for ix in instructions {
        msg.push(index_of(&ix.program_id));
        encode_compact_u16(ix.accounts.len(), &mut msg);
        for meta in &ix.accounts {
            msg.push(index_of(&meta.pubkey));
        }
        encode_compact_u16(ix.data.len(), &mut msg);
        msg.extend_from_slice(&ix.data);
    }
    (msg, keys, num_required_signatures)
}

/// Builds a wire-encoded Solana legacy transaction signed by any matching `signers`
/// (missing signers get zero-filled 64-byte placeholders so cold wallets can co-sign offline).
pub fn build_wire_transaction(
    fee_payer: Pubkey,
    recent_blockhash: [u8; 32],
    instructions: &[&BuiltIx],
    signers: &[&SolanaKeypair],
) -> Vec<u8> {
    let (msg, keys, num_sigs) = compile_legacy_message(fee_payer, recent_blockhash, instructions);
    let mut tx = Vec::new();
    encode_compact_u16(num_sigs as usize, &mut tx);
    for pk in &keys[..num_sigs as usize] {
        if let Some(kp) = signers.iter().find(|s| &s.pubkey == pk) {
            tx.extend_from_slice(&kp.sign(&msg));
        } else {
            tx.extend_from_slice(&[0u8; 64]);
        }
    }
    tx.extend_from_slice(&msg);
    tx
}

pub struct DecodedLegacyTx {
    pub signatures: Vec<[u8; 64]>,
    pub message_bytes: Vec<u8>,
    pub num_required_signatures: u8,
    pub num_readonly_signed: u8,
    pub num_readonly_unsigned: u8,
    pub account_keys: Vec<Pubkey>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<BuiltIx>,
}

pub fn decode_compact_u16(input: &[u8], offset: &mut usize) -> Result<usize, String> {
    let mut val = 0usize;
    let mut shift = 0usize;
    for byte_idx in 0..3 {
        let b = *input
            .get(*offset)
            .ok_or_else(|| "truncated compact-u16".to_string())?;
        *offset += 1;
        val |= ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        if byte_idx == 2 {
            return Err("compact-u16 exceeds 3 bytes".to_string());
        }
        shift += 7;
    }
    unreachable!()
}

pub fn decode_wire_transaction(wire_tx: &[u8]) -> Result<DecodedLegacyTx, String> {
    let mut off = 0usize;
    let num_sigs = decode_compact_u16(wire_tx, &mut off)?;
    let mut signatures = Vec::with_capacity(num_sigs);
    for _ in 0..num_sigs {
        let end = off + 64;
        let slice = wire_tx
            .get(off..end)
            .ok_or_else(|| "truncated signature in wire tx".to_string())?;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(slice);
        signatures.push(sig);
        off = end;
    }

    let message_bytes = wire_tx
        .get(off..)
        .ok_or_else(|| "missing message bytes in wire tx".to_string())?
        .to_vec();
    let msg = message_bytes.as_slice();
    if msg.len() < 3 {
        return Err("truncated legacy message header".to_string());
    }
    let num_required_signatures = msg[0];
    let num_readonly_signed = msg[1];
    let num_readonly_unsigned = msg[2];
    if usize::from(num_required_signatures) != num_sigs {
        return Err(format!(
            "signature count mismatch: tx has {num_sigs}, header requires {num_required_signatures}"
        ));
    }
    let mut m_off = 3usize;
    let num_keys = decode_compact_u16(msg, &mut m_off)?;
    let mut account_keys = Vec::with_capacity(num_keys);
    for _ in 0..num_keys {
        let end = m_off + 32;
        let pk_slice = msg
            .get(m_off..end)
            .ok_or_else(|| "truncated account key in wire tx".to_string())?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(pk_slice);
        account_keys.push(Pubkey(arr));
        m_off = end;
    }

    let bh_end = m_off + 32;
    let bh_slice = msg
        .get(m_off..bh_end)
        .ok_or_else(|| "truncated recent_blockhash in wire tx".to_string())?;
    let mut recent_blockhash = [0u8; 32];
    recent_blockhash.copy_from_slice(bh_slice);
    m_off = bh_end;

    let is_account_writable = |idx: usize| -> bool {
        let req = usize::from(num_required_signatures);
        let ro_s = usize::from(num_readonly_signed);
        let ro_u = usize::from(num_readonly_unsigned);
        if idx < req {
            idx < req.saturating_sub(ro_s)
        } else {
            idx < num_keys.saturating_sub(ro_u)
        }
    };

    let num_ix = decode_compact_u16(msg, &mut m_off)?;
    let mut instructions = Vec::with_capacity(num_ix);
    for _ in 0..num_ix {
        let prog_idx = usize::from(
            *msg.get(m_off)
                .ok_or_else(|| "truncated instruction program_id index".to_string())?,
        );
        m_off += 1;
        let program_id = *account_keys
            .get(prog_idx)
            .ok_or_else(|| "instruction program_id index out of range".to_string())?;
        let num_acct_indices = decode_compact_u16(msg, &mut m_off)?;
        let mut accounts = Vec::with_capacity(num_acct_indices);
        for _ in 0..num_acct_indices {
            let a_idx = usize::from(
                *msg.get(m_off)
                    .ok_or_else(|| "truncated instruction account index".to_string())?,
            );
            m_off += 1;
            let pubkey = *account_keys
                .get(a_idx)
                .ok_or_else(|| "instruction account index out of range".to_string())?;
            accounts.push(CpiAccountMeta {
                pubkey,
                is_signer: a_idx < usize::from(num_required_signatures),
                is_writable: is_account_writable(a_idx),
            });
        }
        let data_len = decode_compact_u16(msg, &mut m_off)?;
        let d_end = m_off + data_len;
        let data = msg
            .get(m_off..d_end)
            .ok_or_else(|| "truncated instruction data".to_string())?
            .to_vec();
        m_off = d_end;
        instructions.push(BuiltIx {
            program_id,
            accounts,
            data,
        });
    }
    if m_off != msg.len() {
        return Err("trailing bytes in legacy transaction message".to_string());
    }

    Ok(DecodedLegacyTx {
        signatures,
        message_bytes,
        num_required_signatures,
        num_readonly_signed,
        num_readonly_unsigned,
        account_keys,
        recent_blockhash,
        instructions,
    })
}

pub fn json_rpc_send_tx_payload(wire_tx_b64: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sendTransaction\",\"params\":[\"{}\",{{\"encoding\":\"base64\",\"skipPreflight\":false}}]}}",
        wire_tx_b64
    )
}

fn decode_http_chunked_body(raw: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let (size_line, after_size) = rest
            .split_once("\r\n")
            .ok_or_else(|| "malformed chunked HTTP body".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|e| format!("invalid chunk size '{hex_part}': {e}"))?;
        if size == 0 {
            break;
        }
        if after_size.len() < size + 2 {
            return Err("truncated chunked HTTP body".to_string());
        }
        out.push_str(&after_size[..size]);
        rest = &after_size[size + 2..];
    }
    Ok(out)
}

pub type InprocRpcCallback = Rc<RefCell<Box<dyn FnMut(&str) -> Result<String, String>>>>;

thread_local! {
    static INPROC_RPC_HANDLERS: RefCell<BTreeMap<String, InprocRpcCallback>> =
        const { RefCell::new(BTreeMap::new()) };
}

pub fn register_inproc_rpc<F>(name: &str, handler: F) -> String
where
    F: FnMut(&str) -> Result<String, String> + 'static,
{
    let url = format!("inproc://{name}");
    INPROC_RPC_HANDLERS.with(|map| {
        map.borrow_mut()
            .insert(url.clone(), Rc::new(RefCell::new(Box::new(handler))));
    });
    url
}

pub fn unregister_inproc_rpc(url: &str) {
    INPROC_RPC_HANDLERS.with(|map| {
        map.borrow_mut().remove(url);
    });
}

pub fn extract_http_json_body(resp: &str) -> Result<String, String> {
    let (headers, raw_body) = if let Some((h, b)) = resp.split_once("\r\n\r\n") {
        (h, b)
    } else if let Some((h, b)) = resp.split_once("\n\n") {
        (h, b)
    } else {
        return Ok(resp.to_string());
    };
    if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_http_chunked_body(raw_body)
    } else {
        Ok(raw_body.to_string())
    }
}

pub fn submit_rpc_json(rpc_url: &str, body: &str) -> Result<String, String> {
    if rpc_url.starts_with("inproc://") {
        let cb = INPROC_RPC_HANDLERS.with(|map| map.borrow().get(rpc_url).cloned());
        let cb = cb.ok_or_else(|| format!("unknown inproc RPC endpoint '{rpc_url}'"))?;
        let mut f = cb.borrow_mut();
        f(body)
    } else if let Some(rest) = rpc_url.strip_prefix("http://") {
        let (host_port, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let connect_addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        let mut stream = TcpStream::connect(&connect_addr)
            .map_err(|e| format!("failed connecting to {connect_addr}: {e}"))?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write failed: {e}"))?;
        let mut resp = String::new();
        stream
            .read_to_string(&mut resp)
            .map_err(|e| format!("read failed: {e}"))?;
        extract_http_json_body(&resp)
    } else if rpc_url.starts_with("https://") {
        let out = Command::new("curl")
            .args([
                "-sS",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "--data",
                body,
                rpc_url,
            ])
            .output()
            .map_err(|e| format!("failed running curl: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("unsupported RPC scheme in '{rpc_url}'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use odin_core::ed25519::pubkey_from_seed;
    use odin_core::{LIVE_WALLET, SYSTEM_PROGRAM_ID};

    #[test]
    fn http_header_and_chunked_stripping_work() {
        let plain = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"result\":\"ok\"}";
        assert_eq!(extract_http_json_body(plain).unwrap(), "{\"result\":\"ok\"}");

        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{\"result\"\r\n6\r\n:\"ok\"}\r\n0\r\n\r\n";
        assert_eq!(
            extract_http_json_body(chunked).unwrap(),
            "{\"result\":\"ok\"}"
        );
    }

    #[test]
    fn wire_transaction_roundtrips_through_decode() {
        let seed = [0x21u8; 32];
        let pk = Pubkey(pubkey_from_seed(&seed));
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&seed);
        raw[32..].copy_from_slice(&pk.0);
        let kp = SolanaKeypair::from_bytes(&raw).unwrap();
        let ix = BuiltIx {
            program_id: SYSTEM_PROGRAM_ID,
            accounts: vec![
                CpiAccountMeta {
                    pubkey: kp.pubkey,
                    is_signer: true,
                    is_writable: true,
                },
                CpiAccountMeta {
                    pubkey: LIVE_WALLET,
                    is_signer: false,
                    is_writable: true,
                },
            ],
            data: vec![2, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0],
        };
        let bh = [0x77; 32];
        let wire = build_wire_transaction(kp.pubkey, bh, &[&ix], &[&kp]);
        let decoded = decode_wire_transaction(&wire).unwrap();
        assert_eq!(decoded.recent_blockhash, bh);
        assert_eq!(decoded.instructions.len(), 1);
        assert_eq!(decoded.instructions[0].data, ix.data);
        assert_eq!(decoded.instructions[0].accounts[0].pubkey, kp.pubkey);
        assert!(decoded.instructions[0].accounts[0].is_signer);
        assert!(decoded.instructions[0].accounts[0].is_writable);
        assert!(!decoded.instructions[0].accounts[1].is_signer);
    }
}
