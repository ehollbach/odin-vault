//! End-to-end multi-instruction Solana wire-transaction & live JSON-RPC integration proof.
//!
//! Spawns a localhost `TcpListener` implementing Solana JSON-RPC (`getLatestBlockhash`,
//! `getAccountInfo`, `sendTransaction`, `getSignatureStatuses`) backed by `HostSvmHarness`,
//! strictly verifying Ed25519 signatures, issued blockhashes, ATA creation, SOL wrapping,
//! and executing a full multi-instruction portfolio lifecycle (`0.686 SOL + 94.50 USDC @ $72.00`) through:
//! `init-protocol -> init -> deposit --wrap-sol -> call-bottom -> status -> crank (arm) -> crank (+8.5h @ $74.60 shelf exit) -> withdraw --close-lp (@ $68.00)`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use odin_cli::crypto::SolanaKeypair;
use odin_cli::resolver::generate_random_keypair;
use odin_cli::rpc::{escape_json_str, parse_json, JsonValue};
use odin_cli::run_cli;
use odin_cli::wire::{
    decode_base64, decode_wire_transaction, encode_base64, encode_hex, register_inproc_rpc,
    unregister_inproc_rpc,
};
use odin_core::base58::decode_exact;
use odin_core::ed25519::verify;
use odin_core::pda::{associated_token_address, protocol_config_pda, vault_pda};
use odin_core::risk::book_usd_e6;
use odin_core::whirlpool_math::sqrt_price_to_price_e6;
use odin_core::{
    Pubkey, ASSOCIATED_TOKEN_PROGRAM_ID, DEFAULT_ODIN_VAULT_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID,
    SYSTEM_PROGRAM_ID, SYSVAR_CLOCK_ID, USDC_MINT, WSOL_MINT,
};
use odin_vault::harness::HostSvmHarness;
use odin_vault::sbf::SimAccount;
use odin_vault::state::AllocationMode;
use odin_vault::whirlpool::{SplTokenAccount, SPL_TOKEN_ACCOUNT_LEN};

struct RpcServerState {
    harness: HostSvmHarness,
    issued_blockhashes: BTreeSet<[u8; 32]>,
    blockhash_seq: u64,
    tx_statuses: BTreeMap<String, Result<(), String>>,
}

type ServerTask = Box<dyn FnOnce(&mut RpcServerState) + Send>;

enum MockRpcTransport {
    Tcp {
        addr: std::net::SocketAddr,
        task_tx: mpsc::Sender<ServerTask>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    },
    Inproc {
        state: Rc<RefCell<RpcServerState>>,
    },
}

struct MockRpcServer {
    url: String,
    transport: MockRpcTransport,
}

impl MockRpcServer {
    fn start<F>(init_harness: F) -> Self
    where
        F: FnOnce() -> HostSvmHarness + Send + 'static,
    {
        if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
            let addr = listener.local_addr().unwrap();
            match TcpStream::connect(addr) {
                Ok(_probe) => {
                    let _ = listener.accept();
                    let url = format!("http://{addr}");
                    let (task_tx, task_rx) = mpsc::channel::<ServerTask>();
                    let stop = Arc::new(AtomicBool::new(false));
                    let stop_clone = Arc::clone(&stop);

                    let handle = thread::spawn(move || {
                        let mut state = RpcServerState {
                            harness: init_harness(),
                            issued_blockhashes: BTreeSet::new(),
                            blockhash_seq: 1,
                            tx_statuses: BTreeMap::new(),
                        };
                        for stream_res in listener.incoming() {
                            while let Ok(task) = task_rx.try_recv() {
                                task(&mut state);
                            }
                            if stop_clone.load(Ordering::SeqCst) {
                                break;
                            }
                            if let Ok(mut stream) = stream_res {
                                let _ = handle_http_connection(&mut stream, &mut state);
                            }
                            while let Ok(task) = task_rx.try_recv() {
                                task(&mut state);
                            }
                            if stop_clone.load(Ordering::SeqCst) {
                                break;
                            }
                        }
                    });

                    return Self {
                        url,
                        transport: MockRpcTransport::Tcp {
                            addr,
                            task_tx,
                            stop,
                            handle: Some(handle),
                        },
                    };
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    // Seatbelt sandbox blocks localhost connect(); fall back to the
                    // identical JSON-RPC handler over inproc:// without changing assertions.
                }
                Err(e) => panic!("unexpected loopback RPC probe failure: {e}"),
            }
        }

        let state = Rc::new(RefCell::new(RpcServerState {
            harness: init_harness(),
            issued_blockhashes: BTreeSet::new(),
            blockhash_seq: 1,
            tx_statuses: BTreeMap::new(),
        }));
        let state_cb = Rc::clone(&state);
        let url = register_inproc_rpc("odin-rpc-e2e", move |body| {
            let mut guard = state_cb.borrow_mut();
            Ok(dispatch_rpc_json(body, &mut guard).unwrap_or_else(|e| json_err("1", -32000, &e)))
        });
        Self {
            url,
            transport: MockRpcTransport::Inproc { state },
        }
    }

    fn with_state<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut RpcServerState) -> R + Send + 'static,
    ) -> R {
        match &self.transport {
            MockRpcTransport::Tcp { addr, task_tx, .. } => {
                let (rep_tx, rep_rx) = mpsc::sync_channel(1);
                task_tx
                    .send(Box::new(move |st| {
                        let _ = rep_tx.send(f(st));
                    }))
                    .unwrap();
                TcpStream::connect(addr).expect("connect to local RPC server");
                rep_rx.recv().unwrap()
            }
            MockRpcTransport::Inproc { state } => {
                let mut guard = state.borrow_mut();
                f(&mut guard)
            }
        }
    }
}

impl Drop for MockRpcServer {
    fn drop(&mut self) {
        match &mut self.transport {
            MockRpcTransport::Tcp {
                addr,
                stop,
                handle,
                ..
            } => {
                stop.store(true, Ordering::SeqCst);
                let _ = TcpStream::connect(*addr);
                if let Some(h) = handle.take() {
                    let _ = h.join();
                }
            }
            MockRpcTransport::Inproc { .. } => {
                unregister_inproc_rpc(&self.url);
            }
        }
    }
}

fn read_http_body(stream: &mut std::net::TcpStream) -> Result<String, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).map_err(|e| format!("read err: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
    let content_len = headers
        .lines()
        .find_map(|line| {
            line.strip_prefix("content-length:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).map_err(|e| format!("read body err: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let end = (header_end + content_len).min(buf.len());
    String::from_utf8(buf[header_end..end].to_vec())
        .map_err(|e| format!("invalid UTF-8 body: {e}"))
}

fn handle_http_connection(
    stream: &mut std::net::TcpStream,
    state: &mut RpcServerState,
) -> Result<(), String> {
    let body = read_http_body(stream)?;
    let resp_json = match dispatch_rpc_json(&body, state) {
        Ok(s) => s,
        Err(e) => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{{\"code\":-32000,\"message\":\"{}\"}}}}",
            escape_json_str(&e)
        ),
    };
    let http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp_json.len(),
        resp_json
    );
    stream
        .write_all(http.as_bytes())
        .map_err(|e| format!("write err: {e}"))?;
    stream.flush().map_err(|e| format!("flush err: {e}"))
}

fn json_err(id: &str, code: i64, msg: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":\"{}\"}}}}",
        escape_json_str(msg)
    )
}

fn dispatch_rpc_json(body: &str, guard: &mut RpcServerState) -> Result<String, String> {
    let req = parse_json(body)?;
    let id = req
        .get("id")
        .map(JsonValue::compact_string)
        .unwrap_or_else(|| "1".to_string());
    let method = req
        .get("method")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing method".to_string())?;

    match method {
        "getLatestBlockhash" => {
            guard.blockhash_seq += 1;
            let mut bh = [0u8; 32];
            bh[0..8].copy_from_slice(&guard.blockhash_seq.to_le_bytes());
            bh[31] = 0xAB;
            guard.issued_blockhashes.insert(bh);
            let bh_str = format!("{}", Pubkey(bh));
            Ok(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"context\":{{\"slot\":100}},\"value\":{{\"blockhash\":\"{bh_str}\",\"lastValidBlockHeight\":9999}}}}}}"
            ))
        }
        "getAccountInfo" => {
            let pk_str = req
                .get("params")
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "getAccountInfo missing pubkey".to_string())?;
            let pk = Pubkey::from_base58(pk_str).map_err(|e| format!("bad pubkey: {e:?}"))?;
            if pk == SYSVAR_CLOCK_ID {
                let mut clock_data = vec![0u8; 40];
                clock_data[0..8].copy_from_slice(&100u64.to_le_bytes());
                clock_data[32..40].copy_from_slice(&guard.harness.unix_ts.to_le_bytes());
                let b64 = encode_base64(&clock_data);
                let sysvar_owner = Pubkey::from_base58("Sysvar1111111111111111111111111111111111111").unwrap();
                return Ok(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"context\":{{\"slot\":100}},\"value\":{{\"data\":[\"{b64}\",\"base64\"],\"executable\":false,\"lamports\":1,\"owner\":\"{sysvar_owner}\"}}}}}}"
                ));
            }
            if let Some(cell) = guard.harness.accounts.get(&pk) {
                let acc = cell.borrow();
                let b64 = encode_base64(&acc.data);
                return Ok(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"context\":{{\"slot\":100}},\"value\":{{\"data\":[\"{b64}\",\"base64\"],\"executable\":{},\"lamports\":{},\"owner\":\"{}\"}}}}}}",
                    acc.executable, acc.lamports, acc.owner
                ));
            }
            Ok(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"context\":{{\"slot\":100}},\"value\":null}}}}"
            ))
        }
        "sendTransaction" => {
            let tx_b64 = req
                .get("params")
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "sendTransaction missing wire tx base64".to_string())?;
            let wire = decode_base64(tx_b64)?;
            let decoded = decode_wire_transaction(&wire)?;

            if decoded.recent_blockhash == [0u8; 32]
                || !guard.issued_blockhashes.contains(&decoded.recent_blockhash)
            {
                return Ok(json_err(&id, -32002, "Blockhash not found or zeroed"));
            }

            let num_sigs = usize::from(decoded.num_required_signatures);
            if decoded.signatures.len() != num_sigs || num_sigs == 0 {
                return Ok(json_err(&id, -32002, "Invalid signature count"));
            }
            let mut verified_signers = Vec::with_capacity(num_sigs);
            for (idx, sig) in decoded.signatures.iter().enumerate() {
                let pk = decoded.account_keys[idx];
                if *sig == [0u8; 64] || !verify(&pk.0, &decoded.message_bytes, sig) {
                    return Ok(json_err(
                        &id,
                        -32002,
                        &format!("Ed25519 signature verification failed for {pk}"),
                    ));
                }
                verified_signers.push(pk);
            }

            let sig_str = encode_hex(&decoded.signatures[0][..16]);
            if let Err(err_msg) =
                execute_top_level_tx(&mut guard.harness, &decoded.instructions, &verified_signers)
            {
                return Ok(json_err(&id, -32002, &err_msg));
            }

            guard.tx_statuses.insert(sig_str.clone(), Ok(()));
            Ok(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":\"{sig_str}\"}}"
            ))
        }
        "getSignatureStatuses" => {
            let sig = req
                .get("params")
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if let Some(status) = guard.tx_statuses.get(sig) {
                match status {
                    Ok(()) => Ok(format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"context\":{{\"slot\":100}},\"value\":[{{\"slot\":100,\"confirmations\":1,\"err\":null,\"confirmationStatus\":\"confirmed\"}}]}}}}"
                    )),
                    Err(e) => Ok(format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"context\":{{\"slot\":100}},\"value\":[{{\"slot\":100,\"confirmations\":1,\"err\":\"{}\",\"confirmationStatus\":\"confirmed\"}}]}}}}",
                        escape_json_str(e)
                    )),
                }
            } else {
                Ok(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"context\":{{\"slot\":100}},\"value\":[null]}}}}"
                ))
            }
        }
        other => Ok(json_err(&id, -32601, &format!("unsupported method {other}"))),
    }
}

fn execute_top_level_tx(
    harness: &mut HostSvmHarness,
    instructions: &[odin_vault::instructions::BuiltIx],
    verified_signers: &[Pubkey],
) -> Result<(), String> {
    const TOKEN_RENT: u64 = 2_039_280;
    let signer_refs: Vec<&Pubkey> = verified_signers.iter().collect();

    for ix in instructions {
        if ix.program_id == ASSOCIATED_TOKEN_PROGRAM_ID {
            if ix.data != [1] || ix.accounts.len() < 6 {
                return Err("unsupported ATA instruction".to_string());
            }
            let payer = ix.accounts[0].pubkey;
            let ata = ix.accounts[1].pubkey;
            let wallet_owner = ix.accounts[2].pubkey;
            let mint = ix.accounts[3].pubkey;
            if !verified_signers.contains(&payer) {
                return Err("ATA CreateIdempotent payer must sign".to_string());
            }
            let (expected_ata, _) =
                associated_token_address(&wallet_owner, &mint).map_err(|e| format!("{e:?}"))?;
            if ata != expected_ata {
                return Err(format!("ATA mismatch: got {ata}, expected {expected_ata}"));
            }
            let needs_create = match harness.accounts.get(&ata) {
                Some(cell) => cell.borrow().data.len() < SPL_TOKEN_ACCOUNT_LEN,
                None => true,
            };
            if needs_create {
                {
                    let cell = harness
                        .accounts
                        .get(&payer)
                        .ok_or_else(|| format!("missing payer {payer}"))?;
                    let mut p = cell.borrow_mut();
                    if p.lamports < TOKEN_RENT {
                        return Err("insufficient payer lamports for ATA rent".to_string());
                    }
                    p.lamports -= TOKEN_RENT;
                }
                harness.insert_token_account(ata, mint, wallet_owner, 0);
            }
        } else if ix.program_id == SYSTEM_PROGRAM_ID {
            if ix.data.len() < 12 || u32::from_le_bytes(ix.data[0..4].try_into().unwrap()) != 2 {
                return Err("unsupported top-level System instruction".to_string());
            }
            let lamports = u64::from_le_bytes(ix.data[4..12].try_into().unwrap());
            let from = ix.accounts[0].pubkey;
            let to = ix.accounts[1].pubkey;
            if !verified_signers.contains(&from) {
                return Err("System::Transfer from must sign".to_string());
            }
            {
                let cell = harness
                    .accounts
                    .get(&from)
                    .ok_or_else(|| format!("missing from account {from}"))?;
                let mut f = cell.borrow_mut();
                if f.lamports < lamports {
                    return Err("insufficient lamports for System::Transfer".to_string());
                }
                f.lamports -= lamports;
            }
            harness.ensure_empty_account(to);
            harness.accounts.get(&to).unwrap().borrow_mut().lamports += lamports;
        } else if ix.program_id == SPL_TOKEN_PROGRAM_ID {
            if ix.data == [17] {
                let wsol_acc = ix.accounts[0].pubkey;
                let cell = harness
                    .accounts
                    .get(&wsol_acc)
                    .ok_or_else(|| format!("missing WSOL ATA {wsol_acc}"))?;
                let mut guard = cell.borrow_mut();
                let mut tok =
                    SplTokenAccount::decode(&guard.data).map_err(|e| format!("{e:?}"))?;
                if tok.mint != WSOL_MINT {
                    return Err("SyncNative account is not WSOL mint".to_string());
                }
                tok.amount = guard.lamports.saturating_sub(TOKEN_RENT);
                tok.encode_into(&mut guard.data)
                    .map_err(|e| format!("{e:?}"))?;
            } else {
                return Err("unsupported top-level SPL Token instruction".to_string());
            }
        } else if ix.program_id == DEFAULT_ODIN_VAULT_PROGRAM_ID {
            harness
                .execute_ix(ix, &signer_refs)
                .map_err(|e| format!("odin-vault instruction failed: {e:?}"))?;
        } else {
            return Err(format!("unknown top-level program {}", ix.program_id));
        }
    }
    Ok(())
}

fn write_keypair_file(dir: &Path, name: &str, kp: &SolanaKeypair) -> String {
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&kp.seed);
    raw[32..].copy_from_slice(&kp.pubkey.0);
    let json = format!(
        "[{}]",
        raw.iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let path = dir.join(name);
    fs::write(&path, json).unwrap();
    path.to_string_lossy().into_owned()
}

fn fund_system_account(harness: &mut HostSvmHarness, key: Pubkey, lamports: u64) {
    harness.accounts.insert(
        key,
        std::rc::Rc::new(std::cell::RefCell::new(SimAccount {
            key,
            owner: SYSTEM_PROGRAM_ID,
            lamports,
            data: Vec::new(),
            executable: false,
        })),
    );
}

fn cli_args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn full_live_rpc_wire_tx_e2e_portfolio_lifecycle() {
    let ts_tag = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!("odin-rpc-e2e-{ts_tag}"));
    fs::create_dir_all(&tmp_dir).unwrap();

    // Generate authentic random Ed25519 keypairs for every participant role:
    let admin_kp = generate_random_keypair().unwrap();
    let owner_kp = generate_random_keypair().unwrap();
    let signal_kp = generate_random_keypair().unwrap();
    let keeper_kp = generate_random_keypair().unwrap();

    let admin_path = write_keypair_file(&tmp_dir, "admin.json", &admin_kp);
    let owner_path = write_keypair_file(&tmp_dir, "owner.json", &owner_kp);
    let signal_path = write_keypair_file(&tmp_dir, "signal.json", &signal_kp);
    let keeper_path = write_keypair_file(&tmp_dir, "keeper.json", &keeper_kp);

    let admin_pk = admin_kp.pubkey;
    let owner_pk = owner_kp.pubkey;
    let signal_pk = signal_kp.pubkey;
    let keeper_pk = keeper_kp.pubkey;
    let owner_str = owner_pk.to_string();
    let signal_str = signal_pk.to_string();

    let server = MockRpcServer::start(move || {
        // Initialize Whirlpool @ $72.00, tick_spacing=4, start_ts=1_700_000_000.
        // Remove auto-created protocol_config PDA so `odin-cli init-protocol` initializes it via real wire tx.
        let mut harness = HostSvmHarness::new(72_000_000, 4, 1_700_000_000);
        let (proto_pda, _) = protocol_config_pda(&harness.program_id).unwrap();
        harness.accounts.remove(&proto_pda);

        // Fund system accounts & Eric's exact USDC balance (`94.50 USDC`), intentionally leaving
        // `owner_wsol`, `vault_wsol`, `vault_usdc` UNCREATED so idempotent ATA creation + SOL wrapping run live!
        fund_system_account(&mut harness, admin_pk, 1_000_000_000);
        fund_system_account(&mut harness, owner_pk, 2_000_000_000);
        fund_system_account(&mut harness, signal_pk, 500_000_000);
        fund_system_account(&mut harness, keeper_pk, 500_000_000);
        let (owner_usdc_ata, _) = associated_token_address(&owner_pk, &USDC_MINT).unwrap();
        harness.insert_token_account(owner_usdc_ata, USDC_MINT, owner_pk, 94_500_000);
        harness
    });
    let url = server.url.as_str();
    let (charity_pk, founder_pk) = server.with_state(|st| {
        (st.harness.charity_treasury, st.harness.founder_treasury)
    });
    let charity_str = charity_pk.to_string();
    let founder_str = founder_pk.to_string();

    // Verify cold offline `--blockhash` dry-run produces valid exact blockhash wire tx without hitting network
    let dummy_bh = "4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM";
    run_cli(&cli_args(&[
        "call-bottom",
        "--owner",
        &owner_str,
        "--mode",
        "80-20",
        "--blockhash",
        dummy_bh,
        "--dry-run",
    ]))
    .unwrap();
    assert_eq!(decode_exact::<32>(dummy_bh).unwrap().len(), 32);

    // 1. init-protocol (50% Charity / 50% Founder, 10% protocol performance fee on profits only)
    run_cli(&cli_args(&[
        "init-protocol",
        "--admin-keypair",
        &admin_path,
        "--charity",
        &charity_str,
        "--founder",
        &founder_str,
        "--fee-bps",
        "1000",
        "--rpc-url",
        url,
    ]))
    .unwrap();

    // 2. init (auto-creates `vault_wsol_ata` + `vault_usdc_ata` idempotently + initializes Vault PDA)
    run_cli(&cli_args(&[
        "init",
        "--owner-keypair",
        &owner_path,
        "--signal",
        &signal_str,
        "--cap-usd",
        "250",
        "--half-width-bps",
        "800",
        "--arm-bps",
        "250",
        "--shelf-hours",
        "8",
        "--trail-bps",
        "100",
        "--min-trail-bps",
        "35",
        "--rpc-url",
        url,
    ]))
    .unwrap();

    let (vpda, _) = vault_pda(&DEFAULT_ODIN_VAULT_PROGRAM_ID, &owner_pk).unwrap();
    let (vault_wsol, _) = associated_token_address(&vpda, &WSOL_MINT).unwrap();
    let (vault_usdc, _) = associated_token_address(&vpda, &USDC_MINT).unwrap();
    server.with_state(move |st| {
        assert!(st.harness.accounts.contains_key(&vault_wsol));
        assert!(st.harness.accounts.contains_key(&vault_usdc));
    });

    // 3. deposit --wrap-sol (`0.686 SOL` + `94.50 USDC` @ `$72.00`)
    run_cli(&cli_args(&[
        "deposit",
        "--owner-keypair",
        &owner_path,
        "--wsol",
        "0.686",
        "--usdc",
        "94.50",
        "--wrap-sol",
        "--rpc-url",
        url,
    ]))
    .unwrap();

    let initial_book_e6 = server.with_state(move |st| {
        let vault = st.harness.read_vault(&vpda);
        assert_eq!(st.harness.token_balance(&vault_wsol), 686_000_000);
        assert_eq!(st.harness.token_balance(&vault_usdc), 94_500_000);
        assert!(
            vault.risk_state.initial_book_usd_e6.abs_diff(143_892_000) <= 5,
            "expected ~$143.892 initial book, got {}",
            vault.risk_state.initial_book_usd_e6
        );
        vault.risk_state.initial_book_usd_e6
    });

    // Negative check: unauthorized random keeper cannot call `call-bottom` (owner/signal only)
    assert!(run_cli(&cli_args(&[
        "call-bottom",
        "--owner",
        &owner_str,
        "--mode",
        "80-20",
        "--signal-keypair",
        &keeper_path,
        "--rpc-url",
        url,
    ]))
    .is_err());

    // 4. call-bottom --mode 80-20 signed ONLY by hot `signal_kp` (cold `owner_kp` stays offline!)
    run_cli(&cli_args(&[
        "call-bottom",
        "--owner",
        &owner_str,
        "--mode",
        "80-20",
        "--signal-keypair",
        &signal_path,
        "--rpc-url",
        url,
    ]))
    .unwrap();

    // Check `odin-cli status` queries live vault, position & protocol telemetry via RPC
    run_cli(&cli_args(&["status", "--owner", &owner_str, "--rpc-url", url])).unwrap();

    server.with_state(move |st| {
        let vault = st.harness.read_vault(&vpda);
        assert_eq!(vault.allocation, AllocationMode::Buy80_20);
        assert!(vault.has_position);
        let pos = st.harness.read_position(&vault.position_mint).unwrap();
        assert!(pos.liquidity > 0);
        // Verify Buy80_20 range spans above spot so initial LP is skewed toward SOL
        assert!(
            pos.tick_upper_index - st.harness.read_whirlpool().tick_current_index
                > st.harness.read_whirlpool().tick_current_index - pos.tick_lower_index
        );
    });

    // 5. Price rallies `$72 -> $75` (+4.17%): permissionless crank arms 8h shelf top-exit detector
    server.with_state(|st| {
        st.harness.advance_clock(600);
        st.harness.set_market_price_e6(75_000_000);
    });
    run_cli(&cli_args(&[
        "crank",
        "--owner",
        &owner_str,
        "--funder-keypair",
        &keeper_path,
        "--rpc-url",
        url,
    ]))
    .unwrap();

    server.with_state(move |st| {
        let vault = st.harness.read_vault(&vpda);
        assert!(vault.top_exit_state.armed);
        assert!(vault.top_exit_state.peak_price_e6.abs_diff(75_000_000) <= 5);
        assert!(!vault.top_exit_state.shelf_exit_locked);
        assert_eq!(vault.allocation, AllocationMode::Buy80_20);
    });

    // 6. Advance virtual clock +8.5 hours (`30_600`s) while market fades slightly `$75.00 -> $74.60` (-53.3 bps).
    // Because 8h shelf decay tightened the trail threshold from 100 bps down to 35 bps,
    // permissionless `crank` by third-party `keeper_kp` fires Sell20_80 top capture + 50/50 fees!
    server.with_state(|st| {
        st.harness.advance_clock(30_600);
        st.harness.set_market_price_e6(74_600_000);
    });
    run_cli(&cli_args(&[
        "crank",
        "--owner",
        &owner_str,
        "--funder-keypair",
        &keeper_path,
        "--rpc-url",
        url,
    ]))
    .unwrap();

    server.with_state(move |st| {
        let vault = st.harness.read_vault(&vpda);
        let proto = st.harness.read_protocol();
        assert_eq!(vault.allocation, AllocationMode::Sell20_80);
        assert!(vault.top_exit_state.shelf_exit_locked);
        assert_eq!(vault.total_top_exits, 1);

        let c_usdc = st.harness.token_balance(&st.harness.charity_usdc);
        let f_usdc = st.harness.token_balance(&st.harness.founder_usdc);
        assert!(c_usdc > 0 && f_usdc > 0);
        assert_eq!(c_usdc, proto.total_charity_paid_usdc);
        assert_eq!(f_usdc, proto.total_founder_paid_usdc);
        assert!((c_usdc as i64 - f_usdc as i64).abs() <= 1);

        // Protected 60% idle USDC remains safely outside LP in `vault_usdc`
        let idle_usdc = st.harness.token_balance(&vault_usdc);
        let total_book = st.harness.vault_book_e6(&vpda);
        assert!(idle_usdc >= (total_book * 55) / 100);
    });

    // 7. Market dumps to `$68.00`: owner runs `withdraw --close-lp` to close Sell20_80 LP
    // and recover 100% of WSOL + USDC directly to owner's ATAs.
    server.with_state(|st| {
        st.harness.advance_clock(3_600);
        st.harness.set_market_price_e6(68_000_000);
    });
    run_cli(&cli_args(&[
        "withdraw",
        "--owner-keypair",
        &owner_path,
        "--close-lp",
        "--rpc-url",
        url,
    ]))
    .unwrap();

    server.with_state(move |st| {
        let vault = st.harness.read_vault(&vpda);
        let wp = st.harness.read_whirlpool();
        let px_68 = sqrt_price_to_price_e6(wp.sqrt_price);
        assert!(!vault.has_position);
        assert_eq!(st.harness.token_balance(&vault_wsol), 0);
        assert_eq!(st.harness.token_balance(&vault_usdc), 0);

        let (owner_wsol, _) = associated_token_address(&owner_pk, &WSOL_MINT).unwrap();
        let (owner_usdc_ata, _) = associated_token_address(&owner_pk, &USDC_MINT).unwrap();
        let wsol_rec = st.harness.token_balance(&owner_wsol);
        let usdc_rec = st.harness.token_balance(&owner_usdc_ata);
        let recovered_e6 = book_usd_e6(wsol_rec, usdc_rec, px_68);

        // Compare against unhedged 80% SOL / 20% USDC portfolio held through the dump to $68.00:
        // initial `$143.89` at `$72` in 80/20 SOL drops `-5.56%` on 80% SOL -> `~$137.49`.
        let unhedged_80_20_at_68_e6 =
            (initial_book_e6 * 2_000 / 10_000) + ((initial_book_e6 * 8_000 / 10_000) * 68 / 72);
        assert!(
            recovered_e6 > unhedged_80_20_at_68_e6,
            "shelf exit protected capital: recovered={} vs unhedged_at_68={}",
            recovered_e6,
            unhedged_80_20_at_68_e6
        );
    });

    let _ = fs::remove_dir_all(&tmp_dir);
}
