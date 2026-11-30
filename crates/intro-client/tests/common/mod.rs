//! Test harness: introduction servers on loopback, a signed operator list
//! in Zunker Post's format, and clients over Zunker Post's loopback
//! transport. Spec: none (test harness).
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use intro_client::{Client, OperatorKeys};
use intro_server::{Config, ManualClock, Server, Store};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zunker_client::signed_list::{
    maintainers_to_json, signed_to_json, Draft, DraftServer, DRAFT_FORMAT,
};
use zunker_client::{LoopbackTransport, OnionAddr, ServerList};
use zunker_core::signed_list::{derive_server_id, MaintainerSet, SignedList, SigningKey};

pub const ONIONS: [&str; 3] = [
    "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:7878",
    "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:7878",
    "ayxxvjzu6edjjbc7heqttryn5xp3zaygbhrvt7khjbbfjau73rehiwqd.onion:7878",
];
/// Some hours into 2027, in seconds.
pub const NOW: u64 = 500_000 * 3600;
pub const NOW_H: u32 = 500_000;
pub const POW_BITS: u32 = 6;

/// Operator `i`'s key, which signs its fetch receipts and is the
/// `operator_pubkey` of its entry in the signed list.
pub fn op_key(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[0x60 + i as u8; 32])
}

/// Operator `i`'s `server_id`, derived from its operator key as Zunker
/// Post's list format specifies.
pub fn server_id(i: usize) -> [u8; 32] {
    derive_server_id(&op_key(i).verifying_key().to_bytes(), &[0xbb; 32])
}

pub fn index_of(server_id_: &[u8; 32]) -> usize {
    (0..ONIONS.len())
        .find(|i| &server_id(*i) == server_id_)
        .unwrap()
}

pub struct Running {
    pub addr: SocketAddr,
    pub server: Arc<Server>,
    pub task: JoinHandle<()>,
}

/// Starts operator `i` with the given rate capacity, on a database at `db`.
pub async fn start(i: usize, capacity: u32, db: &str, clock: Arc<ManualClock>) -> Running {
    let cfg = Config::from_toml(&format!(
        "listen = \"127.0.0.1:0\"\nserver_id = \"{}\"\ndatabase = \"{db}\"\npow_bits = {POW_BITS}\n\
         rate_capacity = {capacity}\nrate_per_hour = {capacity}\noperator_key = \"{}\"\n",
        hex::encode(server_id(i)),
        hex::encode(op_key(i).to_bytes()),
    ))
    .unwrap();
    let store = Store::open(std::path::Path::new(db)).unwrap();
    let server = Arc::new(Server::new(cfg, store, clock));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(server.clone().serve(listener));
    Running { addr, server, task }
}

pub fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("intro-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A signed testnet list of operators `0..n` with real operator keys, loaded
/// the way a wallet does: verified against the maintainers and kept in a list
/// store.
pub fn operators(n: usize, dir: &std::path::Path) -> ServerList {
    let maint = SigningKey::from_bytes(&[0x42; 32]);
    let draft = Draft {
        format: DRAFT_FORMAT.into(),
        version: 1,
        issued_at: NOW_H - 1,
        expires_at: NOW_H + 24 * 90,
        network: "testnet".into(),
        servers: (0..n)
            .map(|i| DraftServer {
                server_id: hex::encode(server_id(i)),
                operator_pubkey: hex::encode(op_key(i).verifying_key().to_bytes()),
                registration_height: 100,
                onions: vec![ONIONS[i].into()],
                nym: None,
                size_classes: vec![2048, 32768, 262144],
                retention_days: 14,
                contact: "ops@example.org".into(),
            })
            .collect(),
    };
    let mut list = SignedList::unsigned(draft.to_body().unwrap()).unwrap();
    list.add_signature(&maint);
    let set = MaintainerSet::new(vec![maint.verifying_key().to_bytes()], 1).unwrap();
    intro_client::list::load_operators(
        &signed_to_json(&list),
        &maintainers_to_json(&set, None),
        &dir.join("operator-lists.json"),
        NOW_H,
    )
    .unwrap()
}

/// A loopback transport reaching `running`, keyed by the operators' onions.
pub fn loopback(running: &[&Running]) -> LoopbackTransport {
    let map: HashMap<OnionAddr, SocketAddr> = running
        .iter()
        .map(|r| {
            let i = index_of(&r.server.server_id());
            (ONIONS[i].parse().unwrap(), r.addr)
        })
        .collect();
    LoopbackTransport::new(map).unwrap()
}

/// The operator keys the list carries, for verifying fetch receipts.
pub fn operator_pubkeys(list: &ServerList) -> OperatorKeys {
    list.entries()
        .iter()
        .map(|e| {
            let k = op_key(index_of(&e.server_id)).verifying_key().to_bytes();
            (e.server_id, k)
        })
        .collect()
}

pub fn client(running: &[&Running], list: ServerList) -> Client {
    let keys = operator_pubkeys(&list);
    Client::new(Box::new(loopback(running)), list, POW_BITS).with_operator_keys(keys)
}
