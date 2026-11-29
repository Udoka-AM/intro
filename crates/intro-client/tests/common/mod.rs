//! Test harness: introduction servers on loopback, a signed operator list
//! in Zunker Post's format, and clients over Zunker Post's loopback
//! transport. Spec: none (test harness).
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use intro_client::Client;
use intro_server::{Config, ManualClock, Server, Store};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zunker_client::signed_list::{
    maintainers_to_json, signed_to_json, Draft, DraftServer, DRAFT_FORMAT,
};
use zunker_client::{LoopbackTransport, OnionAddr, ServerList};
use zunker_core::signed_list::{MaintainerSet, SignedList, SigningKey};

pub const ONIONS: [&str; 3] = [
    "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:7878",
    "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:7878",
    "ayxxvjzu6edjjbc7heqttryn5xp3zaygbhrvt7khjbbfjau73rehiwqd.onion:7878",
];
/// Some hours into 2027, in seconds.
pub const NOW: u64 = 500_000 * 3600;
pub const NOW_H: u32 = 500_000;
pub const POW_BITS: u32 = 6;

pub fn server_id(i: usize) -> [u8; 32] {
    [0x10 + i as u8; 32]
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
         rate_capacity = {capacity}\nrate_per_hour = {capacity}\n",
        hex::encode(server_id(i))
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

/// A signed testnet list of operators `0..n` (legacy entries), loaded the
/// way a wallet does: verified against the maintainers and kept in a list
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
                operator_pubkey: hex::encode([0u8; 32]),
                registration_height: 0,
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

pub fn client(running: &[&Running], list: ServerList) -> Client {
    let map: HashMap<OnionAddr, SocketAddr> = running
        .iter()
        .map(|r| {
            let i = (r.server.server_id()[0] - 0x10) as usize;
            (ONIONS[i].parse().unwrap(), r.addr)
        })
        .collect();
    Client::new(
        Box::new(LoopbackTransport::new(map).unwrap()),
        list,
        POW_BITS,
    )
}
