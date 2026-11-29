//! `intro-cli`: the Tachyon Introduction Service v0 from the command line.
//! Testnet prototype. Spec: `SPEC.md`.
//!
//! Recipient: `keygen`, `handle`, `publish-batch`, `refill`, `status`,
//! `recover`. Sender: `fetch-address`, `verify`, `first-contact` (a stand-in
//! for the payment protocol's opening transaction). Local testing:
//! `dev-list` (a signed operator list for local servers).
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use intro_client::list::load_operators;
use intro_client::{Client, RecipientState};
use intro_core::derive::tag0;
use intro_core::params::{CT_LEN, DEFAULT_POW_BITS, DEFAULT_REPLICAS, EK_LEN, PK_LEN, SIG_LEN};
use intro_core::recovery::{high_water, reconcile, FirstContact, FirstContactDb};
use intro_core::{AddressEntry, Handle, IntroKeys, SignedEntry};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use zunker_client::client::{hours, now_secs};
use zunker_client::signed_list::{
    maintainers_to_json, read_text, signed_to_json, write_atomic, Draft, DraftServer, DRAFT_FORMAT,
};
use zunker_client::transport::{tor, ArtiDirs};
use zunker_client::{ArtiTransport, LoopbackTransport, OnionAddr, SocksTransport, Transport};
use zunker_core::signed_list::{MaintainerSet, SignedList, SigningKey};

#[derive(Parser)]
#[command(
    name = "intro-cli",
    version,
    about = "Tachyon Introduction Service v0 (testnet prototype)"
)]
struct Cli {
    /// Where local state lives (operator list store, recipient state, Tor cache).
    #[arg(long, global = true, default_value = ".intro-local")]
    data_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum TorMode {
    /// Embedded arti, falling back to a local tor.
    Auto,
    /// Embedded arti only.
    Arti,
    /// A local tor's SOCKS port only.
    System,
}

#[derive(clap::Args)]
struct Net {
    /// Signed operator list (Zunker Post signed Server List format).
    #[arg(long)]
    operators: PathBuf,
    /// Maintainers file the list is checked against.
    #[arg(long)]
    maintainers: PathBuf,
    /// How to reach Tor.
    #[arg(long, value_enum, default_value = "auto")]
    tor: TorMode,
    /// Local tor SOCKS proxy.
    #[arg(long, default_value = zunker_client::transport::DEFAULT_SOCKS_PROXY)]
    socks: SocketAddr,
    /// Local testing only: reach ONION at a loopback address instead of
    /// through Tor (`<onion>:<port>=127.0.0.1:<port>`); repeat per server.
    #[arg(long = "insecure-loopback", value_name = "ONION=ADDR")]
    loopback: Vec<String>,
    /// Proof-of-work difficulty the operators require.
    #[arg(long, default_value_t = DEFAULT_POW_BITS)]
    pow_bits: u32,
}

#[derive(clap::Args)]
struct SeedArg {
    /// File holding the wallet seed as hex (testnet test seed).
    #[arg(long)]
    seed_file: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Write a fresh random 32-byte test seed (owner-only file).
    Keygen {
        /// Output file; never overwritten.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the handle to publish.
    Handle {
        #[command(flatten)]
        seed: SeedArg,
    },
    /// Upload COUNT fresh signed addresses to each of the REPLICAS best
    /// operators for the handle (disjoint index ranges).
    PublishBatch {
        #[command(flatten)]
        seed: SeedArg,
        #[command(flatten)]
        net: Net,
        /// Entries per operator.
        #[arg(long, default_value_t = 32)]
        count: u32,
        /// Operators to spread over.
        #[arg(long, default_value_t = DEFAULT_REPLICAS)]
        replicas: usize,
        /// Days until the entries expire.
        #[arg(long, default_value_t = 30)]
        expiry_days: u32,
    },
    /// Top up every operator holding fewer than LOW_WATER unserved entries.
    Refill {
        #[command(flatten)]
        seed: SeedArg,
        #[command(flatten)]
        net: Net,
        /// Refill below this many unserved entries.
        #[arg(long, default_value_t = 8)]
        low_water: u32,
        /// Entries to add.
        #[arg(long, default_value_t = 32)]
        count: u32,
        /// Days until the new entries expire.
        #[arg(long, default_value_t = 30)]
        expiry_days: u32,
    },
    /// Show the handle's state at every operator.
    Status {
        #[command(flatten)]
        seed: SeedArg,
        #[command(flatten)]
        net: Net,
    },
    /// As a sender: fetch one fresh, verified address for HANDLE.
    FetchAddress {
        /// The recipient's handle (tintro0test:...).
        #[arg(long)]
        handle: String,
        #[command(flatten)]
        net: Net,
        /// Where to write the address.
        #[arg(long)]
        out: PathBuf,
    },
    /// Check an address file against a handle, offline.
    Verify {
        /// The recipient's handle.
        #[arg(long)]
        handle: String,
        /// Address file from fetch-address.
        #[arg(long)]
        address: PathBuf,
    },
    /// Simulation: encapsulate to an address and append the first contact
    /// (tag_0, c) to a JSON first-contact DB, as the opening transaction
    /// would put it on chain.
    FirstContact {
        /// Address file from fetch-address.
        #[arg(long)]
        address: PathBuf,
        /// JSON first-contact DB to append to.
        #[arg(long)]
        db: PathBuf,
        /// Block height to record.
        #[arg(long, default_value_t = 0)]
        height: u32,
    },
    /// Restore: reconcile indices handed out with first-contact lookups.
    Recover {
        #[command(flatten)]
        seed: SeedArg,
        #[command(flatten)]
        net: Net,
        /// JSON first-contact DB (stand-in for PIR queries).
        #[arg(long)]
        db: PathBuf,
        /// Extra indices to scan past the high-water mark.
        #[arg(long, default_value_t = 64)]
        gap: u32,
    },
    /// Local testing: write a signed testnet operator list and its
    /// maintainers file for SERVER_ID=ONION pairs.
    DevList {
        /// Output list.
        #[arg(long)]
        out: PathBuf,
        /// Output maintainers file.
        #[arg(long)]
        maintainers_out: PathBuf,
        /// `<64 hex server_id>=<onion>:<port>`, repeat per operator.
        #[arg(long = "server", required = true)]
        servers: Vec<String>,
    },
}

/// An address file. Spec: none (tooling).
#[derive(Serialize, Deserialize)]
struct AddressFile {
    format: String,
    handle_id: String,
    server_id: String,
    pk: String,
    ek: String,
    expiry_hours: u32,
    sig: String,
    tag0: String,
}

const ADDRESS_FORMAT: &str = "tachyon-intro-address-0";

/// A first-contact DB file: tag_0 hex -> records. Spec: none (simulation).
#[derive(Default, Serialize, Deserialize)]
struct DbFile {
    first_contacts: HashMap<String, Vec<DbRecord>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct DbRecord {
    c: String,
    height: u32,
}

impl FirstContactDb for DbFile {
    fn lookup(&self, tag: &[u8; 32]) -> Vec<FirstContact> {
        self.first_contacts
            .get(&hex::encode(tag))
            .map(|v| {
                v.iter()
                    .filter_map(|r| {
                        let c: [u8; CT_LEN] = hex::decode(&r.c).ok()?.try_into().ok()?;
                        Some(FirstContact {
                            c: Box::new(c),
                            memo: vec![],
                            height: r.height,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

type Res<T> = Result<T, String>;

fn hex_arr<const N: usize>(s: &str, what: &str) -> Res<[u8; N]> {
    hex::decode(s.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{what}: expected {} hex characters", 2 * N))
}

fn keys(seed: &SeedArg) -> Res<IntroKeys> {
    let text = Zeroizing::new(read_text(&seed.seed_file).map_err(|e| e.to_string())?);
    let bytes = Zeroizing::new(hex::decode(text.trim()).map_err(|_| "seed file must be hex")?);
    IntroKeys::from_seed(&bytes).map_err(|e| e.to_string())
}

fn ensure_dir(d: &Path) -> Res<()> {
    std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))
}

async fn client(dir: &Path, net: &Net) -> Res<Client> {
    ensure_dir(dir)?;
    let list = load_operators(
        &read_text(&net.operators).map_err(|e| e.to_string())?,
        &read_text(&net.maintainers).map_err(|e| e.to_string())?,
        &dir.join("operator-lists.json"),
        hours(now_secs()),
    )?;
    let transport = if net.loopback.is_empty() {
        let dirs = ArtiDirs {
            state: dir.join("arti/state"),
            cache: dir.join("arti/cache"),
        };
        eprintln!("Connecting to Tor...");
        let t: Result<Box<dyn Transport>, _> = match net.tor {
            TorMode::Auto => tor(&dirs, net.socks).await,
            TorMode::Arti => ArtiTransport::bootstrap(&dirs)
                .await
                .map(|t| Box::new(t) as Box<dyn Transport>),
            TorMode::System => SocksTransport::connect(net.socks)
                .await
                .map(|t| Box::new(t) as Box<dyn Transport>),
        };
        t.map_err(|e| e.to_string())?
    } else {
        eprintln!("warning: --insecure-loopback bypasses Tor (local testing only)");
        let map = net
            .loopback
            .iter()
            .map(|m| {
                let (o, a) = m.split_once('=').ok_or("expected ONION=ADDR")?;
                let o: OnionAddr = o.parse().map_err(|_| format!("bad onion {o}"))?;
                let a: SocketAddr = a.parse().map_err(|_| format!("bad address {a}"))?;
                Ok((o, a))
            })
            .collect::<Res<HashMap<_, _>>>()?;
        Box::new(LoopbackTransport::new(map).map_err(|e| e.to_string())?)
    };
    Ok(Client::new(transport, list, net.pow_bits))
}

fn short(id: &[u8; 32]) -> String {
    hex::encode(&id[..8])
}

async fn run(cli: Cli) -> Res<()> {
    let dir = cli.data_dir;
    let state_path = dir.join("recipient-state.json");
    let now_h = hours(now_secs());
    match cli.command {
        Command::Keygen { out } => {
            if out.exists() {
                return Err(format!("{} exists; not overwriting", out.display()));
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|e| e.to_string())?;
            write_atomic(&out, &format!("{}\n", hex::encode(*seed)), true)
                .map_err(|e| e.to_string())?;
            println!("wrote a testnet test seed to {}", out.display());
        }
        Command::Handle { seed } => println!("{}", keys(&seed)?.handle().encode()),
        Command::PublishBatch {
            seed,
            net,
            count,
            replicas,
            expiry_days,
        } => {
            let k = keys(&seed)?;
            let c = client(&dir, &net).await?;
            let mut st = RecipientState::load(&state_path)?;
            let res = c
                .publish(
                    &k,
                    &mut st,
                    count,
                    replicas,
                    now_h + expiry_days * 24,
                    now_h,
                )
                .await;
            st.save(&state_path)?;
            for p in res.map_err(|e| e.to_string())? {
                println!(
                    "operator {}: uploaded indices {}..{} ({} unserved there)",
                    short(&p.server_id),
                    p.first,
                    p.first + p.count,
                    p.remaining
                );
            }
        }
        Command::Refill {
            seed,
            net,
            low_water,
            count,
            expiry_days,
        } => {
            let k = keys(&seed)?;
            let c = client(&dir, &net).await?;
            let mut st = RecipientState::load(&state_path)?;
            let res = c
                .refill(
                    &k,
                    &mut st,
                    low_water,
                    count,
                    now_h + expiry_days * 24,
                    now_h,
                )
                .await;
            st.save(&state_path)?;
            if res.is_empty() {
                println!("no operator holds entries for this handle; run publish-batch");
            }
            for r in res {
                match r {
                    Ok(Some(p)) => println!(
                        "operator {}: refilled {}..{} ({} unserved)",
                        short(&p.server_id),
                        p.first,
                        p.first + p.count,
                        p.remaining
                    ),
                    Ok(None) => println!("an operator is above the low-water mark"),
                    Err(e) => eprintln!("refill failed at an operator: {e}"),
                }
            }
        }
        Command::Status { seed, net } => {
            let k = keys(&seed)?;
            let c = client(&dir, &net).await?;
            let hid = k.handle().id();
            for op in c.operators_for(&hid) {
                match c.status(&k, op, now_h).await {
                    Ok(s) => println!(
                        "operator {}: next_index {}, unserved {}, served {}",
                        short(&op.server_id),
                        s.next_index,
                        s.remaining,
                        s.served.len()
                    ),
                    Err(e) => println!("operator {}: {e}", short(&op.server_id)),
                }
            }
        }
        Command::FetchAddress { handle, net, out } => {
            let h = Handle::parse(&handle).map_err(|e| e.to_string())?;
            let c = client(&dir, &net).await?;
            let f = c
                .fetch_address(&h, now_secs())
                .await
                .map_err(|e| e.to_string())?;
            let e = &f.entry;
            let file = AddressFile {
                format: ADDRESS_FORMAT.into(),
                handle_id: hex::encode(h.id()),
                server_id: hex::encode(f.server_id),
                pk: hex::encode(e.entry.pk),
                ek: hex::encode(&e.entry.ek[..]),
                expiry_hours: e.entry.expiry_hours,
                sig: hex::encode(e.sig),
                tag0: hex::encode(tag0(&e.entry.ek)),
            };
            write_atomic(
                &out,
                &serde_json::to_string_pretty(&file).expect("json"),
                false,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "verified fresh address from operator {} (tag_0 {}) -> {}",
                short(&f.server_id),
                &file.tag0[..16],
                out.display()
            );
        }
        Command::Verify { handle, address } => {
            let h = Handle::parse(&handle).map_err(|e| e.to_string())?;
            let e = read_address(&address)?;
            e.verify(&h, now_h).map_err(|e| format!("INVALID: {e}"))?;
            println!(
                "OK: signed by the handle, expires at hour {}, tag_0 {}",
                e.entry.expiry_hours,
                hex::encode(tag0(&e.entry.ek))
            );
        }
        Command::FirstContact {
            address,
            db,
            height,
        } => {
            let e = read_address(&address)?;
            let fc = intro_core::kem::first_contact(&e.entry.ek, &mut rand::rng())
                .ok_or("invalid ek")?;
            let mut file: DbFile = match std::fs::read_to_string(&db) {
                Ok(t) => serde_json::from_str(&t).map_err(|e| e.to_string())?,
                Err(_) => DbFile::default(),
            };
            file.first_contacts
                .entry(hex::encode(fc.tag0))
                .or_default()
                .push(DbRecord {
                    c: hex::encode(&fc.c[..]),
                    height,
                });
            write_atomic(
                &db,
                &serde_json::to_string_pretty(&file).expect("json"),
                false,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "first contact recorded under tag_0 {}",
                hex::encode(fc.tag0)
            );
        }
        Command::Recover { seed, net, db, gap } => {
            let k = keys(&seed)?;
            let c = client(&dir, &net).await?;
            let (served, hw_ops, failed) = c.served_everywhere(&k, now_h).await;
            for (id, e) in &failed {
                eprintln!(
                    "warning: operator {} unreachable ({e}); its served indices are unknown",
                    short(id)
                );
            }
            let local = RecipientState::load(&state_path)
                .map(|s| s.next_index)
                .unwrap_or(0);
            let file: DbFile = serde_json::from_str(&read_text(&db).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            let hw = high_water([hw_ops, local]);
            let r = reconcile(&k, hw, gap, &served, &file);
            println!(
                "scanned {} indices (high-water {hw} + gap {gap})",
                r.scanned
            );
            for ch in &r.channels {
                println!(
                    "channel: index {} first contact at height {}",
                    ch.index, ch.height
                );
            }
            println!("pending (served, not yet paid): {:?}", r.pending);
            println!(
                "double-served (one ek, several first contacts): {:?}",
                r.double_served
            );
            println!(
                "unreported (paid, no operator reports serving): {:?}",
                r.unreported
            );
            println!("operators report {} served indices", served.len());
        }
        Command::DevList {
            out,
            maintainers_out,
            servers,
        } => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|e| e.to_string())?;
            let maint = SigningKey::from_bytes(&seed);
            let draft = Draft {
                format: DRAFT_FORMAT.into(),
                version: 1,
                issued_at: now_h.saturating_sub(1),
                expires_at: now_h + 24 * 30,
                network: "testnet".into(),
                servers: servers
                    .iter()
                    .map(|s| {
                        let (id, onion) = s.split_once('=').ok_or("expected SERVER_ID=ONION")?;
                        hex_arr::<32>(id, "server_id")?;
                        Ok(DraftServer {
                            server_id: id.into(),
                            operator_pubkey: hex::encode([0u8; 32]),
                            registration_height: 0,
                            onions: vec![onion.into()],
                            nym: None,
                            size_classes: vec![2048, 32768, 262144],
                            retention_days: 14,
                            contact: String::new(),
                        })
                    })
                    .collect::<Res<Vec<_>>>()?,
            };
            let body = draft.to_body().map_err(|e| e.to_string())?;
            let mut list = SignedList::unsigned(body).map_err(|e| e.to_string())?;
            list.add_signature(&maint);
            let set = MaintainerSet::new(vec![maint.verifying_key().to_bytes()], 1)
                .map_err(|e| e.to_string())?;
            write_atomic(&out, &signed_to_json(&list), false).map_err(|e| e.to_string())?;
            write_atomic(
                &maintainers_out,
                &maintainers_to_json(
                    &set,
                    Some("local testing only; the signing key was discarded"),
                ),
                false,
            )
            .map_err(|e| e.to_string())?;
            println!("wrote {} and {}", out.display(), maintainers_out.display());
        }
    }
    Ok(())
}

fn read_address(path: &Path) -> Res<SignedEntry> {
    let f: AddressFile = serde_json::from_str(&read_text(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if f.format != ADDRESS_FORMAT {
        return Err(format!("format must be {ADDRESS_FORMAT}"));
    }
    Ok(SignedEntry {
        entry: AddressEntry {
            pk: hex_arr::<PK_LEN>(&f.pk, "pk")?,
            ek: Box::new(hex_arr::<EK_LEN>(&f.ek, "ek")?),
            expiry_hours: f.expiry_hours,
        },
        sig: hex_arr::<SIG_LEN>(&f.sig, "sig")?,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
