//! Authenticated v1 handshake and per-path encrypted records.
//! Wire constants and field layouts follow the published v1 protocol.
use super::kem::Exchange;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{AeadInPlace, Key, Nonce},
};
use anyhow::{Context, Result, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type Bytes32 = [u8; 32];
type Material = Zeroizing<Bytes32>;
const HS_LABEL: &[u8] = b"tsubasa-handshake-v1|";
const KEM: u8 = 14;
const PATHS: usize = 16;
const NUM_LIMIT: u64 = 1 << 56;
const MAX_HISTORY: usize = 32_768;

fn unix() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn expand(hk: &Hkdf<Sha256>, info: &[&[u8]]) -> Material {
    let mut out = Zeroizing::new([0; 32]);
    hk.expand_multi_info(info, &mut *out)
        .expect("32-byte HKDF output");
    out
}

fn aead(secret: &Bytes32) -> Aes256Gcm {
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(secret))
}

fn unlock(secret: &Aes256Gcm, nonce: &[u8], aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut plain = data.to_vec();
    secret
        .decrypt_in_place(Nonce::<Aes256Gcm>::from_slice(nonce), aad, &mut plain)
        .map_err(|_| anyhow::anyhow!("record authentication failed"))?;
    Ok(plain)
}

/// Derive once per password, outside the receive loop.
pub struct Secret(Material);

impl Secret {
    pub fn derive(password: &[u8]) -> Result<Self> {
        ensure!(!password.is_empty(), "missing password");
        let mut psk = Zeroizing::new([0; 32]);
        let params = Params::new(65536, 3, 4, Some(32)).map_err(|e| anyhow::anyhow!("{e}"))?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password, b"tsubasa-psk-v1\0\0", &mut *psk)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self(psk))
    }

    fn cipher(&self, client: &Bytes32, server: &[u8]) -> Aes256Gcm {
        let hk = Hkdf::<Sha256>::from_prk(&*self.0).expect("32-byte SHA-256 PRK");
        aead(&expand(&hk, &[HS_LABEL, client, server]))
    }
}

fn welcome(key: Aes256Gcm, public: &Bytes32, id: Option<u32>, pq: bool) -> Result<Vec<u8>> {
    let mut nonce = [0; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut plain = unix()?.to_be_bytes().to_vec();
    if let Some(sid) = id {
        plain.extend(sid.to_be_bytes());
        plain.extend([1, 1, 1]);
    } else {
        plain.extend([1, 2, 1, 1]);
    }
    plain.extend([2, 8]);
    plain.extend((pq as u64).to_le_bytes());
    plain.resize(if id.is_some() { 68 } else { 64 }, 0);
    key.encrypt_in_place((&nonce).into(), public, &mut plain)
        .map_err(|_| anyhow::anyhow!("handshake encryption failed"))?;
    let mut out = Vec::with_capacity(128);
    if id.is_none() {
        out.extend([0; 4]);
    }
    out.extend(public);
    out.extend(nonce);
    out.extend(plain);
    Ok(out)
}

fn validate(msg: &[u8], response: bool, pq: bool) -> Result<()> {
    let stamp = u64::from_be_bytes(msg[..8].try_into()?);
    ensure!(
        unix()?.abs_diff(stamp) <= 120,
        "outside handshake time window"
    );
    let mut fields = &msg[if response { 12 } else { 8 }..];
    let (mut version, mut capabilities) = (None, None);
    while let Some((&kind, rest)) = fields.split_first() {
        if kind == 0 {
            break;
        }
        let (&size, rest) = rest.split_first().context("truncated field")?;
        let (value, next) = rest
            .split_at_checked(size as usize)
            .context("truncated value")?;
        fields = next;
        match kind {
            1 => {
                ensure!(version.is_none(), "duplicate version");
                version = Some(if response {
                    value == [1]
                } else {
                    value.len() == 2 && value[0] <= 1 && value[1] >= 1
                });
            }
            2 => {
                ensure!(capabilities.is_none(), "duplicate capabilities");
                capabilities = Some(value.first().is_some_and(|x| x & 1 != 0));
            }
            _ => {}
        }
    }
    ensure!(version == Some(true), "incompatible protocol");
    ensure!(
        !pq || capabilities == Some(true),
        "hybrid exchange required"
    );
    Ok(())
}

/// Each retry requires a new ephemeral key. One offer produces at most one session.
pub struct Initiator {
    psk: Secret,
    private: StaticSecret,
    pq: bool,
    used: AtomicBool,
}
impl Initiator {
    pub fn begin(psk: &Secret, pq: bool) -> Result<(Self, Vec<u8>)> {
        let private = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&private).to_bytes();
        let init = welcome(psk.cipher(&public, &[]), &public, None, pq)?;
        Ok((
            Self {
                psk: Secret(psk.0.clone()),
                private,
                pq,
                used: AtomicBool::new(false),
            },
            init,
        ))
    }
    pub fn finish(&self, response: &[u8]) -> Result<Session> {
        ensure!((128..=4096).contains(&response.len()), "bad response size");
        let client = PublicKey::from(&self.private).to_bytes();
        let server: Bytes32 = response[..32].try_into()?;
        let msg = unlock(
            &self.psk.cipher(&client, &server),
            &response[32..44],
            &server,
            &response[44..],
        )?;
        validate(&msg, true, self.pq)?;
        let id = u32::from_be_bytes(msg[8..12].try_into()?);
        ensure!(id != 0, "session refused");
        ensure!(
            !self.used.swap(true, Ordering::AcqRel),
            "response already accepted"
        );
        Session::new(&self.psk, &self.private, server, id, true, self.pq)
    }
}

#[derive(Default)]
pub struct Acceptor {
    accepted: HashMap<Bytes32, Instant>,
    next_sweep: Option<Instant>,
}
impl Acceptor {
    pub fn accept(&mut self, psk: &Secret, init: &[u8], pq: bool) -> Result<(Session, Vec<u8>)> {
        ensure!(
            (128..=4096).contains(&init.len()) && init.starts_with(&[0; 4]),
            "invalid init"
        );
        let client: Bytes32 = init[4..36].try_into()?;
        let msg = unlock(
            &psk.cipher(&client, &[]),
            &init[36..48],
            &client,
            &init[48..],
        )?;
        validate(&msg, false, pq)?;
        let now = Instant::now();
        if self.next_sweep.is_none_or(|t| now >= t) {
            self.accepted.retain(|_, expiry| *expiry > now);
            self.next_sweep = Some(now + Duration::from_secs(1));
        }
        ensure!(
            self.accepted.len() < MAX_HISTORY && !self.accepted.contains_key(&client),
            "replay or busy"
        );
        let id = loop {
            let n = OsRng.next_u32();
            if n != 0 {
                break n;
            }
        };
        let private = StaticSecret::random_from_rng(OsRng);
        let server = PublicKey::from(&private).to_bytes();
        let session = Session::new(psk, &private, client, id, false, pq)?;
        let response = welcome(psk.cipher(&client, &server), &server, Some(id), pq)?;
        self.accepted.insert(client, now + Duration::from_secs(241));
        Ok((session, response))
    }
}

// A ring of tagged 64-record blocks avoids shifting an 8,128-bit window.
#[derive(Default)]
struct Window {
    highest: u64,
    words: Vec<(u64, u64)>,
}
impl Window {
    fn admit(&mut self, n: u64) -> Result<()> {
        ensure!(self.highest.saturating_sub(n) < 8128, "stale record");
        if self.words.is_empty() {
            self.words.resize(128, (0, 0));
        }
        let block = n >> 6;
        let (tag, bits) = &mut self.words[block as usize % 128];
        if *tag != block {
            *tag = block;
            *bits = 0;
        }
        let bit = 1 << (n & 63);
        ensure!(*bits & bit == 0, "replayed record");
        *bits |= bit;
        self.highest = self.highest.max(n);
        Ok(())
    }
}

struct Phase {
    tx: Aes256Gcm,
    rx: Aes256Gcm,
    next: [u64; PATHS],
    windows: [Window; PATHS],
}
impl Phase {
    fn new(client: bool, c2s: Material, s2c: Material) -> Self {
        let (tx, rx) = if client { (c2s, s2c) } else { (s2c, c2s) };
        Self {
            tx: aead(&tx),
            rx: aead(&rx),
            next: [0; PATHS],
            windows: Default::default(),
        }
    }
}

pub struct Session {
    id: u32,
    client: bool,
    pq: bool,
    base: Option<Box<Phase>>,
    hybrid: Option<Box<Phase>>,
    chain: Option<Material>,
    exchange: Option<Box<Exchange>>,
}
impl Session {
    fn new(
        psk: &Secret,
        private: &StaticSecret,
        peer: Bytes32,
        id: u32,
        client: bool,
        pq: bool,
    ) -> Result<Self> {
        let public = PublicKey::from(private).to_bytes();
        let dh = private.diffie_hellman(&PublicKey::from(peer));
        ensure!(dh.was_contributory(), "weak peer key");
        let (c, s) = if client {
            (public, peer)
        } else {
            (peer, public)
        };
        let hk = Hkdf::<Sha256>::new(Some(&*psk.0), dh.as_bytes());
        let c2s = expand(&hk, &[b"tsubasa key c2s v0|", &c, &s, &[1]]);
        let s2c = expand(&hk, &[b"tsubasa key s2c v0|", &c, &s, &[1]]);
        let chain = pq.then(|| {
            expand(
                &hk,
                &[b"tsubasa chain v1|", &c, &s, &[1], &1u64.to_le_bytes()],
            )
        });
        Ok(Self {
            id,
            client,
            pq,
            base: Some(Box::new(Phase::new(client, c2s, s2c))),
            hybrid: None,
            chain,
            exchange: pq.then(|| Box::new(Exchange::new(client))),
        })
    }
    pub fn id(&self) -> u32 {
        self.id
    }
    pub fn ready(&self) -> bool {
        !self.pq || self.hybrid.is_some()
    }
    pub fn seal(&mut self, path: u8, frame: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            self.ready() && frame.first().is_some_and(|k| *k != KEM),
            "invalid frame or unfinished handshake"
        );
        self.encrypt(path, frame, self.pq)
    }
    fn encrypt(&mut self, path: u8, frame: &[u8], hybrid: bool) -> Result<Vec<u8>> {
        let p = if hybrid {
            &mut self.hybrid
        } else {
            &mut self.base
        }
        .as_mut()
        .context("phase retired")?;
        let next = p.next.get_mut(path as usize).context("invalid path")?;
        ensure!(
            *next < NUM_LIMIT && frame.len() <= 65507 - 28,
            "record too large or counter exhausted"
        );
        let counter = ((hybrid as u64) << 63) | ((path as u64) << 56) | *next;
        *next += 1;
        let mut out = Vec::with_capacity(28 + frame.len());
        out.extend(self.id.to_be_bytes());
        out.extend(counter.to_be_bytes());
        out.extend(frame);
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        let (aad, body) = out.split_at_mut(12);
        let tag =
            p.tx.encrypt_in_place_detached((&nonce).into(), aad, body)
                .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        out.extend(tag);
        Ok(out)
    }
    pub fn open(&mut self, packet: &[u8]) -> Result<(u8, Vec<u8>)> {
        ensure!(
            (29..=65507).contains(&packet.len()) && packet.starts_with(&self.id.to_be_bytes()),
            "invalid packet"
        );
        let counter = u64::from_be_bytes(packet[4..12].try_into()?);
        let path = packet[4] & 127;
        ensure!((path as usize) < PATHS, "invalid path");
        let hybrid = counter >> 63 != 0;
        let p = if hybrid {
            &mut self.hybrid
        } else {
            &mut self.base
        }
        .as_mut()
        .context("invalid phase")?;
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&packet[4..12]);
        let frame = unlock(&p.rx, &nonce, &packet[..12], &packet[12..])?;
        ensure!(
            (frame[0] == KEM) == (self.pq && !hybrid),
            "frame not allowed in this phase"
        );
        p.windows[path as usize].admit(counter & (NUM_LIMIT - 1))?;
        if hybrid {
            self.base = None;
            self.exchange = None;
        }
        Ok((path, frame))
    }
    /// On the initiator, pass None on handshake completion and on retry timers.
    /// On both endpoints, pass Some only for authenticated KEM frames returned by open.
    pub fn exchange(&mut self, frame: Option<&[u8]>) -> Result<Vec<Vec<u8>>> {
        let Some(state) = self.exchange.as_mut() else {
            return Ok(Vec::new());
        };
        let (frames, material) = state.step(frame)?;
        let mut packets = frames
            .iter()
            .map(|f| self.encrypt(0, f, false))
            .collect::<Result<Vec<_>>>()?;
        if let Some((shared, h)) = material {
            let chain = self.chain.take().context("duplicate exchange")?;
            let hk = Hkdf::<Sha256>::new(Some(&*chain), &*shared);
            let c2s = expand(&hk, &[b"tsubasa key c2s pq v1|", &h]);
            let s2c = expand(&hk, &[b"tsubasa key s2c pq v1|", &h]);
            self.hybrid = Some(Box::new(Phase::new(self.client, c2s, s2c)));
            if self.client {
                self.exchange = None;
                self.base = None;
                packets.push(self.seal(0, &[3])?);
            }
        }
        Ok(packets)
    }
}
