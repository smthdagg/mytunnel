//! Section 6 hybrid exchange. The surrounding authenticated channel supplies
//! replay protection, phase separation and the transcript-bound KDF.
use super::frames::gf;
use anyhow::{Context, Result, ensure};
use ml_kem::{
    Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, SharedKey,
    kem::{Decapsulate, Encapsulate},
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

type Private = <MlKem768 as KemCore>::DecapsulationKey;
type Public = <MlKem768 as KemCore>::EncapsulationKey;
type Keys = (Zeroizing<[u8; 32]>, [u8; 32]);
type Action = (Vec<Vec<u8>>, Option<Keys>);
const WIDTH: usize = 89;
const PUBLIC_LEN: usize = 1184;
const CIPHER_LEN: usize = 1088;
const PK_PARTS: usize = PUBLIC_LEN.div_ceil(WIDTH);
const CT_PARTS: usize = CIPHER_LEN.div_ceil(WIDTH);

fn split(data: &[u8]) -> Vec<Vec<u8>> {
    data.chunks(WIDTH)
        .map(|piece| {
            let mut v = piece.to_vec();
            v.resize(WIDTH, 0);
            v
        })
        .collect()
}

fn packet(kind: u8, n: usize, index: u8, seed: u32, data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(100);
    frame.extend([14, kind, n as u8, index]);
    frame.extend(seed.to_be_bytes());
    frame.push(data.len() as u8);
    frame.extend(data);
    frame.resize(100, 0);
    frame
}

fn repairs(kind: u8, pieces: &[Vec<u8>], count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|_| {
            let seed = OsRng.next_u32();
            packet(kind + 1, pieces.len(), 0, seed, &gf::encode(pieces, seed))
        })
        .collect()
}

fn send(kind: u8, pieces: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut frames: Vec<_> = pieces
        .iter()
        .enumerate()
        .map(|(i, d)| packet(kind, pieces.len(), i as u8, 0, d))
        .collect();
    frames.extend(repairs(kind, pieces, pieces.len()));
    frames
}

fn material(mut shared: SharedKey<MlKem768>, public: &[u8], ciphertext: &[u8]) -> Keys {
    let mut secret = Zeroizing::new([0; 32]);
    secret.copy_from_slice(&shared);
    shared.as_mut_slice().zeroize();
    let h = Sha256::new()
        .chain_update(public)
        .chain_update(ciphertext)
        .finalize();
    (secret, h.into())
}

struct Collector {
    parts: Vec<Option<Vec<u8>>>,
    equations: Vec<(u32, Vec<u8>)>,
}
impl Collector {
    fn count(&self) -> usize {
        self.parts.iter().flatten().count() + self.equations.len()
    }
    fn add(&mut self, p: &[u8], base: u8, len: usize) -> Result<Option<Vec<u8>>> {
        let n = self.parts.len();
        let index = p[3] as usize;
        ensure!(p[2] as usize == n, "unexpected shard count");
        if p[1] == base {
            ensure!(index < n && p[8] as usize == WIDTH, "invalid source shard");
            self.parts[index].get_or_insert_with(|| p[9..9 + WIDTH].to_vec());
        } else {
            ensure!(
                p[1] == base + 1 && p[8] as usize == WIDTH + 2,
                "invalid repair shard"
            );
            let seed = u32::from_be_bytes(p[4..8].try_into()?);
            if self.equations.len() < 2 * n && !self.equations.iter().any(|r| r.0 == seed) {
                self.equations.push((seed, p[9..100].to_vec()));
            }
        }
        if self.count() < n || !gf::recover(&mut self.parts, &self.equations) {
            return Ok(None);
        }
        let mut data = Vec::with_capacity(n * WIDTH);
        for v in self.parts.iter().flatten() {
            ensure!(v.len() == WIDTH, "invalid recovered shard");
            data.extend(v)
        }
        ensure!(data[len..].iter().all(|&b| b == 0), "invalid shard padding");
        data.truncate(len);
        Ok(Some(data))
    }
}

pub(super) struct Exchange {
    private: Option<Private>,
    outgoing: Vec<Vec<u8>>,
    incoming: Collector,
    attempts: u8,
    seen_retries: [bool; 256],
}
impl Exchange {
    pub(super) fn new(client: bool) -> Self {
        let (private, outgoing, n) = if client {
            let (sk, pk) = MlKem768::generate(&mut OsRng);
            (Some(sk), split(&pk.as_bytes()), CT_PARTS)
        } else {
            (None, vec![], PK_PARTS)
        };
        Self {
            private,
            outgoing,
            incoming: Collector {
                parts: vec![None; n],
                equations: vec![],
            },
            attempts: 0,
            seen_retries: [false; 256],
        }
    }
    pub(super) fn step(&mut self, frame: Option<&[u8]>) -> Result<Action> {
        let Some(p) = frame else {
            return Ok((self.retry()?, None));
        };
        ensure!(p.len() >= 100 && p[0] == 14, "invalid KEM frame");
        if let Some(private) = &self.private {
            let Some(ct) = self.incoming.add(p, 3, CIPHER_LEN)? else {
                return Ok((vec![], None));
            };
            let ciphertext = Ciphertext::<MlKem768>::try_from(ct.as_slice())?;
            let ss = private
                .decapsulate(&ciphertext)
                .map_err(|_| anyhow::anyhow!("decapsulation failed"))?;
            let public = private.encapsulation_key().as_bytes();
            Ok((vec![], Some(material(ss, &public, &ct))))
        } else {
            self.respond(p)
        }
    }
    fn retry(&mut self) -> Result<Vec<Vec<u8>>> {
        if self.private.is_none() {
            return Ok(vec![]);
        }
        self.attempts = self.attempts.checked_add(1).context("KEM retry limit")?;
        if self.attempts == 1 {
            return Ok(send(1, &self.outgoing));
        }
        let have = self.incoming.count().min(CT_PARTS);
        let mut frames = vec![packet(5, have, self.attempts - 1, 0, &[])];
        if have == 0 {
            frames.extend(repairs(1, &self.outgoing, PK_PARTS + 2));
        }
        Ok(frames)
    }
    fn respond(&mut self, p: &[u8]) -> Result<Action> {
        if p[1] == 5 {
            let idx = p[3] as usize;
            let have = p[2] as usize;
            ensure!(have <= CT_PARTS, "invalid shard request");
            if self.outgoing.is_empty() || self.seen_retries[idx] {
                return Ok((vec![], None));
            }
            self.seen_retries[idx] = true;
            return Ok((repairs(3, &self.outgoing, CT_PARTS - have + 2), None));
        }
        if !self.outgoing.is_empty() {
            return Ok((vec![], None));
        }
        let Some(pk) = self.incoming.add(p, 1, PUBLIC_LEN)? else {
            return Ok((vec![], None));
        };
        let encoded = Encoded::<Public>::try_from(pk.as_slice())?;
        let key = Public::from_bytes(&encoded);
        ensure!(key.as_bytes() == encoded, "non-canonical public key");
        let (ct, ss) = key
            .encapsulate(&mut OsRng)
            .map_err(|_| anyhow::anyhow!("encapsulation failed"))?;
        self.outgoing = split(&ct);
        Ok((send(3, &self.outgoing), Some(material(ss, &pk, &ct))))
    }
}
