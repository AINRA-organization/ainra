// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `logd` — a persistent, append-only RFC 6962 transparency log with ADR-002 delegate-signed checkpoints.
//!
//! Storage is one append-only file of base64url entry bytes, one per line, fsync'd on every append (durability
//! before acknowledgement — the log must never lose an entry it has proven). The Merkle tree is the services'
//! INCREMENTAL RFC 6962 tree (`crate::tree`, O(log N) per-issue root/proof — scale review HIGH), which is
//! byte-identical to `ainra_core::merkle`'s audited builder by exhaustive differential test. Production swaps this
//! file store for Tessera's tiles (D-011); the proofs are byte-identical because the tree math is the same.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use ainra_core::checkpoint::{Checkpoint, CheckpointSig, DelegateCert};
use ainra_core::{b64, crypto};

use crate::tree::IncrementalTree;

pub struct Logd {
    origin: String,
    path: PathBuf,
    tree: IncrementalTree,
    /// D-151: where the last whole line ends, when bytes stand behind it that no append finished. They are no entry:
    /// nobody was told of them. The next append cuts them off before it writes.
    unfinished: Option<u64>,
    /// The online delegate that signs checkpoints (ADR-002). In production: 2-of-3 FROST among ops nodes.
    delegate: crypto::TestDelegate,
    /// The root-signed certificate authorizing `delegate` for `checkpoint-daily`.
    cert: DelegateCert,
    /// The log's SLH-DSA root public key — what a verifier/witness checks the checkpoint (or its delegate cert)
    /// against. Published in the log's accreditation.
    root_pub: Vec<u8>,
}

/// A checkpoint plus its ADR-002 delegate signature and the log's current size — the artifact a witness consumes.
pub struct SignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub sig: CheckpointSig,
}

/// Read the log file line by line: each entry with its leaf index. Returns where the last whole line ends. What stands
/// behind it has no line end, so the append that wrote it never finished, and it is not an entry (D-151).
fn each_entry(
    path: &Path,
    mut each: impl FnMut(u64, &[u8]) -> std::io::Result<()>,
) -> std::io::Result<u64> {
    let mut reader = BufReader::new(File::open(path)?);
    let (mut line, mut whole, mut leaf) = (Vec::new(), 0u64, 0u64);
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 || line.last() != Some(&b'\n') {
            return Ok(whole);
        }
        whole += n as u64;
        let corrupt = || std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt log line");
        let text = std::str::from_utf8(&line).map_err(|_| corrupt())?.trim();
        if text.is_empty() {
            continue;
        }
        each(leaf, &b64::decode(text).map_err(|_| corrupt())?)?;
        leaf += 1;
    }
}

impl Logd {
    /// Open (or create) a log at `dir`, rebuilding the tree from any existing entries. `root` certifies `delegate`
    /// for checkpoint signing over `[now, now + validity]` (validity ≤ 92 days, enforced by the core).
    pub fn open(
        dir: &Path,
        origin: &str,
        root: &crypto::TestRootSlh,
        delegate: crypto::TestDelegate,
        now: u64,
        validity: u64,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("entries.log");
        let mut tree = IncrementalTree::new();
        let mut unfinished = None;
        if path.exists() {
            let whole = each_entry(&path, |_, data| {
                tree.append(data);
                Ok(())
            })?;
            if whole < std::fs::metadata(&path)?.len() {
                unfinished = Some(whole);
            }
        }
        let cert = DelegateCert::issue_test_root(
            root,
            delegate.public(),
            vec![ainra_core::checkpoint::SCOPE_CHECKPOINT.to_string()],
            now,
            now + validity,
        )
        .map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("cert: {e:?}"))
        })?;
        Ok(Self {
            origin: origin.to_string(),
            path,
            tree,
            unfinished,
            delegate,
            cert,
            root_pub: root.public(),
        })
    }

    pub fn size(&self) -> u64 {
        self.tree.size()
    }

    /// The log's SLH-DSA root public key — hand this to a witness (`Witness::register_log`) or a verifier so they
    /// can authenticate the checkpoint signature (ADR-002 delegate mode chains to it).
    pub fn root_public(&self) -> &[u8] {
        &self.root_pub
    }

    /// Append entry bytes, durably (fsync), returning the 0-based leaf index. The stored line is base64url(entry).
    ///
    /// An append that fails leaves the file as it was (D-151). A disk that is full takes half a line, and the next
    /// entry written behind that half made a line that no start could read, or an entry that the tree in memory did
    /// not have.
    pub fn append(&mut self, entry: &[u8]) -> std::io::Result<u64> {
        let first = !self.path.exists();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        if let Some(whole) = self.unfinished {
            f.set_len(whole)?;
            f.sync_all()?;
            self.unfinished = None;
        }
        let before = f.metadata()?.len();
        let line = format!("{}\n", b64::encode(entry));
        // durable before we acknowledge
        let written = f
            .write_all(line.as_bytes())
            .and_then(|()| f.sync_all())
            .and_then(|()| match first {
                true => crate::store::sync_folder_of(&self.path),
                false => Ok(()),
            });
        if let Err(e) = written {
            if f.set_len(before).and_then(|()| f.sync_all()).is_err() {
                self.unfinished = Some(before);
            }
            return Err(e);
        }
        Ok(self.tree.append(entry))
    }

    /// Every entry with its leaf index, in one reading of the file.
    pub fn for_each_entry(
        &self,
        mut each: impl FnMut(u64, &[u8]) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        if self.size() == 0 {
            return Ok(());
        }
        let size = self.size();
        each_entry(&self.path, |i, data| {
            if i < size {
                each(i, data)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// The entries at leaf indices `start..end` (clamped to the log's size), exactly as appended. PLAN-M53 step 11:
    /// with every entry, anyone can rebuild the tree, prove nothing is hidden behind a checkpoint, and see each
    /// passport a registrar logged, not only the ones it lists.
    pub fn entries(&self, start: u64, end: u64) -> std::io::Result<Vec<Vec<u8>>> {
        let end = end.min(self.size());
        if start >= end {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity((end - start) as usize);
        let mut i = 0u64;
        for line in BufReader::new(File::open(&self.path)?).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            if i >= start {
                out.push(b64::decode(line.trim()).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt log line")
                })?);
            }
            i += 1;
            if i >= end {
                break;
            }
        }
        Ok(out)
    }

    /// The window the checkpoint delegate is certified for.
    pub fn cert_window(&self) -> (u64, u64) {
        (self.cert.nbf, self.cert.exp)
    }

    /// Re-certify the SAME delegate key for a fresh window `[now, now + validity]` (M35).
    ///
    /// Without this the delegate dies on a calendar: a registrar created at a fixed instant signs every checkpoint
    /// with a cert that expires ≤92 days later, and from then on every passport it ever issued verifies as
    /// `checkpoint_invalid` — which is how the staging network sat dead at the real clock for two and a half months
    /// while every pinned-clock board stayed green. Renewing the cert, not the key, keeps every accreditation the
    /// published directory already carries valid: the verifier chains the new cert to the same root.
    pub fn renew_cert(
        &mut self,
        root: &crypto::TestRootSlh,
        now: u64,
        validity: u64,
    ) -> Result<(), ainra_core::Error> {
        self.cert = DelegateCert::issue_test_root(
            root,
            self.delegate.public(),
            vec![ainra_core::checkpoint::SCOPE_CHECKPOINT.to_string()],
            now,
            now + validity,
        )?;
        Ok(())
    }

    /// The current checkpoint, signed by the delegate (ADR-002 mode).
    pub fn signed_checkpoint(&self) -> Checkpoint {
        Checkpoint {
            origin: self.origin.clone(),
            tree_size: self.tree.size(),
            root: self.tree.root(),
        }
    }

    pub fn sign_checkpoint(&self, cp: &Checkpoint) -> SignedCheckpoint {
        let sig = CheckpointSig::Delegate {
            cert: self.cert.clone(),
            sig_ed25519: cp.sign_delegate(&self.delegate).expect("delegate sign"),
        };
        SignedCheckpoint {
            checkpoint: cp.clone(),
            sig,
        }
    }

    /// Inclusion proof for the leaf at `index` (RFC 6962), against the current tree.
    pub fn inclusion_proof(&self, index: u64) -> Option<Vec<[u8; 32]>> {
        self.tree.inclusion_proof(index)
    }

    /// Consistency proof that the tree at `first` is a prefix of the current tree (RFC 6962) — the witness input.
    pub fn consistency_proof(&self, first: u64) -> Option<Vec<[u8; 32]>> {
        self.tree.consistency_proof(first)
    }

    pub fn root_at(&self, size: u64) -> Option<[u8; 32]> {
        self.tree.root_at(size)
    }
}
