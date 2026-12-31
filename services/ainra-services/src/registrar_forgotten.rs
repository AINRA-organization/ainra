// SPDX-License-Identifier: Apache-2.0 OR MIT
//! What the log holds and the saved state does not (D-151).
//!
//! A registrar writes a passport into its log and then saves its records. Until D-151 the door answered 200 also when
//! that save failed. After the next start the passport was valid at every gate and unknown to its registrar: a
//! withdrawal of the agent did not reach it, and the next agent got its index in the status list. A stop between the
//! two writes leaves the same gap, and no order of writes can close it. So a start compares the two.
//!
//! **A forgotten passport is withdrawn. It is not taken back into the records.** The log is a file. Whoever can add a
//! line to it could otherwise have this registrar sign a passport it never issued. A withdrawal gives nobody anything,
//! and it is made only for an index that no known passport and no known link holds, so it stops nobody the registrar
//! knows. Where the index was given out a second time, one bit stands for two agents. Stopping one stops both, and
//! that is the operator's decision: the registrar does not start until `ainra log-check <dir> --withdraw` has said so.

use ainra_core::link::LINK_V;
use serde_json::Value;

use super::{IssueError, RegistrarBox, RevocationKind};

/// A passport or a link that stands in the log and that the records do not know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forgotten {
    pub leaf_index: u64,
    /// The passport's name; for a link, the name of the passport it belongs to.
    pub sub: String,
    /// For a link, the thumbprint of the linked key.
    pub link: Option<String>,
    pub status_idx: u64,
    pub exp: u64,
    /// Its bit in the status list is set, so nothing is left to do about it.
    pub withdrawn: bool,
    /// Who holds the same index today, by name, if anybody does.
    pub shared_with: Option<String>,
}

impl core::fmt::Display for Forgotten {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if let Some(key) = &self.link {
            write!(f, "the linked key {key} of ")?;
        }
        write!(
            f,
            "{} (log entry {}, status index {}",
            self.sub, self.leaf_index, self.status_idx
        )?;
        if let Some(other) = &self.shared_with {
            write!(f, ", which {other} has too")?;
        }
        write!(f, ")")
    }
}

/// Who holds a status index in the records.
enum Holder {
    Passport(String),
    Link(String),
}

impl RegistrarBox {
    /// Every passport and every link in the log that the records do not know, in the order of the log. Reads only.
    pub fn forgotten(&self) -> Result<Vec<Forgotten>, IssueError> {
        let known: std::collections::BTreeSet<u64> = self
            .records
            .values()
            .chain(self.superseded.iter())
            .map(|r| r.leaf_index)
            .chain(self.links.values().map(|l| l.leaf_index))
            .collect();
        let mut found = Vec::new();
        self.log
            .for_each_entry(|leaf_index, entry| {
                // An entry the records know is not parsed again: in a healthy registrar that is nearly all of them.
                if !known.contains(&leaf_index) {
                    found.extend(self.read_as_issued(leaf_index, entry));
                }
                Ok(())
            })
            .map_err(|e| IssueError::Io(e.to_string()))?;
        Ok(found)
    }

    /// Is this entry a passport or a link of this registrar, as [`Self::issue`] and [`Self::link`] log them?
    fn read_as_issued(&self, leaf_index: u64, entry: &[u8]) -> Option<Forgotten> {
        let v: Value = serde_json::from_slice(entry).ok()?;
        let (link, sub, status) = if v["vct"].as_str() == Some(ainra_core::PASSPORT_VCT) {
            (None, v["sub"].as_str()?, &v["status"]["status_list"])
        } else if v["v"].as_str() == Some(LINK_V) {
            let key = v["subject"]["thumbprint"].as_str()?.to_string();
            (Some(key), v["passport"].as_str()?, &v["status"])
        } else {
            return None;
        };
        if status["uri"].as_str() != Some(self.status_uri().as_str()) {
            return None;
        }
        let status_idx = status["idx"].as_u64()?;
        Some(Forgotten {
            leaf_index,
            sub: sub.to_string(),
            link,
            status_idx,
            exp: v["exp"].as_u64()?,
            withdrawn: self.status.is_revoked(status_idx as usize),
            shared_with: self.holder_of(status_idx).map(|h| match h {
                Holder::Passport(sub) => sub,
                Holder::Link(thumbprint) => format!("the linked key {thumbprint}"),
            }),
        })
    }

    fn holder_of(&self, idx: u64) -> Option<Holder> {
        self.records
            .values()
            .chain(self.superseded.iter())
            .find(|r| r.status_idx == idx)
            .map(|r| Holder::Passport(r.sub.clone()))
            .or_else(|| {
                self.links
                    .values()
                    .find(|l| l.status_idx == idx)
                    .map(|l| Holder::Link(l.thumbprint.clone()))
            })
    }

    /// While something forgotten is still open, nothing new is issued: its index could be given out again.
    pub(super) fn refuse_while_forgetful(&self) -> Result<(), IssueError> {
        match self.unsettled.first() {
            None => Ok(()),
            Some(f) => Err(IssueError::Forgotten(format!(
                "the log holds {f}, and the records do not. Nothing new is issued before that is settled"
            ))),
        }
    }

    /// Withdraw what [`Self::forgotten`] finds, and return it. Where one index stands for a forgotten passport that
    /// has not ended and for a known one, nothing at all is done and the error names both, unless `shared_too` says
    /// that the known one is to be withdrawn with it. The caller saves.
    pub fn settle_forgotten(
        &mut self,
        now: u64,
        shared_too: bool,
    ) -> Result<Vec<Forgotten>, IssueError> {
        let open: Vec<Forgotten> = self
            .forgotten()?
            .into_iter()
            .filter(|f| !f.withdrawn)
            .collect();
        let (shared, free): (Vec<_>, Vec<_>) =
            open.into_iter().partition(|f| f.shared_with.is_some());
        // One that shares its index and has ended opens no door, and the agent that has the index now keeps it.
        let shared: Vec<_> = shared.into_iter().filter(|f| now < f.exp).collect();
        if !shared.is_empty() && !shared_too {
            let list: Vec<String> = shared.iter().map(|f| f.to_string()).collect();
            return Err(IssueError::Forgotten(format!(
                "the log holds {} that the records do not know, and whose place in the status list was given to \
                 somebody else afterwards: {}. One bit stands for both, so withdrawing one withdraws the other",
                match list.len() {
                    1 => "1 passport or link".to_string(),
                    n => format!("{n} passports or links"),
                },
                list.join("; ")
            )));
        }
        // Each index is given out in turn, so a forgotten one lies directly behind the last one saved. One that is
        // far beyond it was not written by this registrar's software, and would use up the list.
        let room = self.next_status_idx as u64 + free.len() as u64;
        if let Some(f) = free.iter().find(|f| f.status_idx >= room) {
            return Err(IssueError::Forgotten(format!(
                "the log holds {f}, an index this registrar has not reached. The log was changed by something else"
            )));
        }
        if let Some(top) = free.iter().map(|f| f.status_idx as usize).max() {
            self.withdraw_unknown(&free, now)?;
            self.next_status_idx = self.next_status_idx.max(top + 1);
        }
        for f in &shared {
            if self.status.is_revoked(f.status_idx as usize) {
                continue; // it went with the one before
            }
            match self.holder_of(f.status_idx) {
                Some(Holder::Passport(sub)) => {
                    self.revoke(&sub, now)?;
                }
                Some(Holder::Link(thumbprint)) => {
                    self.revoke_link(&thumbprint, RevocationKind::Link, None, now)?;
                }
                None => {}
            }
            if !self.status.is_revoked(f.status_idx as usize) {
                return Err(IssueError::Forgotten(format!("{f} could not be withdrawn")));
            }
        }
        self.unsettled.clear();
        let mut done = free;
        done.extend(shared);
        Ok(done)
    }

    /// Withdraw forgotten passports and links whose index nobody else holds. The withdrawal of a link is an entry in the
    /// log, as every withdrawal of a link is (D-078).
    fn withdraw_unknown(&mut self, forgotten: &[Forgotten], now: u64) -> Result<(), IssueError> {
        self.refuse_outside_delegate_window(now)?;
        let mut idx: Vec<usize> = forgotten.iter().map(|f| f.status_idx as usize).collect();
        idx.sort_unstable();
        idx.dedup();
        self.status
            .revoke_delta(&idx, now)
            .ok_or_else(|| IssueError::Malformed("status delegate not configured".into()))?
            .map_err(|r| IssueError::Malformed(format!("delta rejected: {r}")))?;
        for f in forgotten {
            if let Some(key) = &f.link {
                self.log_link_withdrawal(key, &f.sub, RevocationKind::Link, None, now)?;
            }
        }
        Ok(())
    }

    /// Is this passport on the disk? One that is only in memory is not handed out: a stop would leave it valid at
    /// every gate and unknown here.
    pub fn is_kept(&self, leaf_index: u64) -> bool {
        leaf_index < self.kept_leaves.get()
    }

    /// Is this passport withdrawn now? The bit is asked, and not what some door answered.
    pub fn passport_withdrawn(&self, sub: &str) -> bool {
        self.records
            .get(sub)
            .is_some_and(|r| self.status.is_revoked(r.status_idx as usize))
    }

    /// Has the link of this key been withdrawn in this way? A compromise is stronger than `link` and counts for it, as
    /// [`Self::revoke_link`] has it.
    pub fn link_withdrawn(&self, thumbprint: &str, kind: RevocationKind) -> bool {
        self.links.get(thumbprint).is_some_and(|l| {
            l.revocations.iter().any(|r| {
                r.kind == kind
                    || (kind == RevocationKind::Link && r.kind == RevocationKind::Compromise)
            })
        })
    }

    /// Everything that an act of this registrar can change, small enough to compare before and after each request. Two
    /// marks that differ mean there is something to save.
    pub fn mark(&self) -> Mark {
        let moves = self
            .transfers
            .iter()
            .map(|t| (t.state.clone(), t.operator_signed, t.contests.len()))
            .collect();
        let changes = self
            .ownerships
            .iter()
            .map(|o| (o.state.clone(), false, o.contests.len()))
            .collect();
        Mark {
            entries: self.log.size(),
            status_seq: self.status.current_seq(),
            next_status_idx: self.next_status_idx,
            chains_bound_from_leaf: self.chains_bound_from_leaf,
            moves,
            changes,
        }
    }
}

type Progress = Vec<(super::transfer::TransferState, bool, usize)>;

/// See [`RegistrarBox::mark`].
#[derive(Clone, PartialEq)]
pub struct Mark {
    entries: u64,
    /// Goes up with every withdrawal, so it alone tells whether one came into force.
    pub status_seq: u64,
    next_status_idx: usize,
    chains_bound_from_leaf: Option<u64>,
    moves: Progress,
    changes: Progress,
}
