// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Node-submitted access requests: bounded storage, per-node rate limits,
//! deduplication, audit logging, and proposal generation on approval.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;

use latchet_proto::control::{
    validate_access_request_id, validate_access_request_text, AccessRequestRecord,
    AccessRequestStatus, AccessRequestUpdate, ListAccessRequestsResult, RequestAccessParams,
    RequestAccessResult,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NodeId, NodeName};
use latchet_proto::limits::{
    ACCESS_REQUEST_EXPIRY_SECS, ACCESS_REQUEST_LIMIT_PER_10_MIN, ACCESS_REQUEST_LIMIT_PER_DAY,
    MAX_ACCESS_REQUESTS_LIST, MAX_ACCESS_REQUEST_NOTE_LEN, MAX_PENDING_ACCESS_REQUESTS_PER_NETWORK,
    MAX_PENDING_ACCESS_REQUESTS_PER_NODE, MAX_PENDING_PROPOSALS,
    MAX_STORED_ACCESS_REQUESTS_PER_NETWORK,
};
use latchet_proto::names::NameSource;
use latchet_proto::policy::{PolicyDocument, PortSpec, Proto, Rule, Selector};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use super::{
    trim_proposals, unix_now, ProposalRecord, ProposalStatus, ProposalSummary, Server, ServerState,
};

/// File in the data directory where access request audit records are appended.
pub const ACCESS_REQUEST_AUDIT_FILE: &str = "access-requests-audit.jsonl";

/// Size of that file from which new requests are refused, the same ceiling as
/// the approval log. Decisions on requests already pending are still recorded.
const MAX_AUDIT_BYTES: u64 = latchet_audit::MAX_EXPORT_BYTES as u64;

/// Short sliding window for per-node `request_access` rate limiting (10 minutes).
const SHORT_WINDOW_SECS: u64 = 10 * 60;
/// Long sliding window for per-node `request_access` rate limiting (24 hours).
const LONG_WINDOW_SECS: u64 = 24 * 60 * 60;
/// Maximum queued live updates per control connection.
const UPDATE_CHANNEL_CAP: usize = 32;

/// One persisted access request record inside `ServerState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequestStored {
    /// Server-assigned opaque identifier (`ar_<n>`).
    pub id: String,
    /// Authenticated requester NodeId.
    pub requester_id: NodeId,
    /// Snapshot of requester name at submission time (admin display fallback).
    pub requester_name: String,
    /// Verbatim wire target string submitted by the node.
    pub target: String,
    /// Requested protocol (`tcp` or `udp`).
    pub proto: Proto,
    /// Requested destination port (`1..=65535`).
    pub port: u16,
    /// Submitted reason (`1..=512` UTF-8 bytes).
    pub reason: String,
    /// Current lifecycle status.
    pub status: AccessRequestStatus,
    /// Optional administrator note (`1..=256` UTF-8 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Policy proposal generated when approved (admin-side only, never sent to node).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<u64>,
    /// UNIX seconds when submitted.
    pub created_at: u64,
    /// UNIX seconds when an undecided request expires.
    pub expires_at: u64,
    /// UNIX seconds when approved or denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
}

impl AccessRequestStored {
    fn to_wire_record(&self) -> AccessRequestRecord {
        AccessRequestRecord {
            id: self.id.clone(),
            target: self.target.clone(),
            proto: self.proto,
            port: self.port,
            reason: self.reason.clone(),
            status: self.status,
            note: self.note.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            decided_at: self.decided_at,
        }
    }

    fn to_update(&self) -> AccessRequestUpdate {
        AccessRequestUpdate {
            id: self.id.clone(),
            target: self.target.clone(),
            proto: self.proto,
            port: self.port,
            status: self.status,
            note: self.note.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            decided_at: self.decided_at,
        }
    }

    fn to_audit_record(
        &self,
        ts: u64,
        action: &str,
        operator_uid: Option<u32>,
    ) -> AccessRequestAuditRecord {
        AccessRequestAuditRecord {
            ts,
            action: action.to_owned(),
            id: self.id.clone(),
            requester_id: self.requester_id.to_hex(),
            target: self.target.clone(),
            proto: self.proto.as_str().to_owned(),
            port: self.port,
            reason: self.reason.clone(),
            outcome: self.status.as_str().to_owned(),
            proposal_id: self.proposal_id,
            note: self.note.clone(),
            operator_uid,
        }
    }
}

#[derive(Clone, Copy)]
enum AdminDecisionKind {
    Approve,
    Deny,
}

impl AdminDecisionKind {
    fn spec(self) -> (AccessRequestStatus, &'static str) {
        match self {
            Self::Approve => (
                AccessRequestStatus::Approved,
                "Only pending access requests can be approved.",
            ),
            Self::Deny => (
                AccessRequestStatus::Denied,
                "Only pending access requests can be denied.",
            ),
        }
    }
}

/// Administrator-facing view of one access request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAccessRequestView {
    /// Request identifier.
    pub id: String,
    /// Requester NodeId (64 lowercase hex).
    pub requester_id: String,
    /// Current requester node name (or submission-time snapshot if removed).
    pub requester_name: String,
    /// Requested destination string as submitted.
    pub target: String,
    /// Server-side resolution of `target` for admin review (`node:<name>`, `tag:<tag>`, or null).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_target: Option<String>,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: String,
    /// Destination port.
    pub port: u16,
    /// Submitted reason.
    pub reason: String,
    /// Current status.
    pub status: String,
    /// Optional administrator note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Generated policy proposal ID when approved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<u64>,
    /// UNIX seconds when created.
    pub created_at: u64,
    /// UNIX seconds when undecided request expires.
    pub expires_at: u64,
    /// UNIX seconds when decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
}

/// Result of `admin requests approve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveAccessRequestOutcome {
    /// Updated access request record (`status: "approved"`).
    pub request: AdminAccessRequestView,
    /// Generated policy proposal waiting for human review and apply.
    pub proposal: ProposalSummary,
}

/// One append-only JSONL audit record written for access request lifecycle events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequestAuditRecord {
    /// UNIX seconds of the audited event.
    pub ts: u64,
    /// Lifecycle action (`requested`, `approved`, `denied`, `expired`).
    pub action: String,
    /// Request identifier.
    pub id: String,
    /// Requester NodeId (64 lowercase hex).
    pub requester_id: String,
    /// Requested target string.
    pub target: String,
    /// Protocol (`tcp` or `udp`).
    pub proto: String,
    /// Port number.
    pub port: u16,
    /// Submitted reason.
    pub reason: String,
    /// Resulting status (`pending`, `approved`, `denied`, `expired`).
    pub outcome: String,
    /// Generated proposal id, when approved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<u64>,
    /// Optional administrator note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Local admin UID when triggered by an administrator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_uid: Option<u32>,
}

/// Per-node rate limiter for `request_access` calls (5/10min and 20/24h).
#[derive(Debug, Default)]
pub(super) struct AccessRequestRateTable {
    entries: HashMap<NodeId, VecDeque<u64>>,
}

impl AccessRequestRateTable {
    /// Checks and records one call at `now`. Returns `false` if over either window.
    pub(super) fn try_record(&mut self, node: NodeId, now: u64) -> bool {
        // Opportunistically drop nodes with no timestamps in the last 24 hours so
        // removed nodes cannot leave entries behind indefinitely.
        if self.entries.len() > 256 {
            let cutoff = now.saturating_sub(LONG_WINDOW_SECS);
            self.entries.retain(|_, q| {
                while q.front().is_some_and(|&ts| ts <= cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }
        let cutoff_long = now.saturating_sub(LONG_WINDOW_SECS);
        let cutoff_short = now.saturating_sub(SHORT_WINDOW_SECS);
        let queue = self.entries.entry(node).or_default();
        while queue.front().is_some_and(|&ts| ts <= cutoff_long) {
            queue.pop_front();
        }
        if queue.len() >= ACCESS_REQUEST_LIMIT_PER_DAY as usize {
            return false;
        }
        let recent = queue.iter().filter(|&&ts| ts > cutoff_short).count();
        if recent >= ACCESS_REQUEST_LIMIT_PER_10_MIN as usize {
            return false;
        }
        queue.push_back(now);
        true
    }
}

pub(super) fn default_next_access_request_id() -> u64 {
    1
}

fn expire_pending(state: &mut ServerState, now: u64) -> Vec<(NodeId, AccessRequestUpdate)> {
    let mut expired = Vec::new();
    for req in &mut state.access_requests {
        if req.status == AccessRequestStatus::Pending && now >= req.expires_at {
            req.status = AccessRequestStatus::Expired;
            req.decided_at = None;
            expired.push((req.requester_id, req.to_update()));
        }
    }
    expired
}

fn trim_access_requests(state: &mut ServerState) {
    while state.access_requests.len() > MAX_STORED_ACCESS_REQUESTS_PER_NETWORK {
        if let Some(pos) = state
            .access_requests
            .iter()
            .position(|req| req.status != AccessRequestStatus::Pending)
        {
            state.access_requests.remove(pos);
        } else {
            // Unreachable under the pending cap (256 <= 1000), but keep the bound strict.
            state.access_requests.remove(0);
        }
    }
}

fn resolve_target_selectors(state: &ServerState, target: &str, now: u64) -> Vec<Selector> {
    let active_node = |pred: &dyn Fn(&super::NodeRecord) -> bool| {
        state
            .nodes
            .iter()
            .find(|node| node.expires_at.is_none_or(|exp| now < exp) && pred(node))
    };

    if target.len() == 64 {
        if let Ok(key) = target.parse::<NodeId>() {
            if let Some(node) = active_node(&|node| node.id == key) {
                return vec![Selector::Node(node.name.clone())];
            }
        }
    }

    if !target.contains('.') {
        if let Some(node) = active_node(&|node| node.name.as_str() == target) {
            return vec![Selector::Node(node.name.clone())];
        }
    } else {
        let dot_suffix = format!(".{}", state.network.suffix.to_ascii_lowercase());
        if let Some(short) = target.strip_suffix(&dot_suffix) {
            if !short.contains('.') && NodeName::parse(short).is_ok() {
                if let Some(node) = active_node(&|node| node.name.as_str() == short) {
                    return vec![Selector::Node(node.name.clone())];
                }
            }
        }
    }

    if let Some(def) = state.names.iter().find(|def| def.name == target) {
        let mut out = Vec::new();
        for source in &def.targets {
            let sel = match source {
                NameSource::Node { key } => active_node(&|node| node.id == *key)
                    .map(|node| Selector::Node(node.name.clone())),
                NameSource::Tag { tag } => Some(Selector::Tag(tag.clone())),
            };
            if let Some(sel) = sel {
                if !out.contains(&sel) {
                    out.push(sel);
                }
            }
        }
        return out;
    }

    Vec::new()
}

fn format_resolved_selectors(selectors: &[Selector]) -> Option<String> {
    if selectors.is_empty() {
        None
    } else {
        Some(
            selectors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        )
    }
}

fn request_seq(id: &str) -> u64 {
    id.strip_prefix("ar_")
        .and_then(|rest| rest.parse::<u64>().ok())
        .unwrap_or(0)
}

fn admin_view(state: &ServerState, req: &AccessRequestStored, now: u64) -> AdminAccessRequestView {
    let requester_name = state
        .nodes
        .iter()
        .find(|node| node.id == req.requester_id)
        .map(|node| node.name.as_str().to_owned())
        .unwrap_or_else(|| req.requester_name.clone());
    let resolved_target =
        format_resolved_selectors(&resolve_target_selectors(state, &req.target, now));
    AdminAccessRequestView {
        id: req.id.clone(),
        requester_id: req.requester_id.to_hex(),
        requester_name,
        target: req.target.clone(),
        resolved_target,
        proto: req.proto.as_str().to_owned(),
        port: req.port,
        reason: req.reason.clone(),
        status: req.status.as_str().to_owned(),
        note: req.note.clone(),
        proposal_id: req.proposal_id,
        created_at: req.created_at,
        expires_at: req.expires_at,
        decided_at: req.decided_at,
    }
}

fn port_spec_for(proto: Proto, port: u16) -> PortSpec {
    match proto {
        Proto::Tcp => PortSpec::Tcp { lo: port, hi: port },
        Proto::Udp => PortSpec::Udp { lo: port, hi: port },
    }
}

/// The policy `base` with one more rule, as the bytes of a proposal.
///
/// An ingress that already expired is inactive, and a new proposal may not name
/// one, so it is left behind.
pub(super) fn with_rule(
    base: &PolicyDocument,
    rule: Rule,
    now: u64,
) -> Result<Vec<u8>, ErrorObject> {
    let mut document = base.clone();
    document
        .endpoints
        .retain(|endpoint| endpoint.expires_at.is_none_or(|until| now < until.unix()));
    if !document.rules.contains(&rule) {
        document.rules.push(rule);
    }
    serde_json::to_vec_pretty(&document).map_err(|_| {
        ErrorObject::new(
            ErrorCode::Internal,
            "The generated policy proposal could not be encoded.",
        )
    })
}

impl Server {
    /// Subscribes one control session to access request decision pushes for `key`.
    pub(super) fn subscribe_access_request_updates(
        &self,
        key: [u8; 32],
    ) -> mpsc::Receiver<AccessRequestUpdate> {
        let (tx, rx) = mpsc::channel(UPDATE_CHANNEL_CAP);
        let mut watchers = self
            .access_request_watchers
            .lock()
            .expect("access request watchers");
        let list = watchers.entry(key).or_default();
        list.retain(|sender| !sender.is_closed());
        list.push(tx);
        rx
    }

    fn notify_access_request_update(&self, requester: NodeId, update: AccessRequestUpdate) {
        let key = *requester.as_bytes();
        let mut watchers = self
            .access_request_watchers
            .lock()
            .expect("access request watchers");
        if let Some(list) = watchers.get_mut(&key) {
            list.retain(|sender| !sender.is_closed());
            for sender in list.iter() {
                let _ = sender.try_send(update.clone());
            }
            if list.is_empty() {
                watchers.remove(&key);
            }
        }
    }

    fn append_access_request_audit(
        &self,
        record: &AccessRequestAuditRecord,
    ) -> Result<(), ErrorObject> {
        tracing::info!(
            target: "audit",
            action = %record.action,
            request_id = %record.id,
            requester = %record.requester_id,
            dst = %record.target,
            proto = %record.proto,
            port = record.port,
            outcome = %record.outcome,
            proposal_id = ?record.proposal_id,
            operator_uid = ?record.operator_uid,
            "access request audit"
        );
        let append = || -> io::Result<()> {
            let mut line = serde_json::to_vec(record)?;
            line.push(b'\n');
            let _appending = self
                .access_request_log
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(self.data_dir.join(ACCESS_REQUEST_AUDIT_FILE))?;
            let length_before = file.metadata()?.len();
            file.write_all(&line)
                .and_then(|()| file.sync_data())
                .inspect_err(|_| {
                    let _ = file.set_len(length_before);
                })
        };
        append().map_err(|error| {
            tracing::error!(%error, "the access request log misses an entry");
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The change is in effect, but the access request log does not record it: {error}."),
            )
            .with_hint("Ask an administrator to check the disk that holds the server's data directory.")
        })
    }

    fn check_access_request_audit_room(&self) -> Result<(), ErrorObject> {
        // A file that cannot be asked for its size fails at the append instead.
        if fs::metadata(self.data_dir.join(ACCESS_REQUEST_AUDIT_FILE))
            .is_ok_and(|file| file.len() >= MAX_AUDIT_BYTES)
        {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                "The server's log of access requests is full.",
            )
            .with_hint(format!(
                "Ask an administrator to move {ACCESS_REQUEST_AUDIT_FILE} out of the server's data directory."
            )));
        }
        Ok(())
    }

    /// Handles a node's `request_access` control method.
    ///
    /// Submitting a request leaves active policy untouched and does not reveal
    /// whether `params.target` matches an existing peer or custom name.
    pub fn request_access(
        &self,
        key: [u8; 32],
        params: RequestAccessParams,
    ) -> Result<RequestAccessResult, ErrorObject> {
        self.request_access_at(key, params, unix_now())
    }

    pub(crate) fn request_access_at(
        &self,
        key: [u8; 32],
        params: RequestAccessParams,
        now: u64,
    ) -> Result<RequestAccessResult, ErrorObject> {
        params.validate()?;
        let requester_id = NodeId::from_bytes(key);

        // Verify caller is an active registered node before charging rate limits.
        {
            let guard = self.lock();
            let node = guard
                .nodes
                .iter()
                .find(|node| node.id == requester_id)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NodeRemoved))?;
            if node.expires_at.is_some_and(|exp| now >= exp) {
                return Err(ErrorObject::from_code(ErrorCode::NodeExpired));
            }
        }

        // Enforce per-node rate limits (deduplicated calls count toward the rate limit).
        {
            let mut rates = self
                .access_request_rates
                .lock()
                .expect("access request rates");
            if !rates.try_record(requester_id, now) {
                return Err(ErrorObject::new(
                    ErrorCode::RateLimited,
                    "This node has sent too many access requests.",
                )
                .with_hint("Wait before submitting another access request."));
            }
        }

        self.check_access_request_audit_room()?;

        let mut expired_to_notify = Vec::new();
        let mut audit_to_append: Option<AccessRequestAuditRecord> = None;
        let (result, synced) = self.update_published(false, |state| {
            let node = state
                .nodes
                .iter()
                .find(|node| node.id == requester_id)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NodeRemoved))?;
            if node.expires_at.is_some_and(|exp| now >= exp) {
                return Err(ErrorObject::from_code(ErrorCode::NodeExpired));
            }
            let requester_name = node.name.as_str().to_owned();

            expired_to_notify = expire_pending(state, now);

            // Deduplicate strictly on the verbatim wire target string (never resolved NodeId).
            if let Some(existing) = state.access_requests.iter().find(|req| {
                req.requester_id == requester_id
                    && req.status == AccessRequestStatus::Pending
                    && req.target == params.target
                    && req.proto == params.proto
                    && req.port == params.port
            }) {
                return Ok(RequestAccessResult {
                    id: existing.id.clone(),
                    status: AccessRequestStatus::Pending,
                    deduplicated: true,
                    created_at: existing.created_at,
                    expires_at: existing.expires_at,
                });
            }

            let node_pending = state
                .access_requests
                .iter()
                .filter(|req| {
                    req.requester_id == requester_id && req.status == AccessRequestStatus::Pending
                })
                .count();
            if node_pending >= MAX_PENDING_ACCESS_REQUESTS_PER_NODE {
                return Err(ErrorObject::new(
                    ErrorCode::ResourceLimit,
                    "This node has reached its pending access request limit.",
                )
                .with_hint(
                    "Wait for an administrator to decide an existing request before submitting another.",
                ));
            }

            let network_pending = state
                .access_requests
                .iter()
                .filter(|req| req.status == AccessRequestStatus::Pending)
                .count();
            if network_pending >= MAX_PENDING_ACCESS_REQUESTS_PER_NETWORK {
                return Err(ErrorObject::new(
                    ErrorCode::ResourceLimit,
                    "This network has reached its pending access request limit.",
                )
                .with_hint("Ask an administrator to clear pending access requests."));
            }
            // The second half of the places goes one to a node, so a few nodes
            // with many requests cannot keep all the others from asking.
            if node_pending > 0 && network_pending >= MAX_PENDING_ACCESS_REQUESTS_PER_NETWORK / 2 {
                return Err(ErrorObject::new(
                    ErrorCode::ResourceLimit,
                    "This network has many pending access requests, so each node can have only one waiting.",
                )
                .with_hint(
                    "Wait for an administrator to decide your existing request before submitting another.",
                ));
            }

            let seq = state.next_access_request_id.max(1);
            state.next_access_request_id = seq.saturating_add(1);
            let id = format!("ar_{seq}");
            let expires_at = now.saturating_add(ACCESS_REQUEST_EXPIRY_SECS);
            let stored = AccessRequestStored {
                id: id.clone(),
                requester_id,
                requester_name,
                target: params.target.clone(),
                proto: params.proto,
                port: params.port,
                reason: params.reason.clone(),
                status: AccessRequestStatus::Pending,
                note: None,
                proposal_id: None,
                created_at: now,
                expires_at,
                decided_at: None,
            };
            audit_to_append = Some(stored.to_audit_record(now, "requested", None));
            state.access_requests.push(stored);
            trim_access_requests(state);

            Ok(RequestAccessResult {
                id,
                status: AccessRequestStatus::Pending,
                deduplicated: false,
                created_at: now,
                expires_at,
            })
        })?;

        for (node_id, update) in expired_to_notify {
            self.notify_access_request_update(node_id, update);
        }
        let recorded = audit_to_append.map(|record| self.append_access_request_audit(&record));
        synced?;
        recorded.transpose()?;
        Ok(result)
    }

    /// Handles a node's `list_access_requests` control method.
    ///
    /// Returns only records belonging to the authenticated caller.
    pub fn list_access_requests(
        &self,
        key: [u8; 32],
    ) -> Result<ListAccessRequestsResult, ErrorObject> {
        self.list_access_requests_at(key, unix_now())
    }

    pub(crate) fn list_access_requests_at(
        &self,
        key: [u8; 32],
        now: u64,
    ) -> Result<ListAccessRequestsResult, ErrorObject> {
        let requester_id = NodeId::from_bytes(key);
        let guard = self.lock();
        let node = guard
            .nodes
            .iter()
            .find(|node| node.id == requester_id)
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::NodeRemoved))?;
        if node.expires_at.is_some_and(|exp| now >= exp) {
            return Err(ErrorObject::from_code(ErrorCode::NodeExpired));
        }

        let mut pending = Vec::new();
        let mut decided = Vec::new();
        for req in guard.access_requests.iter().rev() {
            if req.requester_id != requester_id {
                continue;
            }
            let mut rec = req.to_wire_record();
            if rec.status == AccessRequestStatus::Pending && now >= rec.expires_at {
                rec.status = AccessRequestStatus::Expired;
                rec.decided_at = None;
            }
            if rec.status == AccessRequestStatus::Pending {
                pending.push(rec);
            } else {
                decided.push(rec);
            }
        }
        let mut requests = Vec::with_capacity(MAX_ACCESS_REQUESTS_LIST);
        requests.extend(
            pending
                .into_iter()
                .take(MAX_PENDING_ACCESS_REQUESTS_PER_NODE),
        );
        let remaining = MAX_ACCESS_REQUESTS_LIST.saturating_sub(requests.len());
        requests.extend(decided.into_iter().take(remaining));
        requests.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| request_seq(&b.id).cmp(&request_seq(&a.id)))
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(ListAccessRequestsResult { requests })
    }

    /// Admin: lists access requests across the network, newest first.
    pub fn admin_list_access_requests(
        &self,
        status: Option<AccessRequestStatus>,
    ) -> Vec<AdminAccessRequestView> {
        let now = unix_now();
        let guard = self.lock();
        guard
            .access_requests
            .iter()
            .rev()
            .filter_map(|req| {
                let mut effective = req.clone();
                if effective.status == AccessRequestStatus::Pending && now >= effective.expires_at {
                    effective.status = AccessRequestStatus::Expired;
                    effective.decided_at = None;
                }
                if status.is_some_and(|wanted| effective.status != wanted) {
                    return None;
                }
                Some(admin_view(&guard, &effective, now))
            })
            .collect()
    }

    fn decide_access_request_at<T, F>(
        &self,
        id: &str,
        note: Option<String>,
        operator_uid: u32,
        now: u64,
        kind: AdminDecisionKind,
        prepare: F,
    ) -> Result<(AdminAccessRequestView, T), ErrorObject>
    where
        F: FnOnce(&mut ServerState, &AccessRequestStored) -> Result<(Option<u64>, T), ErrorObject>,
    {
        validate_access_request_id(id).map_err(|error| {
            ErrorObject::new(ErrorCode::InvalidArgument, error.message).with_hint(error.hint)
        })?;
        if let Some(note_text) = &note {
            validate_access_request_text(note_text, MAX_ACCESS_REQUEST_NOTE_LEN, "note").map_err(
                |error| {
                    ErrorObject::new(ErrorCode::InvalidArgument, error.message)
                        .with_hint(error.hint)
                },
            )?;
        }

        let (status, pending_hint) = kind.spec();
        let mut expired_to_notify = Vec::new();
        let mut decided_notify: Option<(NodeId, AccessRequestUpdate)> = None;
        let mut audit_record: Option<AccessRequestAuditRecord> = None;

        let (result, synced) = self.update_published(false, |state| {
            expired_to_notify = expire_pending(state, now);

            let idx = state
                .access_requests
                .iter()
                .position(|req| req.id == id)
                .ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::NotFound,
                        format!("There is no access request named {id}."),
                    )
                    .with_hint(
                        "Run `latchet-server admin requests list` to see available requests.",
                    )
                })?;

            let req = state.access_requests[idx].clone();
            if req.status != AccessRequestStatus::Pending {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("Access request {id} is already {}.", req.status.as_str()),
                )
                .with_hint(pending_hint));
            }

            let (proposal_id, extra) = prepare(state, &req)?;

            let stored = &mut state.access_requests[idx];
            stored.status = status;
            stored.decided_at = Some(now);
            stored.proposal_id = proposal_id;
            stored.note = note;

            let update = stored.to_update();
            let stored_clone = stored.clone();
            let view = admin_view(state, &stored_clone, now);

            decided_notify = Some((stored_clone.requester_id, update));
            audit_record =
                Some(stored_clone.to_audit_record(now, status.as_str(), Some(operator_uid)));

            Ok((view, extra))
        })?;

        for (node_id, update) in expired_to_notify {
            self.notify_access_request_update(node_id, update);
        }
        if let Some((node_id, update)) = decided_notify {
            self.notify_access_request_update(node_id, update);
        }
        let recorded = audit_record.map(|record| self.append_access_request_audit(&record));
        synced?;
        recorded.transpose()?;
        Ok(result)
    }

    /// Admin: approves a pending access request by generating a policy proposal.
    ///
    /// Never modifies the active policy directly; the proposal must still be
    /// reviewed and applied through the existing policy approval flow.
    pub fn admin_approve_access_request(
        &self,
        id: &str,
        note: Option<String>,
        operator_uid: u32,
    ) -> Result<ApproveAccessRequestOutcome, ErrorObject> {
        self.admin_approve_access_request_at(id, note, operator_uid, unix_now())
    }

    pub(crate) fn admin_approve_access_request_at(
        &self,
        id: &str,
        note: Option<String>,
        operator_uid: u32,
        now: u64,
    ) -> Result<ApproveAccessRequestOutcome, ErrorObject> {
        let (request, proposal) = self.decide_access_request_at(
            id,
            note,
            operator_uid,
            now,
            AdminDecisionKind::Approve,
            |state, req| {
                let requester = state
                    .nodes
                    .iter()
                    .find(|node| {
                        node.id == req.requester_id && node.expires_at.is_none_or(|exp| now < exp)
                    })
                    .ok_or_else(|| {
                        ErrorObject::new(
                            ErrorCode::NotFound,
                            format!(
                                "The requesting node ({}) is no longer active in this network.",
                                req.requester_name
                            ),
                        )
                        .with_hint("Deny this request instead.")
                    })?;
                let src_selector = Selector::Node(requester.name.clone());

                let dst_selectors = resolve_target_selectors(state, &req.target, now);
                if dst_selectors.is_empty() {
                    return Err(ErrorObject::new(
                        ErrorCode::NotFound,
                        format!(
                            "No active node or custom name matches target {:?} in this network.",
                            req.target
                        ),
                    )
                    .with_hint("Wait for the target node to join, or deny this request."));
                }

                let pending_proposals = state
                    .proposals
                    .iter()
                    .filter(|proposal| proposal.status == ProposalStatus::Pending)
                    .count();
                if pending_proposals >= MAX_PENDING_PROPOSALS {
                    return Err(ErrorObject::new(
                        ErrorCode::ResourceLimit,
                        "There are too many pending proposals; apply or reject one first.",
                    ));
                }

                let new_rule = Rule {
                    src: vec![src_selector],
                    dst: dst_selectors,
                    ports: vec![port_spec_for(req.proto, req.port)],
                };
                let policy_bytes = with_rule(&state.policy_document, new_rule.clone(), now)?;
                let prepared = self.prepare_policy(state, &policy_bytes, now)?;

                let proposal_id = state.next_proposal_id;
                state.next_proposal_id = proposal_id.saturating_add(1);
                let proposal_summary = ProposalSummary {
                    id: proposal_id,
                    created_at: now,
                    widening: prepared.diff.widening,
                    warnings: prepared.warnings.len(),
                    added: prepared.diff.added.len(),
                    removed: prepared.diff.removed.len(),
                    status: ProposalStatus::Pending,
                    policy_sha256: prepared.policy_sha256.clone(),
                };
                state.proposals.push(ProposalRecord {
                    id: proposal_id,
                    created_at: now,
                    document: prepared.document,
                    policy_json: prepared.policy_json,
                    policy_sha256: prepared.policy_sha256,
                    base_policy_sha256: state.policy_sha256.clone(),
                    requested_rule: Some(new_rule),
                    diff: prepared.diff,
                    widening: proposal_summary.widening,
                    warnings: prepared.warnings,
                    status: ProposalStatus::Pending,
                    decided_at: None,
                });
                trim_proposals(state);

                Ok((Some(proposal_id), proposal_summary))
            },
        )?;
        Ok(ApproveAccessRequestOutcome { request, proposal })
    }

    /// Admin: denies a pending access request and notifies the requesting node.
    pub fn admin_deny_access_request(
        &self,
        id: &str,
        note: Option<String>,
        operator_uid: u32,
    ) -> Result<AdminAccessRequestView, ErrorObject> {
        self.admin_deny_access_request_at(id, note, operator_uid, unix_now())
    }

    pub(crate) fn admin_deny_access_request_at(
        &self,
        id: &str,
        note: Option<String>,
        operator_uid: u32,
        now: u64,
    ) -> Result<AdminAccessRequestView, ErrorObject> {
        let (view, ()) = self.decide_access_request_at(
            id,
            note,
            operator_uid,
            now,
            AdminDecisionKind::Deny,
            |_, _| Ok((None, ())),
        )?;
        Ok(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{InitOptions, RegisterParams};
    use latchet_proto::identity::{JoinSecret, JoinToken};

    fn test_server(name: &str) -> (std::path::PathBuf, std::sync::Arc<Server>, String) {
        let dir = std::env::temp_dir().join(format!(
            "latchet-accessreq-{name}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let options = InitOptions::new(dir.clone(), "127.0.0.1:7300".into(), "127.0.0.1".into());
        let report = Server::init(&options).expect("init");
        let server = Server::open(&dir).expect("open");
        let secret = JoinToken::parse(&report.token)
            .expect("token")
            .secret()
            .as_str()
            .to_owned();
        (dir, server, secret)
    }

    fn register_node(server: &Server, key: [u8; 32], name: &str, secret: &str) {
        let params = RegisterParams {
            join_secret: Some(JoinSecret::parse(secret).expect("secret")),
            name: Some(NodeName::parse(name).expect("name")),
            hostname: name.to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: "0.2.0".to_owned(),
            ephemeral: None,
            protocol: latchet_proto::naming::PROTOCOL_VERSION,
            lock: None,
        };
        server
            .register(key, params, "127.0.0.1:40000".parse().unwrap())
            .expect("register");
    }

    #[tokio::test]
    async fn disconnect_releases_the_access_request_channel() {
        use crate::control::Handler;

        let (dir, server, secret) = test_server("disconnect");
        let key = [0x11; 32];
        register_node(&server, key, "job", &secret);
        let mut updates = server
            .subscribe_access_requests(&server.snapshot().network.id, key)
            .unwrap();
        updates.close();
        server.disconnected(key, true).await;
        assert_eq!(updates.sender_strong_count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn access_request_lifecycle_dedup_rate_limit_proposal_and_audit() {
        let (dir, server, secret) = test_server("lifecycle");
        let app_key = [0x11u8; 32];
        let db_key = [0x22u8; 32];
        let other_key = [0x33u8; 32];
        register_node(&server, app_key, "app", &secret);
        register_node(&server, db_key, "db", &secret);
        register_node(&server, other_key, "other", &secret);

        let mut app_rx = server.subscribe_access_request_updates(app_key);
        let mut other_rx = server.subscribe_access_request_updates(other_key);

        let policy_before = server.snapshot().policy_sha256;
        let version_before = server.snapshot().policy_version;

        // 1. Submit request for db:5432.
        let r1 = server
            .request_access_at(
                app_key,
                RequestAccessParams {
                    target: "db".into(),
                    proto: Proto::Tcp,
                    port: 5432,
                    reason: "Run migration check".into(),
                },
                1000,
            )
            .expect("request 1");
        assert_eq!(r1.status, AccessRequestStatus::Pending);
        assert!(!r1.deduplicated);
        assert_eq!(server.snapshot().policy_sha256, policy_before);
        assert_eq!(server.snapshot().policy_version, version_before);

        // 2. Deduplication returns same id with deduplicated=true.
        let r1_dup = server
            .request_access_at(
                app_key,
                RequestAccessParams {
                    target: "db".into(),
                    proto: Proto::Tcp,
                    port: 5432,
                    reason: "Different reason still deduplicates".into(),
                },
                1001,
            )
            .expect("dup");
        assert_eq!(r1_dup.id, r1.id);
        assert!(r1_dup.deduplicated);

        // 3. Non-existent target is accepted as pending without leaking existence.
        let ghost = server
            .request_access_at(
                app_key,
                RequestAccessParams {
                    target: "nonexistent-peer".into(),
                    proto: Proto::Tcp,
                    port: 8080,
                    reason: "Probe test".into(),
                },
                1002,
            )
            .expect("ghost accepted as pending");
        assert_eq!(ghost.status, AccessRequestStatus::Pending);
        assert!(!ghost.deduplicated);

        // 4. Cross-node isolation: other node cannot see app's requests.
        let other_list = server
            .list_access_requests_at(other_key, 1003)
            .expect("list");
        assert!(other_list.requests.is_empty());
        let app_list = server.list_access_requests_at(app_key, 1003).expect("list");
        assert_eq!(app_list.requests.len(), 2);

        // 5. Rate limit: 5 calls per 10 minutes (3 already used: r1, r1_dup, ghost).
        server
            .request_access_at(
                app_key,
                RequestAccessParams {
                    target: "db".into(),
                    proto: Proto::Tcp,
                    port: 5433,
                    reason: "Call 4".into(),
                },
                1004,
            )
            .expect("call 4");
        server
            .request_access_at(
                app_key,
                RequestAccessParams {
                    target: "db".into(),
                    proto: Proto::Tcp,
                    port: 5434,
                    reason: "Call 5".into(),
                },
                1005,
            )
            .expect("call 5");
        let over = server
            .request_access_at(
                app_key,
                RequestAccessParams {
                    target: "db".into(),
                    proto: Proto::Tcp,
                    port: 5435,
                    reason: "Call 6 over limit".into(),
                },
                1006,
            )
            .unwrap_err();
        assert_eq!(over.code, ErrorCode::RateLimited);

        // 6. Approving ghost fails admin-side with NotFound (unresolved target).
        let ghost_approve = server
            .admin_approve_access_request_at(&ghost.id, None, 1000, 1010)
            .unwrap_err();
        assert_eq!(ghost_approve.code, ErrorCode::NotFound);

        // 7. Denying ghost notifies app_rx (not other_rx) and records note.
        let denied = server
            .admin_deny_access_request_at(
                &ghost.id,
                Some("No such service exists".into()),
                1000,
                1011,
            )
            .expect("deny ghost");
        assert_eq!(denied.status, "denied");
        let pushed_deny = app_rx.try_recv().expect("app receives denial push");
        assert_eq!(pushed_deny.id, ghost.id);
        assert_eq!(pushed_deny.status, AccessRequestStatus::Denied);
        assert_eq!(pushed_deny.note.as_deref(), Some("No such service exists"));
        assert!(other_rx.try_recv().is_err());

        // 8. Approving r1 generates a Pending proposal WITHOUT changing active policy.
        let approved = server
            .admin_approve_access_request_at(&r1.id, Some("Looks narrow".into()), 1000, 1012)
            .expect("approve r1");
        assert_eq!(approved.request.status, "approved");
        assert_eq!(approved.request.proposal_id, Some(approved.proposal.id));
        assert_eq!(approved.proposal.status, ProposalStatus::Pending);
        assert_eq!(server.snapshot().policy_sha256, policy_before);
        assert_eq!(server.snapshot().policy_version, version_before);

        let pushed_approve = app_rx.try_recv().expect("app receives approve push");
        assert_eq!(pushed_approve.id, r1.id);
        assert_eq!(pushed_approve.status, AccessRequestStatus::Approved);
        assert!(other_rx.try_recv().is_err());

        // 9. Applying the proposal through the existing approval flow activates the rule.
        server
            .apply_proposal(
                approved.proposal.id,
                &approved.proposal.policy_sha256,
                1015,
                1000,
            )
            .expect("apply proposal");
        assert_eq!(server.snapshot().policy_version, version_before + 1);
        assert_ne!(server.snapshot().policy_sha256, policy_before);

        // 10. Audit file recorded requested, denied, and approved entries.
        let audit_text =
            std::fs::read_to_string(dir.join(ACCESS_REQUEST_AUDIT_FILE)).expect("audit file");
        let actions: Vec<String> = audit_text
            .lines()
            .map(|line| {
                serde_json::from_str::<AccessRequestAuditRecord>(line)
                    .expect("json")
                    .action
            })
            .collect();
        assert!(actions.contains(&"requested".to_owned()));
        assert!(actions.contains(&"denied".to_owned()));
        assert!(actions.contains(&"approved".to_owned()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_decision_that_is_not_flushed_still_notifies_and_is_audited() {
        let (dir, server, secret) = test_server("not-flushed");
        let app_key = [0x55u8; 32];
        register_node(&server, app_key, "app", &secret);
        register_node(&server, [0x66u8; 32], "db", &secret);
        let mut updates = server.subscribe_access_request_updates(app_key);
        let fail_flush = || {
            server
                .fail_next_sync
                .store(true, std::sync::atomic::Ordering::Release);
        };
        let request = |port| RequestAccessParams {
            target: "db".into(),
            proto: Proto::Tcp,
            port,
            reason: "check".into(),
        };

        fail_flush();
        let error = server
            .request_access_at(app_key, request(5432), 1000)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IoError);
        let first = server
            .request_access_at(app_key, request(5432), 1001)
            .expect("the request is in effect");
        assert!(first.deduplicated);
        let second = server
            .request_access_at(app_key, request(5433), 1002)
            .expect("second request");

        fail_flush();
        let error = server
            .admin_approve_access_request_at(&first.id, None, 1000, 1003)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IoError);
        let update = updates.try_recv().expect("approval push");
        assert_eq!(update.status, AccessRequestStatus::Approved);

        fail_flush();
        let error = server
            .admin_deny_access_request_at(&second.id, None, 1000, 1004)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IoError);
        let update = updates.try_recv().expect("denial push");
        assert_eq!(update.status, AccessRequestStatus::Denied);

        let audit = std::fs::read_to_string(dir.join(ACCESS_REQUEST_AUDIT_FILE)).expect("audit");
        let actions: Vec<String> = audit
            .lines()
            .map(|line| {
                serde_json::from_str::<AccessRequestAuditRecord>(line)
                    .expect("json")
                    .action
            })
            .collect();
        assert_eq!(actions, ["requested", "requested", "approved", "denied"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_node_pending_cap_is_enforced() {
        let (dir, server, secret) = test_server("pending-cap");
        let app_key = [0x44u8; 32];
        register_node(&server, app_key, "app", &secret);

        // Spread calls across 10-minute windows so we hit the 16-pending cap before 20/day.
        for i in 0..MAX_PENDING_ACCESS_REQUESTS_PER_NODE {
            let ts = 10_000 + (i as u64 / 4) * 700 + (i as u64 % 4);
            server
                .request_access_at(
                    app_key,
                    RequestAccessParams {
                        target: format!("svc-{i}"),
                        proto: Proto::Tcp,
                        port: 8000 + i as u16,
                        reason: format!("need svc-{i}"),
                    },
                    ts,
                )
                .expect("under pending cap");
        }
        let err = server
            .request_access_at(
                app_key,
                RequestAccessParams {
                    target: "svc-overflow".into(),
                    proto: Proto::Tcp,
                    port: 9000,
                    reason: "17th pending".into(),
                },
                14_000,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceLimit);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_full_access_request_log_takes_decisions_but_no_new_requests() {
        let (dir, server, secret) = test_server("audit-full");
        let app_key = [0x31u8; 32];
        register_node(&server, app_key, "app", &secret);
        register_node(&server, [0x32u8; 32], "db", &secret);
        let request = |port| RequestAccessParams {
            target: "db".into(),
            proto: Proto::Tcp,
            port,
            reason: "check".into(),
        };
        let pending = server
            .request_access_at(app_key, request(5432), 1000)
            .expect("room");
        let path = dir.join(ACCESS_REQUEST_AUDIT_FILE);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("audit file")
            .set_len(MAX_AUDIT_BYTES)
            .expect("fill");

        let error = server
            .request_access_at(app_key, request(5433), 1001)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ResourceLimit);
        server
            .admin_deny_access_request_at(&pending.id, None, 1000, 1002)
            .expect("deny");
        assert!(std::fs::metadata(&path).expect("audit file").len() > MAX_AUDIT_BYTES);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_access_request_that_cannot_be_logged_reports_it() {
        let (dir, server, secret) = test_server("audit-unwritable");
        let app_key = [0x33u8; 32];
        register_node(&server, app_key, "app", &secret);
        std::fs::create_dir(dir.join(ACCESS_REQUEST_AUDIT_FILE)).expect("block the file");
        let error = server
            .request_access_at(
                app_key,
                RequestAccessParams {
                    target: "db".into(),
                    proto: Proto::Tcp,
                    port: 5432,
                    reason: "check".into(),
                },
                1000,
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IoError);
        assert_eq!(server.admin_list_access_requests(None).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_few_nodes_cannot_take_all_pending_places() {
        let (dir, server, secret) = test_server("pending-share");
        let busy = [0x41u8; 32];
        let late = [0x42u8; 32];
        register_node(&server, busy, "busy", &secret);
        register_node(&server, late, "late", &secret);
        let request = |port| RequestAccessParams {
            target: "db".into(),
            proto: Proto::Tcp,
            port,
            reason: "check".into(),
        };
        server
            .request_access_at(busy, request(1), 1000)
            .expect("first of the busy node");
        {
            let mut state = server.lock();
            let mut other = state.access_requests[0].clone();
            other.requester_id = NodeId::from_bytes([0x43; 32]);
            while state.access_requests.len() < MAX_PENDING_ACCESS_REQUESTS_PER_NETWORK / 2 {
                state.access_requests.push(other.clone());
            }
        }

        let error = server
            .request_access_at(busy, request(2), 1001)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ResourceLimit);
        server
            .request_access_at(late, request(1), 1002)
            .expect("a node with nothing waiting can still ask");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deciding_non_pending_access_request_preserves_decision_specific_hints() {
        let (dir, server, secret) = test_server("non-pending-hints");
        let app_key = [0x77u8; 32];
        register_node(&server, app_key, "app", &secret);
        register_node(&server, [0x88u8; 32], "db", &secret);

        let submit = |port, ts| {
            server
                .request_access_at(
                    app_key,
                    RequestAccessParams {
                        target: "db".into(),
                        proto: Proto::Tcp,
                        port,
                        reason: "check".into(),
                    },
                    ts,
                )
                .expect("request")
                .id
        };

        let approved_id = submit(5432, 1000);
        server
            .admin_approve_access_request_at(&approved_id, None, 1000, 1001)
            .expect("approve");
        let denied_id = submit(5433, 1002);
        server
            .admin_deny_access_request_at(&denied_id, None, 1000, 1003)
            .expect("deny");

        for (id, status) in [(&approved_id, "approved"), (&denied_id, "denied")] {
            let expected_msg = format!("Access request {id} is already {status}.");

            let approve_err = server
                .admin_approve_access_request_at(id, None, 1000, 1004)
                .unwrap_err();
            assert_eq!(approve_err.code, ErrorCode::InvalidArgument);
            assert_eq!(approve_err.message, expected_msg);
            assert_eq!(
                approve_err.hint,
                "Only pending access requests can be approved."
            );

            let deny_err = server
                .admin_deny_access_request_at(id, None, 1000, 1005)
                .unwrap_err();
            assert_eq!(deny_err.code, ErrorCode::InvalidArgument);
            assert_eq!(deny_err.message, expected_msg);
            assert_eq!(deny_err.hint, "Only pending access requests can be denied.");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_approved_requests_can_both_be_applied() {
        let (dir, server, secret) = test_server("two-approvals");
        register_node(&server, [0x11; 32], "app", &secret);
        register_node(&server, [0x22; 32], "db", &secret);
        let approve = |port: u16| {
            let request = server
                .request_access_at(
                    [0x11; 32],
                    RequestAccessParams {
                        target: "db".into(),
                        proto: Proto::Tcp,
                        port,
                        reason: "work".into(),
                    },
                    unix_now(),
                )
                .expect("request");
            server
                .admin_approve_access_request(&request.id, None, 0)
                .expect("approve")
                .proposal
        };
        let first = approve(1111);
        let second = approve(2222);
        server
            .apply_proposal(first.id, &first.policy_sha256, unix_now(), 0)
            .expect("apply the first");
        server
            .apply_proposal(second.id, &second.policy_sha256, unix_now(), 0)
            .expect_err("reviewed against the policy before the first");
        let review = server.proposal_diff(second.id).expect("made again");
        server
            .apply_proposal(second.id, &review.policy_sha256, unix_now(), 0)
            .expect("apply the second");
        let rules = server.snapshot().policy_document.rules;
        for port in [1111, 2222] {
            assert!(rules
                .iter()
                .any(|rule| rule.ports == vec![port_spec_for(Proto::Tcp, port)]));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_expired_ingress_is_left_out_of_a_generated_proposal() {
        let document = PolicyDocument::parse_json_with_ingress_port_range(
            br#"{"rules":[],"tests":[],"endpoints":[{"name":"demo","gateway":"node:gw","listen":"tcp:8443","target":"node:web","port":"tcp:80","allow_cidrs":["0.0.0.0/0"],"expires_at":"2020-01-01T00:00:00Z"}]}"#,
            1,
            65535,
        );
        let document = document.expect("document");
        let rule = Rule {
            src: vec![Selector::Any],
            dst: vec![Selector::Any],
            ports: vec![port_spec_for(Proto::Tcp, 1)],
        };
        let bytes = with_rule(&document, rule, unix_now()).expect("bytes");
        assert!(!String::from_utf8(bytes).unwrap().contains("demo"));
    }
}
