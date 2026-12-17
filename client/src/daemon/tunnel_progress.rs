use std::{collections::{BTreeMap, VecDeque}, fmt};

use cat4igp_shared::{control::{WireguardStats, WireguardTunnelInfo}, custom_type::WireguardAnswered};
use serde::{Deserialize, Serialize};

const MAX_REPORTED_TUNNELS: usize = 1024;
const MAX_TRANSITIONS: usize = 64;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProgressState {
    AwaitingLocalAnswer,
    AwaitingPeer,
    AwaitingHandshake,
    HandshakeObserved,
    Rejected,
    Unknown,
    Removed,
}

impl fmt::Display for ProgressState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AwaitingLocalAnswer => "awaiting local answer",
            Self::AwaitingPeer => "delivered; awaiting peer answer",
            Self::AwaitingHandshake => "answered; awaiting handshake evidence",
            Self::HandshakeObserved => "handshake observed",
            Self::Rejected => "proposal rejected",
            Self::Unknown => "unknown proposal state",
            Self::Removed => "proposal removed",
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProgressReason {
    UnsupportedFeatures,
    EndpointUnavailable,
    AnswerRejected,
    AnswerUnconfirmed,
    AnswerAccepted,
    RejectedGeneric,
    RejectedNoIpStack,
    RejectedFakeTcpNotSupported,
    RejectedPortExhausted,
    UnknownWireAnswer,
}

impl fmt::Display for ProgressReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedFeatures => "unsupported local features",
            Self::EndpointUnavailable => "local endpoint unavailable",
            Self::AnswerRejected => "controller rejected local answer",
            Self::AnswerUnconfirmed => "local answer delivery unconfirmed",
            Self::AnswerAccepted => "controller accepted local answer; awaiting snapshot confirmation",
            Self::RejectedGeneric => "proposal declined without a specific cause",
            Self::RejectedNoIpStack => "required IP stack unavailable",
            Self::RejectedFakeTcpNotSupported => "FakeTCP unsupported",
            Self::RejectedPortExhausted => "configured UDP ports exhausted",
            Self::UnknownWireAnswer => "unrecognized snapshot answer",
        })
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ProgressCounts {
    pub total: usize,
    pub awaiting_local_answer: usize,
    pub awaiting_peer: usize,
    pub awaiting_handshake: usize,
    pub handshake_observed: usize,
    pub rejected: usize,
    pub unknown: usize,
}

impl ProgressCounts {
    fn add(&mut self, state: ProgressState) {
        self.total += 1;
        *match state {
            ProgressState::AwaitingLocalAnswer => &mut self.awaiting_local_answer,
            ProgressState::AwaitingPeer => &mut self.awaiting_peer,
            ProgressState::AwaitingHandshake => &mut self.awaiting_handshake,
            ProgressState::HandshakeObserved => &mut self.handshake_observed,
            ProgressState::Rejected => &mut self.rejected,
            ProgressState::Unknown => &mut self.unknown,
            ProgressState::Removed => unreachable!("removed proposals are not active"),
        } += 1;
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct ProgressTransition {
    pub from: Option<ProgressState>,
    pub to: ProgressState,
    pub reason: Option<ProgressReason>,
    pub age_ms: u64,
    pub previous_duration_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TunnelProgressRow {
    pub tunnel_id: i32,
    pub peer_node_id: i32,
    #[serde(flatten)]
    pub progress: RedactedTunnelProgressRow,
}

impl std::ops::Deref for TunnelProgressRow {
    type Target = RedactedTunnelProgressRow;

    fn deref(&self) -> &Self::Target {
        &self.progress
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct RedactedTunnelProgressRow {
    pub state: ProgressState,
    pub reason: Option<ProgressReason>,
    pub proposal_age_ms: Option<u64>,
    pub last_transition: ProgressTransition,
    pub local_handshake_observed: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TunnelProgressReport {
    pub counts: ProgressCounts,
    pub tunnels: Vec<TunnelProgressRow>,
    pub recent_transitions: Vec<ProgressTransition>,
    pub omitted_tunnels: usize,
}

// Export intentionally has no fields capable of carrying real identifiers or free-form text.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RedactedTunnelProgress {
    pub counts: ProgressCounts,
    pub tunnels: Vec<RedactedTunnelProgressRow>,
    pub recent_transitions: Vec<ProgressTransition>,
    pub omitted_tunnels: usize,
}

impl TunnelProgressReport {
    pub fn print_status(&self) {
        let counts = &self.counts;
        println!("WireGuard progress: {} tunnel(s); {} awaiting local answer, {} awaiting peer, {} awaiting handshake, {} handshake observed, {} rejected, {} unknown",
            counts.total, counts.awaiting_local_answer, counts.awaiting_peer, counts.awaiting_handshake,
            counts.handshake_observed, counts.rejected, counts.unknown);
        for row in &self.tunnels {
            print!("  Peer {}, tunnel {}: {}; proposal age ", row.peer_node_id, row.tunnel_id, row.state);
            match row.proposal_age_ms {
                Some(age) => print!("{age} ms"),
                None => print!("unknown"),
            }
            let event = row.last_transition;
            print!("; last observed transition {} ms ago (", event.age_ms);
            if let Some(from) = event.from {
                print!("{from} -> {}", event.to);
                if let Some(duration) = event.previous_duration_ms {
                    print!("; previous observation lasted {duration} ms");
                }
            } else {
                print!("first observed: {}", event.to);
            }
            print!(")");
            if let Some(reason) = row.reason {
                print!("; {reason}");
            }
            if row.state == ProgressState::AwaitingHandshake && row.local_handshake_observed.is_none() {
                print!("; local handshake evidence unavailable");
            }
            println!();
        }
        if self.omitted_tunnels > 0 {
            println!("  {} more tunnel(s) omitted", self.omitted_tunnels);
        }
    }

    pub fn redacted(&self) -> RedactedTunnelProgress {
        RedactedTunnelProgress {
            counts: self.counts.clone(),
            tunnels: self.tunnels.iter().map(|row| row.progress).collect(),
            recent_transitions: self.recent_transitions.clone(),
            omitted_tunnels: self.omitted_tunnels,
        }
    }
}

#[derive(Clone, Copy)]
struct Transition {
    from: Option<ProgressState>,
    to: ProgressState,
    reason: Option<ProgressReason>,
    observed_at_ms: i64,
    previous_duration_ms: Option<u64>,
}

impl Transition {
    fn report(self, now_ms: i64) -> ProgressTransition {
        ProgressTransition {
            from: self.from,
            to: self.to,
            reason: self.reason,
            age_ms: elapsed_ms(now_ms, self.observed_at_ms),
            previous_duration_ms: self.previous_duration_ms,
        }
    }
}

struct Proposal {
    peer_node_id: i32,
    created_at_ms: i64,
    local_answer: WireguardAnswered,
    remote_answer: WireguardAnswered,
    local_reason: Option<ProgressReason>,
    handshake: Option<bool>,
    last_transition: Transition,
    seen: bool,
}

impl Proposal {
    fn both_answered(&self) -> bool {
        self.local_answer == WireguardAnswered::Answered && self.remote_answer == WireguardAnswered::Answered
    }

    fn state_and_reason(&self) -> (ProgressState, Option<ProgressReason>) {
        use ProgressState::*;
        use WireguardAnswered::*;
        let wire_reason = |answer: &WireguardAnswered| match answer {
            RejectedGeneric => Some(ProgressReason::RejectedGeneric),
            RejectedNoIpStack => Some(ProgressReason::RejectedNoIpStack),
            RejectedFakeTCPNotSupported => Some(ProgressReason::RejectedFakeTcpNotSupported),
            RejectedPortExhausted => Some(ProgressReason::RejectedPortExhausted),
            _ => None,
        };
        if let Some(reason) = wire_reason(&self.local_answer).or_else(|| wire_reason(&self.remote_answer)) {
            return (Rejected, Some(reason));
        }
        match (&self.local_answer, &self.remote_answer) {
            (WireguardAnswered::Unknown | UnknownCode(_), _) | (_, WireguardAnswered::Unknown | UnknownCode(_)) => {
                (ProgressState::Unknown, Some(ProgressReason::UnknownWireAnswer))
            }
            (Unanswered, _) if self.local_reason == Some(ProgressReason::AnswerAccepted) => {
                let state = if self.remote_answer == Answered { AwaitingHandshake } else { AwaitingPeer };
                (state, self.local_reason)
            }
            (Unanswered, _) => (AwaitingLocalAnswer, self.local_reason),
            (Answered, Unanswered) => (AwaitingPeer, None),
            (Answered, Answered) if self.handshake == Some(true) => (HandshakeObserved, None),
            (Answered, Answered) => (AwaitingHandshake, None),
            _ => unreachable!("rejections handled above"),
        }
    }

    fn update_transition(&mut self, now_ms: i64) -> Option<Transition> {
        let (state, reason) = self.state_and_reason();
        let previous = self.last_transition;
        if (previous.to, previous.reason) == (state, reason) {
            return None;
        }
        let transition = Self::after(previous, state, reason, now_ms);
        self.last_transition = transition;
        Some(transition)
    }

    fn after(previous: Transition, to: ProgressState, reason: Option<ProgressReason>, now_ms: i64) -> Transition {
        Transition {
            from: Some(previous.to),
            to,
            reason,
            observed_at_ms: now_ms,
            previous_duration_ms: Some(elapsed_ms(now_ms, previous.observed_at_ms)),
        }
    }
}

fn elapsed_ms(now_ms: i64, since_ms: i64) -> u64 {
    if now_ms >= since_ms { now_ms.abs_diff(since_ms) } else { 0 }
}

#[derive(Default)]
pub struct TunnelProgressTracker {
    proposals: BTreeMap<i32, Proposal>,
    recent: VecDeque<Transition>,
    has_snapshot: bool,
}

fn record(recent: &mut VecDeque<Transition>, event: Transition) {
    if recent.len() == MAX_TRANSITIONS {
        recent.pop_front();
    }
    recent.push_back(event);
}

impl TunnelProgressTracker {
    pub fn has_snapshot(&self) -> bool {
        self.has_snapshot
    }

    pub fn observe_snapshot(&mut self, tunnels: &[WireguardTunnelInfo], now_ms: i64) {
        self.has_snapshot = true;
        for proposal in self.proposals.values_mut() {
            proposal.seen = false;
        }
        for wire in tunnels {
            if let Some(prior) = self.proposals.get_mut(&wire.tunnel_id) {
                if prior.created_at_ms == wire.created_at && prior.peer_node_id == wire.peer_node_id {
                    prior.seen = true;
                    if prior.local_answer != wire.local_answered {
                        prior.local_reason = None;
                    }
                    prior.local_answer = wire.local_answered.clone();
                    prior.remote_answer = wire.remote_response.clone();
                    if !prior.both_answered() {
                        prior.handshake = None;
                    }
                    if let Some(transition) = prior.update_transition(now_ms) {
                        record(&mut self.recent, transition);
                    }
                    continue;
                }
                record(&mut self.recent, Proposal::after(prior.last_transition, ProgressState::Removed, None, now_ms));
            }
            let mut proposal = Proposal {
                peer_node_id: wire.peer_node_id,
                created_at_ms: wire.created_at,
                local_answer: wire.local_answered.clone(),
                remote_answer: wire.remote_response.clone(),
                local_reason: None,
                handshake: None,
                last_transition: Transition {
                    from: None,
                    to: ProgressState::Unknown,
                    reason: None,
                    observed_at_ms: now_ms,
                    previous_duration_ms: None,
                },
                seen: true,
            };
            (proposal.last_transition.to, proposal.last_transition.reason) = proposal.state_and_reason();
            record(&mut self.recent, proposal.last_transition);
            self.proposals.insert(wire.tunnel_id, proposal);
        }
        self.proposals.retain(|_, proposal| {
            if !proposal.seen {
                record(&mut self.recent, Proposal::after(proposal.last_transition, ProgressState::Removed, None, now_ms));
            }
            proposal.seen
        });
    }

    /// A missing sample means local handshake evidence is unknown, not that a handshake failed.
    pub fn observe_handshakes(&mut self, stats: &[WireguardStats], now_ms: i64) {
        let observations: std::collections::HashMap<_, _> = stats.iter().map(|sample| {
            (sample.tunnel_id, sample.last_handshake_ms.is_some_and(|time| time > 0))
        }).collect();
        for (id, proposal) in &mut self.proposals {
            if proposal.both_answered() {
                proposal.handshake = observations.get(id).copied();
                if let Some(transition) = proposal.update_transition(now_ms) {
                    record(&mut self.recent, transition);
                }
            }
        }
    }

    pub fn observe_local_reason(&mut self, tunnel_id: i32, reason: Option<ProgressReason>, now_ms: i64) {
        if let Some(proposal) = self.proposals.get_mut(&tunnel_id).filter(|p| p.local_answer == WireguardAnswered::Unanswered) {
            proposal.local_reason = reason;
            if let Some(transition) = proposal.update_transition(now_ms) {
                record(&mut self.recent, transition);
            }
        }
    }

    pub fn report(&self, now_ms: i64) -> TunnelProgressReport {
        let mut counts = ProgressCounts::default();
        let mut tunnels = Vec::with_capacity(self.proposals.len().min(MAX_REPORTED_TUNNELS));
        for (&tunnel_id, proposal) in &self.proposals {
            counts.add(proposal.last_transition.to);
            if tunnels.len() < MAX_REPORTED_TUNNELS {
                let last_transition = proposal.last_transition.report(now_ms);
                tunnels.push(TunnelProgressRow {
                    tunnel_id,
                    peer_node_id: proposal.peer_node_id,
                    progress: RedactedTunnelProgressRow {
                        state: last_transition.to,
                        reason: last_transition.reason,
                        proposal_age_ms: (proposal.created_at_ms > 0).then(|| elapsed_ms(now_ms, proposal.created_at_ms)),
                        last_transition,
                        local_handshake_observed: proposal.handshake,
                    },
                });
            }
        }
        TunnelProgressReport {
            omitted_tunnels: counts.total - tunnels.len(),
            counts,
            tunnels,
            recent_transitions: self.recent.iter().map(|event| event.report(now_ms)).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(local_answered: WireguardAnswered, remote_response: WireguardAnswered) -> WireguardTunnelInfo {
        WireguardTunnelInfo {
            tunnel_id: 71097,
            peer_node_id: 89031,
            local_answered,
            remote_response,
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_001_000,
            public_key: "private-export-marker".into(),
            remote_endpoint: Some("192.0.2.77:12345".into()),
            local_address: Some("10.1.2.3".parse().unwrap()),
            preferred_port: 0,
            mtu: 1420,
            endpoint_ipv6: false,
            fec: false,
            faketcp: false,
            refresh_mode: Default::default(),
            refresh: Default::default(),
        }
    }

    #[test]
    fn tracks_delivery_and_handshake_separately_with_millisecond_ages() {
        use WireguardAnswered::*;
        let mut tracker = TunnelProgressTracker::default();
        let mut proposal = wire(Unanswered, Unanswered);
        let base = proposal.created_at;
        assert!(!tracker.has_snapshot());
        tracker.observe_snapshot(std::slice::from_ref(&proposal), base + 10);
        tracker.observe_local_reason(proposal.tunnel_id, Some(ProgressReason::AnswerUnconfirmed), base + 20);
        let report = tracker.report(base + 30);
        assert_eq!(report.tunnels[0].state, ProgressState::AwaitingLocalAnswer);
        assert_eq!(report.tunnels[0].reason, Some(ProgressReason::AnswerUnconfirmed));
        assert_eq!(report.tunnels[0].proposal_age_ms, Some(30));
        tracker.observe_local_reason(proposal.tunnel_id, Some(ProgressReason::AnswerAccepted), base + 40);
        assert_eq!(tracker.report(base + 40).counts.awaiting_peer, 1);
        proposal.local_answered = Answered;
        tracker.observe_snapshot(std::slice::from_ref(&proposal), base + 50);
        assert_eq!(tracker.report(base + 50).tunnels[0].reason, None);
        proposal.remote_response = Answered;
        tracker.observe_snapshot(std::slice::from_ref(&proposal), base + 70);
        let mut sample = WireguardStats { tunnel_id: proposal.tunnel_id, peer_endpoint: None,
            local_bridge: false, last_handshake_ms: None, rx_bytes: 0, tx_bytes: 0 };
        tracker.observe_handshakes(std::slice::from_ref(&sample), base + 75);
        let report = tracker.report(base + 80);
        assert_eq!(report.counts.awaiting_handshake, 1);
        assert_eq!(report.tunnels[0].last_transition.age_ms, 10);
        assert_eq!(report.tunnels[0].last_transition.previous_duration_ms, Some(20));
        assert_eq!(report.tunnels[0].local_handshake_observed, Some(false));
        sample.last_handshake_ms = Some(base + 90);
        tracker.observe_handshakes(&[sample], base + 90);
        tracker.observe_snapshot(&[proposal], base + 95);
        let report = tracker.report(base + 100);
        assert_eq!(report.counts.handshake_observed, 1);
        assert_eq!(report.tunnels[0].last_transition.age_ms, 10);
        tracker.observe_handshakes(&[], base + 110);
        let report = tracker.report(base + 110);
        assert_eq!(report.counts.awaiting_handshake, 1);
        assert_eq!(report.counts.handshake_observed, 0);
        assert_eq!(report.tunnels[0].local_handshake_observed, None);
    }

    #[test]
    fn exports_only_safe_fields_and_evicts_old_events() {
        use WireguardAnswered::*;
        let mut tracker = TunnelProgressTracker::default();
        let mut proposal = wire(Answered, Unanswered);
        let base = proposal.created_at;
        tracker.observe_snapshot(std::slice::from_ref(&proposal), base);
        for step in 1..=MAX_TRANSITIONS as i64 {
            proposal.remote_response = if step % 2 == 0 { RejectedNoIpStack } else { RejectedGeneric };
            tracker.observe_snapshot(std::slice::from_ref(&proposal), base + step);
        }
        let report = tracker.report(base + MAX_TRANSITIONS as i64);
        assert_eq!(report.recent_transitions.len(), MAX_TRANSITIONS);
        assert_eq!(report.recent_transitions[0].from, Some(ProgressState::AwaitingPeer));
        assert_eq!(report.tunnels[0].reason, Some(ProgressReason::RejectedNoIpStack));
        let json = serde_json::to_string(&report.redacted()).unwrap();
        for forbidden in ["71097", "89031", "private-export-marker", "192.0.2.77", "10.1.2.3", "tunnel_id", "peer_node_id"] {
            assert!(!json.contains(forbidden), "unexpected export field/value: {forbidden}");
        }
        tracker.observe_snapshot(&[], base + MAX_TRANSITIONS as i64 + 1);
        assert!(tracker.has_snapshot());
        let report = tracker.report(base + MAX_TRANSITIONS as i64 + 1);
        assert_eq!(report.counts.total, 0);
        assert_eq!(report.recent_transitions.last().unwrap().to, ProgressState::Removed);
    }

    #[test]
    fn delivered_snapshot_does_not_imply_local_answer_delivery() {
        use WireguardAnswered::*;
        let mut tracker = TunnelProgressTracker::default();
        let proposals = (0..104).map(|id| {
            let mut proposal = wire(Unanswered, if id % 2 == 0 { Answered } else { Unanswered });
            proposal.tunnel_id = id;
            proposal
        }).collect::<Vec<_>>();
        tracker.observe_snapshot(&proposals, proposals[0].created_at);
        let report = tracker.report(proposals[0].created_at);
        assert_eq!(report.counts.awaiting_local_answer, 104);
        assert_eq!(report.tunnels.len(), 104);
        assert_eq!(report.counts.awaiting_peer, 0);
        assert_eq!(report.counts.awaiting_handshake, 0);
        assert_eq!(report.counts.handshake_observed, 0);
    }

    #[test]
    fn counts_proposals_beyond_the_report_limit() {
        use WireguardAnswered::*;
        let mut tracker = TunnelProgressTracker::default();
        let proposals = (0..=MAX_REPORTED_TUNNELS).map(|id| {
            let mut proposal = wire(Unanswered, Unanswered);
            proposal.tunnel_id = id as i32;
            if id == MAX_REPORTED_TUNNELS {
                proposal.remote_response = Unknown;
            }
            proposal
        }).collect::<Vec<_>>();
        tracker.observe_snapshot(&proposals, proposals[0].created_at - 1);
        let report = tracker.report(proposals[0].created_at - 1);
        assert_eq!(report.counts.awaiting_local_answer, MAX_REPORTED_TUNNELS);
        assert_eq!(report.counts.unknown, 1);
        assert_eq!(report.omitted_tunnels, 1);
        assert_eq!(report.tunnels[0].proposal_age_ms, Some(0));
    }
}
