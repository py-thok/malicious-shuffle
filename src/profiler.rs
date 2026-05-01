//! BoolBit dynamic profiler.
//!
//! This profiler records:
//! - exact dynamic protocol call sequence
//! - parent/child call tree
//! - inclusive duration per protocol call
//! - direct P2P byte counters per protocol call
//! - direct relay byte/message counters per protocol call
//! - subtree byte counters for parent protocols
//!
//! Usage at protocol entry:
//!
//! ```ignore
//! let _profile = crate::boolbit::dynamic_profiler::enter(
//!     crate::boolbit::dynamic_profiler::ProfiledProtocol::RunAndBinaryShares,
//! );
//! ```
//!
//! Usage around one async party run:
//!
//! ```ignore
//! dynamic_profiler::profile_async(profiler_for_task, async move {
//!     party_run(setup, seed, relay, local).await
//! })
//! .await
//! ```
//!
//! Usage inside protocol-level transport helpers:
//!
//! ```ignore
//! crate::boolbit::dynamic_profiler::record_p2p_send(
//!     logical_payload_bytes,
//!     encrypted_send_bytes,
//! );
//!
//! crate::boolbit::dynamic_profiler::record_p2p_recv(
//!     logical_payload_bytes,
//!     encrypted_recv_bytes,
//! );
//! ```
//!
//! Usage inside the concrete relay implementation:
//!
//! ```ignore
//! // Client -> relay upload. This should match relay-server "received" stats.
//! crate::boolbit::dynamic_profiler::record_relay_upload(frame_bytes.len() as u64);
//!
//! // Relay -> client delivery. This should match relay-server "sent" stats.
//! crate::boolbit::dynamic_profiler::record_relay_delivery(frame_bytes.len() as u64);
//! ```
//!
//! Optional usage after successful `relay.ask_messages(...).await?`:
//!
//! ```ignore
//! crate::boolbit::dynamic_profiler::record_ask_round();
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::ops::{Add, AddAssign};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

tokio::task_local! {
    static ACTIVE_PROFILER: ProfilerHandle;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProfiledProtocol {
    RunInit,
    RunCommonRandomness,
    RunOutputModarith,
    RunCoin,
    RunMaliciousShuffle,
    RunSemiHonestShuffle,
    RunVerify,
}

impl ProfiledProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            ProfiledProtocol::RunInit => "run_init",
            ProfiledProtocol::RunCommonRandomness => "run_common_randomness",
            ProfiledProtocol::RunOutputModarith => "run_output_modarith",
            ProfiledProtocol::RunCoin => "run_coin",
            ProfiledProtocol::RunMaliciousShuffle => "run_malicious_shuffle",
            ProfiledProtocol::RunSemiHonestShuffle => "run_semi_honest_shuffle",
            ProfiledProtocol::RunVerify => "run_verify",
        }
    }
}

impl fmt::Display for ProfiledProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ByteCounters {
    /// Number of successful `relay.ask_messages(...)` rounds recorded manually.
    ///
    /// This is a logical protocol counter, not exact relay traffic.
    pub ask_rounds: u64,

    /// Number of valid protocol-level P2P sends recorded.
    pub p2p_send_messages: u64,

    /// Number of valid protocol-level P2P receives recorded.
    pub p2p_recv_messages: u64,

    /// Plaintext MPC payload bytes sent before encryption / relay framing.
    pub logical_payload_bytes_sent: u64,

    /// Plaintext MPC payload bytes received after decrypting.
    pub logical_payload_bytes_recv: u64,

    /// Encrypted protocol message bytes sent to the relay.
    ///
    /// This usually counts encrypted publish messages, but not necessarily ASK
    /// frames or websocket/control framing.
    pub encrypted_bytes_sent: u64,

    /// Encrypted protocol message bytes received from the relay.
    ///
    /// This is counted only after the message is confirmed as:
    /// - from the expected party
    /// - decryptable
    /// - decodable as the expected type
    pub encrypted_bytes_recv: u64,

    /// Relay-server perspective: number of client -> relay frames.
    ///
    /// This should match the relay server's "messages received" counter when
    /// instrumented at the same byte layer.
    pub relay_messages_received: u64,

    /// Relay-server perspective: number of relay -> client frames.
    ///
    /// This should match the relay server's "messages sent" counter when
    /// instrumented at the same byte layer.
    pub relay_messages_sent: u64,

    /// Relay-server perspective: bytes uploaded client -> relay.
    ///
    /// This should include ASK frames and published message frames if recorded
    /// inside the concrete Relay/Sink implementation.
    pub relay_bytes_received: u64,

    /// Relay-server perspective: bytes delivered relay -> client.
    ///
    /// This should include ASK responses / published message deliveries if
    /// recorded inside the concrete Relay/Stream implementation.
    pub relay_bytes_sent: u64,
}

impl ByteCounters {
    pub fn total_logical_payload_bytes(self) -> u64 {
        self.logical_payload_bytes_sent + self.logical_payload_bytes_recv
    }

    pub fn total_encrypted_bytes(self) -> u64 {
        self.encrypted_bytes_sent + self.encrypted_bytes_recv
    }

    pub fn total_p2p_messages(self) -> u64 {
        self.p2p_send_messages + self.p2p_recv_messages
    }

    pub fn total_relay_messages(self) -> u64 {
        self.relay_messages_received + self.relay_messages_sent
    }

    pub fn total_relay_bytes(self) -> u64 {
        self.relay_bytes_received + self.relay_bytes_sent
    }

    pub fn is_zero(self) -> bool {
        self.ask_rounds == 0
            && self.p2p_send_messages == 0
            && self.p2p_recv_messages == 0
            && self.logical_payload_bytes_sent == 0
            && self.logical_payload_bytes_recv == 0
            && self.encrypted_bytes_sent == 0
            && self.encrypted_bytes_recv == 0
            && self.relay_messages_received == 0
            && self.relay_messages_sent == 0
            && self.relay_bytes_received == 0
            && self.relay_bytes_sent == 0
    }
}

impl AddAssign for ByteCounters {
    fn add_assign(&mut self, rhs: Self) {
        self.ask_rounds += rhs.ask_rounds;

        self.p2p_send_messages += rhs.p2p_send_messages;
        self.p2p_recv_messages += rhs.p2p_recv_messages;

        self.logical_payload_bytes_sent += rhs.logical_payload_bytes_sent;
        self.logical_payload_bytes_recv += rhs.logical_payload_bytes_recv;

        self.encrypted_bytes_sent += rhs.encrypted_bytes_sent;
        self.encrypted_bytes_recv += rhs.encrypted_bytes_recv;

        self.relay_messages_received += rhs.relay_messages_received;
        self.relay_messages_sent += rhs.relay_messages_sent;

        self.relay_bytes_received += rhs.relay_bytes_received;
        self.relay_bytes_sent += rhs.relay_bytes_sent;
    }
}

impl Add for ByteCounters {
    type Output = ByteCounters;

    fn add(mut self, rhs: Self) -> Self::Output {
        self += rhs;
        self
    }
}

#[derive(Debug, Clone)]
struct ProfileEvent {
    sequence_no: u64,
    call_id: u64,
    parent_call_id: Option<u64>,
    depth: usize,
    protocol: ProfiledProtocol,
    started_at: Instant,
    ended_at: Option<Instant>,
    bytes: ByteCounters,
}

#[derive(Debug, Clone)]
pub struct ProfileEventSnapshot {
    pub sequence_no: u64,
    pub call_id: u64,
    pub parent_call_id: Option<u64>,
    pub depth: usize,
    pub protocol: ProfiledProtocol,
    pub duration_us: u128,
    pub bytes: ByteCounters,
}

#[derive(Debug)]
struct ProfilerInner {
    party_index: usize,
    next_call_id: u64,
    events: Vec<ProfileEvent>,
    stack: Vec<u64>,
    unattributed_bytes: ByteCounters,
}

#[derive(Debug, Clone)]
pub struct ProfilerHandle {
    inner: Arc<Mutex<ProfilerInner>>,
}

impl ProfilerHandle {
    pub fn new(party_index: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ProfilerInner {
                party_index,
                next_call_id: 1,
                events: Vec::new(),
                stack: Vec::new(),
                unattributed_bytes: ByteCounters::default(),
            })),
        }
    }

    pub fn party_index(&self) -> usize {
        self.lock_inner().party_index
    }

    pub fn clear(&self) {
        let mut inner = self.lock_inner();

        inner.next_call_id = 1;
        inner.events.clear();
        inner.stack.clear();
        inner.unattributed_bytes = ByteCounters::default();
    }

    pub fn events(&self) -> Vec<ProfileEventSnapshot> {
        let inner = self.lock_inner();

        inner
            .events
            .iter()
            .map(|event| ProfileEventSnapshot {
                sequence_no: event.sequence_no,
                call_id: event.call_id,
                parent_call_id: event.parent_call_id,
                depth: event.depth,
                protocol: event.protocol,
                duration_us: duration_us(event),
                bytes: event.bytes,
            })
            .collect()
    }

    pub fn unattributed_bytes(&self) -> ByteCounters {
        self.lock_inner().unattributed_bytes
    }

    fn lock_inner(&self) -> MutexGuard<'_, ProfilerInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn enter_protocol(&self, protocol: ProfiledProtocol) -> ProfileGuard {
        let mut inner = self.lock_inner();

        let call_id = inner.next_call_id;
        inner.next_call_id += 1;

        let parent_call_id = inner.stack.last().copied();
        let depth = inner.stack.len();
        let sequence_no = inner.events.len() as u64 + 1;

        inner.events.push(ProfileEvent {
            sequence_no,
            call_id,
            parent_call_id,
            depth,
            protocol,
            started_at: Instant::now(),
            ended_at: None,
            bytes: ByteCounters::default(),
        });

        inner.stack.push(call_id);

        ProfileGuard {
            profiler: Some(self.clone()),
            call_id,
            closed: false,
        }
    }

    fn exit_protocol(&self, call_id: u64) {
        let mut inner = self.lock_inner();

        if let Some(event) = inner
            .events
            .iter_mut()
            .find(|event| event.call_id == call_id)
        {
            if event.ended_at.is_none() {
                event.ended_at = Some(Instant::now());
            }
        }

        match inner.stack.last().copied() {
            Some(top) if top == call_id => {
                inner.stack.pop();
            }
            Some(_) => {
                if let Some(pos) = inner.stack.iter().rposition(|id| *id == call_id) {
                    inner.stack.remove(pos);
                }
            }
            None => {}
        }
    }

    fn record_ask_round_inner(&self) {
        let mut inner = self.lock_inner();

        if let Some(call_id) = inner.stack.last().copied() {
            if let Some(event) = inner
                .events
                .iter_mut()
                .find(|event| event.call_id == call_id)
            {
                event.bytes.ask_rounds += 1;
                return;
            }
        }

        inner.unattributed_bytes.ask_rounds += 1;
    }

    fn record_p2p_send_inner(&self, logical_payload_bytes: u64, encrypted_bytes: u64) {
        let mut inner = self.lock_inner();

        if let Some(call_id) = inner.stack.last().copied() {
            if let Some(event) = inner
                .events
                .iter_mut()
                .find(|event| event.call_id == call_id)
            {
                event.bytes.p2p_send_messages += 1;
                event.bytes.logical_payload_bytes_sent += logical_payload_bytes;
                event.bytes.encrypted_bytes_sent += encrypted_bytes;
                return;
            }
        }

        inner.unattributed_bytes.p2p_send_messages += 1;
        inner.unattributed_bytes.logical_payload_bytes_sent += logical_payload_bytes;
        inner.unattributed_bytes.encrypted_bytes_sent += encrypted_bytes;
    }

    fn record_p2p_recv_inner(&self, logical_payload_bytes: u64, encrypted_bytes: u64) {
        let mut inner = self.lock_inner();

        if let Some(call_id) = inner.stack.last().copied() {
            if let Some(event) = inner
                .events
                .iter_mut()
                .find(|event| event.call_id == call_id)
            {
                event.bytes.p2p_recv_messages += 1;
                event.bytes.logical_payload_bytes_recv += logical_payload_bytes;
                event.bytes.encrypted_bytes_recv += encrypted_bytes;
                return;
            }
        }

        inner.unattributed_bytes.p2p_recv_messages += 1;
        inner.unattributed_bytes.logical_payload_bytes_recv += logical_payload_bytes;
        inner.unattributed_bytes.encrypted_bytes_recv += encrypted_bytes;
    }

    fn record_relay_upload_inner(&self, frame_bytes: u64) {
        let mut inner = self.lock_inner();

        if let Some(call_id) = inner.stack.last().copied() {
            if let Some(event) = inner
                .events
                .iter_mut()
                .find(|event| event.call_id == call_id)
            {
                event.bytes.relay_messages_received += 1;
                event.bytes.relay_bytes_received += frame_bytes;
                return;
            }
        }

        inner.unattributed_bytes.relay_messages_received += 1;
        inner.unattributed_bytes.relay_bytes_received += frame_bytes;
    }

    fn record_relay_delivery_inner(&self, frame_bytes: u64) {
        let mut inner = self.lock_inner();

        if let Some(call_id) = inner.stack.last().copied() {
            if let Some(event) = inner
                .events
                .iter_mut()
                .find(|event| event.call_id == call_id)
            {
                event.bytes.relay_messages_sent += 1;
                event.bytes.relay_bytes_sent += frame_bytes;
                return;
            }
        }

        inner.unattributed_bytes.relay_messages_sent += 1;
        inner.unattributed_bytes.relay_bytes_sent += frame_bytes;
    }

    pub fn format_flat_sequence(&self) -> String {
        let inner = self.lock_inner();

        let mut out = String::new();

        out.push_str(&format!(
            "Shuffle dynamic profiler flat sequence for party {}\n",
            inner.party_index
        ));

        for event in &inner.events {
            out.push_str(&format!(
                "{:04} {} call_id={} parent={:?} depth={} duration={} us {}\n",
                event.sequence_no,
                event.protocol,
                event.call_id,
                event.parent_call_id,
                event.depth,
                duration_us(event),
                format_bytes_compact(event.bytes),
            ));
        }

        if !inner.unattributed_bytes.is_zero() {
            out.push_str(&format!(
                "\nunattributed_bytes {}\n",
                format_bytes_compact(inner.unattributed_bytes),
            ));
        }

        out
    }

    pub fn format_call_tree(&self) -> String {
        let inner = self.lock_inner();

        let mut events_by_call_id: BTreeMap<u64, &ProfileEvent> = BTreeMap::new();
        let mut children_by_parent: BTreeMap<u64, Vec<u64>> = BTreeMap::new();

        for event in &inner.events {
            events_by_call_id.insert(event.call_id, event);

            if let Some(parent) = event.parent_call_id {
                children_by_parent
                    .entry(parent)
                    .or_default()
                    .push(event.call_id);
            }
        }

        for children in children_by_parent.values_mut() {
            children.sort_by_key(|call_id| {
                events_by_call_id
                    .get(call_id)
                    .map(|event| event.sequence_no)
                    .unwrap_or(u64::MAX)
            });
        }

        let roots: Vec<u64> = inner
            .events
            .iter()
            .filter(|event| event.parent_call_id.is_none())
            .map(|event| event.call_id)
            .collect();

        let mut out = String::new();

        out.push_str(&format!(
            "BoolBit dynamic profiler call tree for party {}\n",
            inner.party_index
        ));

        for root in roots {
            format_tree_node(&mut out, root, 0, &events_by_call_id, &children_by_parent);
        }

        if !inner.unattributed_bytes.is_zero() {
            out.push_str(&format!(
                "\nunattributed_bytes {}\n",
                format_bytes_compact(inner.unattributed_bytes),
            ));
        }

        out
    }

    pub fn format_summary(&self) -> String {
        let inner = self.lock_inner();

        let mut protocol_aggs: BTreeMap<ProfiledProtocol, ProtocolAgg> = BTreeMap::new();

        let mut direct_bytes_all = ByteCounters::default();
        let mut top_level_duration_us = 0u128;
        let mut top_level_calls = 0u64;

        for event in &inner.events {
            let d_us = duration_us(event);

            if event.parent_call_id.is_none() {
                top_level_calls += 1;
                top_level_duration_us += d_us;
            }

            direct_bytes_all += event.bytes;

            let entry = protocol_aggs.entry(event.protocol).or_default();
            entry.calls += 1;
            entry.inclusive_duration_us += d_us;
            entry.direct_bytes += event.bytes;
        }

        let naive_duration_sum_us: u128 = inner.events.iter().map(duration_us).sum();

        let mut out = String::new();

        out.push_str(&format!(
            "BoolBit dynamic profiler summary for party {}\n",
            inner.party_index
        ));
        out.push_str(
            "================================================================================\n",
        );
        out.push_str(&format!(
            "events                         : {}\n",
            inner.events.len()
        ));
        out.push_str(&format!(
            "top-level parent=None calls    : {}\n",
            top_level_calls
        ));
        out.push_str(&format!(
            "top-level total duration       : {:.3} ms\n",
            us_to_ms(top_level_duration_us)
        ));
        out.push_str(&format!(
            "naive sum(all call durations)  : {:.3} ms\n",
            us_to_ms(naive_duration_sum_us)
        ));

        if naive_duration_sum_us >= top_level_duration_us {
            out.push_str(&format!(
                "naive over-count               : {:.3} ms\n",
                us_to_ms(naive_duration_sum_us - top_level_duration_us)
            ));
        }

        out.push('\n');
        out.push_str("Direct counters across all profiled calls\n");
        out.push_str(
            "--------------------------------------------------------------------------------\n",
        );
        out.push_str(&format_byte_block(direct_bytes_all));

        if !inner.unattributed_bytes.is_zero() {
            out.push('\n');
            out.push_str("Unattributed counters\n");
            out.push_str("--------------------------------------------------------------------------------\n");
            out.push_str(&format_byte_block(inner.unattributed_bytes));
        }

        out.push('\n');
        out.push_str("Per-protocol summary\n");
        out.push_str(
            "--------------------------------------------------------------------------------\n",
        );

        for (protocol, agg) in protocol_aggs {
            out.push_str(&format!(
                "{} calls={} inclusive_total={:.3} ms direct_relay_total={} direct_relay_recv={} direct_relay_sent={} direct_encrypted_total={} direct_logical_total={} p2p_send={} p2p_recv={} ask_rounds={}\n",
                protocol,
                agg.calls,
                us_to_ms(agg.inclusive_duration_us),
                agg.direct_bytes.total_relay_bytes(),
                agg.direct_bytes.relay_bytes_received,
                agg.direct_bytes.relay_bytes_sent,
                agg.direct_bytes.total_encrypted_bytes(),
                agg.direct_bytes.total_logical_payload_bytes(),
                agg.direct_bytes.p2p_send_messages,
                agg.direct_bytes.p2p_recv_messages,
                agg.direct_bytes.ask_rounds,
            ));
        }

        out
    }

    fn flow_signature(&self) -> Vec<FlowEntry> {
        let inner = self.lock_inner();

        inner
            .events
            .iter()
            .map(|event| FlowEntry {
                sequence_no: event.sequence_no,
                call_id: event.call_id,
                parent_call_id: event.parent_call_id,
                depth: event.depth,
                protocol: event.protocol,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default)]
struct ProtocolAgg {
    calls: u64,
    inclusive_duration_us: u128,
    direct_bytes: ByteCounters,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowEntry {
    sequence_no: u64,
    call_id: u64,
    parent_call_id: Option<u64>,
    depth: usize,
    protocol: ProfiledProtocol,
}

pub struct ProfileGuard {
    profiler: Option<ProfilerHandle>,
    call_id: u64,
    closed: bool,
}

impl ProfileGuard {
    fn disabled() -> Self {
        Self {
            profiler: None,
            call_id: 0,
            closed: true,
        }
    }
}

impl Drop for ProfileGuard {
    fn drop(&mut self) {
        if self.closed {
            return;
        }

        if let Some(profiler) = &self.profiler {
            profiler.exit_protocol(self.call_id);
        }

        self.closed = true;
    }
}

pub async fn profile_async<F, T>(profiler: ProfilerHandle, future: F) -> T
where
    F: Future<Output = T>,
{
    ACTIVE_PROFILER.scope(profiler, future).await
}

pub fn enter(protocol: ProfiledProtocol) -> ProfileGuard {
    match ACTIVE_PROFILER.try_with(|profiler| profiler.enter_protocol(protocol)) {
        Ok(guard) => guard,
        Err(_) => ProfileGuard::disabled(),
    }
}

pub fn record_ask_round() {
    let _ = ACTIVE_PROFILER.try_with(|profiler| {
        profiler.record_ask_round_inner();
    });
}

pub fn record_p2p_send(logical_payload_bytes: u64, encrypted_bytes: u64) {
    let _ = ACTIVE_PROFILER.try_with(|profiler| {
        profiler.record_p2p_send_inner(logical_payload_bytes, encrypted_bytes);
    });
}

pub fn record_p2p_recv(logical_payload_bytes: u64, encrypted_bytes: u64) {
    let _ = ACTIVE_PROFILER.try_with(|profiler| {
        profiler.record_p2p_recv_inner(logical_payload_bytes, encrypted_bytes);
    });
}

/// Record a concrete relay upload frame.
///
/// Naming is intentionally aligned with the relay server:
///
/// - client -> relay upload
/// - relay server receives this frame
/// - increments `relay_messages_received` and `relay_bytes_received`
pub fn record_relay_upload(frame_bytes: u64) {
    let _ = ACTIVE_PROFILER.try_with(|profiler| {
        profiler.record_relay_upload_inner(frame_bytes);
    });
}

/// Record a concrete relay delivery frame.
///
/// Naming is intentionally aligned with the relay server:
///
/// - relay -> client delivery
/// - relay server sends this frame
/// - increments `relay_messages_sent` and `relay_bytes_sent`
pub fn record_relay_delivery(frame_bytes: u64) {
    let _ = ACTIVE_PROFILER.try_with(|profiler| {
        profiler.record_relay_delivery_inner(frame_bytes);
    });
}

pub fn assert_same_protocol_flow(profilers: &[ProfilerHandle]) -> Result<(), String> {
    if profilers.is_empty() {
        return Ok(());
    }

    let reference_party = profilers[0].party_index();
    let reference_flow = profilers[0].flow_signature();

    for profiler in profilers.iter().skip(1) {
        let party = profiler.party_index();
        let flow = profiler.flow_signature();

        if flow.len() != reference_flow.len() {
            return Err(format!(
                "protocol flow length mismatch: party {} has {} events, party {} has {} events",
                reference_party,
                reference_flow.len(),
                party,
                flow.len(),
            ));
        }

        for (idx, (expected, actual)) in reference_flow.iter().zip(flow.iter()).enumerate() {
            if expected != actual {
                return Err(format!(
                    "protocol flow mismatch at event index {}:\n  party {}: {:?}\n  party {}: {:?}",
                    idx, reference_party, expected, party, actual
                ));
            }
        }
    }

    Ok(())
}

fn duration_us(event: &ProfileEvent) -> u128 {
    let ended_at = event.ended_at.unwrap_or_else(Instant::now);
    ended_at.duration_since(event.started_at).as_micros()
}

fn us_to_ms(us: u128) -> f64 {
    us as f64 / 1000.0
}

fn format_bytes_compact(bytes: ByteCounters) -> String {
    format!(
        "ask_rounds={} p2p_send={} p2p_recv={} logical_send={} logical_recv={} logical_total={} encrypted_send={} encrypted_recv={} encrypted_total={} relay_recv_msgs={} relay_sent_msgs={} relay_total_msgs={} relay_recv_bytes={} relay_sent_bytes={} relay_total_bytes={}",
        bytes.ask_rounds,
        bytes.p2p_send_messages,
        bytes.p2p_recv_messages,
        bytes.logical_payload_bytes_sent,
        bytes.logical_payload_bytes_recv,
        bytes.total_logical_payload_bytes(),
        bytes.encrypted_bytes_sent,
        bytes.encrypted_bytes_recv,
        bytes.total_encrypted_bytes(),
        bytes.relay_messages_received,
        bytes.relay_messages_sent,
        bytes.total_relay_messages(),
        bytes.relay_bytes_received,
        bytes.relay_bytes_sent,
        bytes.total_relay_bytes(),
    )
}

fn format_byte_block(bytes: ByteCounters) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "ask_rounds                    : {}\n",
        bytes.ask_rounds
    ));

    out.push_str(&format!(
        "p2p_send_messages             : {}\n",
        bytes.p2p_send_messages
    ));
    out.push_str(&format!(
        "p2p_recv_messages             : {}\n",
        bytes.p2p_recv_messages
    ));
    out.push_str(&format!(
        "p2p_total_messages            : {}\n",
        bytes.total_p2p_messages()
    ));

    out.push_str(&format!(
        "logical_payload_bytes_sent    : {}\n",
        bytes.logical_payload_bytes_sent
    ));
    out.push_str(&format!(
        "logical_payload_bytes_recv    : {}\n",
        bytes.logical_payload_bytes_recv
    ));
    out.push_str(&format!(
        "logical_payload_bytes_total   : {}\n",
        bytes.total_logical_payload_bytes()
    ));

    out.push_str(&format!(
        "encrypted_bytes_sent          : {}\n",
        bytes.encrypted_bytes_sent
    ));
    out.push_str(&format!(
        "encrypted_bytes_recv          : {}\n",
        bytes.encrypted_bytes_recv
    ));
    out.push_str(&format!(
        "encrypted_bytes_total         : {}\n",
        bytes.total_encrypted_bytes()
    ));

    out.push_str(&format!(
        "relay_messages_received       : {}\n",
        bytes.relay_messages_received
    ));
    out.push_str(&format!(
        "relay_messages_sent           : {}\n",
        bytes.relay_messages_sent
    ));
    out.push_str(&format!(
        "relay_messages_total          : {}\n",
        bytes.total_relay_messages()
    ));
    out.push_str(&format!(
        "relay_bytes_received          : {}\n",
        bytes.relay_bytes_received
    ));
    out.push_str(&format!(
        "relay_bytes_sent              : {}\n",
        bytes.relay_bytes_sent
    ));
    out.push_str(&format!(
        "relay_bytes_total             : {}\n",
        bytes.total_relay_bytes()
    ));

    out
}

fn subtree_bytes(
    call_id: u64,
    events_by_call_id: &BTreeMap<u64, &ProfileEvent>,
    children_by_parent: &BTreeMap<u64, Vec<u64>>,
) -> ByteCounters {
    let Some(event) = events_by_call_id.get(&call_id).copied() else {
        return ByteCounters::default();
    };

    let mut total = event.bytes;

    if let Some(children) = children_by_parent.get(&call_id) {
        for child in children {
            total += subtree_bytes(*child, events_by_call_id, children_by_parent);
        }
    }

    total
}

fn format_tree_node(
    out: &mut String,
    call_id: u64,
    indent: usize,
    events_by_call_id: &BTreeMap<u64, &ProfileEvent>,
    children_by_parent: &BTreeMap<u64, Vec<u64>>,
) {
    let Some(event) = events_by_call_id.get(&call_id).copied() else {
        return;
    };

    let subtree = subtree_bytes(call_id, events_by_call_id, children_by_parent);
    let pad = "  ".repeat(indent);

    out.push_str(&format!(
        "{}- {} call_id={} parent={:?} depth={} duration={} us\n",
        pad,
        event.protocol,
        event.call_id,
        event.parent_call_id,
        event.depth,
        duration_us(event),
    ));

    out.push_str(&format!(
        "{}  direct_bytes  {}\n",
        pad,
        format_bytes_compact(event.bytes)
    ));

    out.push_str(&format!(
        "{}  subtree_bytes {}\n",
        pad,
        format_bytes_compact(subtree)
    ));

    if let Some(children) = children_by_parent.get(&call_id) {
        for child in children {
            format_tree_node(
                out,
                *child,
                indent + 1,
                events_by_call_id,
                children_by_parent,
            );
        }
    }
}
