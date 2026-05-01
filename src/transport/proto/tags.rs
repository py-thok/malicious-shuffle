#![allow(dead_code)]

use std::{
    collections::HashMap,
    ops::{Deref, DerefMut},
};

use crate::transport::setup::{ABORT_MESSAGE_TAG, ProtocolParticipant};
use mpc_mate::coord::*;
use mpc_mate::message::{MessageTag, MsgId};

/// Relay Errors
pub enum Error {
    Abort(u8),
    Recv,
    Send,
}

/// Central relay mode:
/// - `FilteredMsgRelay::expect_message` must emit ASK frames.
///
/// Direct-WS mode:
/// - there is no central mailbox.
/// - do NOT emit ASK frames.
/// - still register expected MsgIds locally.
#[inline]
fn should_emit_ask_frames_to_underlying_relay() -> bool {
    !crate::transport::direct_ws::direct_ws_payload_routing_enabled()
}

/// Custom message relay.
///
/// Important Direct-WS behavior:
/// Direct peer-to-peer frames can arrive before the local protocol has called
/// `ask_messages(...)` / `expect_message(...)` for that MsgId.
///
/// In central relay mode this cannot normally happen because the relay mailbox
/// only delivers messages after ASK. In Direct-WS there is no mailbox, so this
/// wrapper must buffer early frames instead of dropping them.
pub struct FilteredMsgRelay<R> {
    relay: R,

    /// Messages that were already matched to an expected MsgId, but belong to
    /// a tag that is not currently being received.
    in_buf: Vec<(Vec<u8>, usize, MessageTag)>,

    /// Direct-WS early-arrival buffer.
    ///
    /// These frames have a valid MsgId header, but when they arrived the MsgId
    /// was not yet present in `expected`.
    early_buf: Vec<Vec<u8>>,

    /// Expected message IDs.
    expected: HashMap<MsgId, (usize, MessageTag)>,
}

impl<R: Relay> FilteredMsgRelay<R> {
    /// Construct a FilteredMsgRelay by wrapping up a Relay object.
    pub fn new(relay: R) -> Self {
        Self {
            relay,
            in_buf: vec![],
            early_buf: vec![],
            expected: HashMap::new(),
        }
    }

    fn frame_matches_id(frame: &[u8], wanted: &MsgId) -> bool {
        match <&MsgId>::try_from(frame) {
            Ok(id) => id == wanted,
            Err(_) => false,
        }
    }

    fn pop_buffered_for_tag(&mut self, tag: MessageTag) -> Option<(Vec<u8>, usize, bool)> {
        // Abort should be returned regardless of the currently requested tag.
        let idx = self.in_buf.iter().position(|(_, _, buffered_tag)| {
            *buffered_tag == ABORT_MESSAGE_TAG || *buffered_tag == tag
        })?;

        let (msg, party_id, buffered_tag) = self.in_buf.swap_remove(idx);
        let is_abort = buffered_tag == ABORT_MESSAGE_TAG;

        Some((msg, party_id, is_abort))
    }

    /// Mark message with ID as expected and associate pair `(party_id, tag)`
    /// with it.
    ///
    /// Central relay:
    /// - sends ASK to the relay server.
    ///
    /// Direct-WS:
    /// - does not send ASK.
    /// - checks whether this frame already arrived early.
    pub async fn expect_message(
        &mut self,
        id: MsgId,
        tag: MessageTag,
        party_id: usize,
        ttl: u32,
    ) -> Result<(), MessageSendError> {
        if should_emit_ask_frames_to_underlying_relay() {
            self.relay.ask(&id, ttl).await?;
        } else {
            let _ = ttl;
        }

        // If this Direct-WS frame arrived before it was expected, move it from
        // early_buf into in_buf. Do NOT insert into expected, because the frame
        // is already locally available.
        if let Some(idx) = self
            .early_buf
            .iter()
            .position(|msg| Self::frame_matches_id(msg, &id))
        {
            let msg = self.early_buf.swap_remove(idx);
            self.in_buf.push((msg, party_id, tag));
        } else {
            self.expected.insert(id, (party_id, tag));
        }

        Ok(())
    }

    fn put_back(&mut self, msg: &[u8], tag: MessageTag, party_id: usize) {
        self.expected
            .insert(msg.try_into().unwrap(), (party_id, tag));
    }

    /// Receive an expected message with given tag, and return the associated
    /// party id.
    pub async fn recv(&mut self, tag: MessageTag) -> Result<(Vec<u8>, usize, bool), Error> {
        self.relay.flush().await.map_err(|_| Error::Recv)?;

        if let Some(buffered) = self.pop_buffered_for_tag(tag) {
            return Ok(buffered);
        }

        loop {
            let msg = self.relay.next().await.ok_or(Error::Recv)?;

            let Ok(id) = <&MsgId>::try_from(msg.as_slice()) else {
                // Unknown malformed frame. Ignore.
                continue;
            };

            if let Some(&(party_id, expected_tag)) = self.expected.get(id) {
                self.expected.remove(id);

                if expected_tag == ABORT_MESSAGE_TAG {
                    return Ok((msg, party_id, true));
                }

                if expected_tag == tag {
                    return Ok((msg, party_id, false));
                }

                // Expected message, but not for the tag currently being waited on.
                self.in_buf.push((msg, party_id, expected_tag));

                if let Some(buffered) = self.pop_buffered_for_tag(tag) {
                    return Ok(buffered);
                }
            } else {
                // Critical Direct-WS fix:
                // Do not drop valid MsgId frames that arrive before
                // expect_message/ask_messages has registered them.
                self.early_buf.push(msg);
            }
        }
    }

    /// Add expected messages.
    ///
    /// Central relay mode:
    /// - emits ASK frames.
    ///
    /// Direct-WS mode:
    /// - only registers MsgIds locally.
    pub async fn ask_messages<P: ProtocolParticipant>(
        &mut self,
        setup: &P,
        tag: MessageTag,
        p2p: bool,
    ) -> Result<(), MessageSendError> {
        let me = p2p.then_some(setup.participant_index());

        for p in setup.all_other_parties() {
            let msg_id = setup.msg_id_from(p, me, tag);

            self.expect_message(msg_id, tag, p, setup.message_ttl().as_secs() as _)
                .await?;
        }

        Ok(())
    }
}

impl<R> Deref for FilteredMsgRelay<R> {
    type Target = R;

    fn deref(&self) -> &Self::Target {
        &self.relay
    }
}

impl<R> DerefMut for FilteredMsgRelay<R> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.relay
    }
}

/// Structure to receive a round of messages.
pub struct Round<'a, R> {
    tag: MessageTag,
    count: usize,
    pub(crate) relay: &'a mut FilteredMsgRelay<R>,
}

impl<'a, R: Relay> Round<'a, R> {
    /// Create a new round with a given number of messages to receive.
    pub fn new(count: usize, tag: MessageTag, relay: &'a mut FilteredMsgRelay<R>) -> Self {
        Self { count, tag, relay }
    }

    /// Receive next message in the round.
    ///
    /// On success returns Ok(Some(message, party_index, is_abort_flag)).
    /// At the end of the round it returns Ok(None).
    pub async fn recv(&mut self) -> Result<Option<(Vec<u8>, usize, bool)>, Error> {
        Ok(if self.count > 0 {
            let msg = self.relay.recv(self.tag).await;

            #[cfg(feature = "tracing")]
            if msg.is_err() {
                for (id, (p, t)) in &self.relay.expected {
                    if t == &self.tag {
                        tracing::debug!("waiting for {:X} {} {:?}", id, p, t);
                    }
                }
            }

            self.count -= 1;
            Some(msg?)
        } else {
            None
        })
    }

    /// It is possible to receive an invalid message with a correct ID.
    /// In this case, put the message id back into relay.expected and increment
    /// the number of messages still awaited in the round.
    pub fn put_back(&mut self, msg: &[u8], tag: MessageTag, party_id: usize) {
        self.relay.put_back(msg, tag, party_id);
        self.count += 1;
    }
}
