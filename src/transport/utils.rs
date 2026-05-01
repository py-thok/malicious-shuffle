use crate::transport::pairs::Pairs;
use crate::transport::proto::{
    EncryptedMessage, FilteredMsgRelay, Round, SignedMessage, Wrap, check_abort,
};
use crate::transport::setup::common::MPCEncryption;
use crate::transport::setup::{ABORT_MESSAGE_TAG, ProtocolParticipant};
use crate::transport::types::ProtocolError;

use aead::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use mpc_mate::coord::{Relay, SinkExt};
use mpc_mate::message::MessageTag;
use zeroize::Zeroizing;

/// Seed for our RNG.
pub type Seed = <ChaCha20Rng as SeedableRng>::Seed;

/// Counter for tag offset.
#[derive(Default)]
pub struct TagOffsetCounter(u32);

impl TagOffsetCounter {
    /// New counter initialized by 0.
    pub fn new() -> Self {
        Self(0)
    }

    /// Increment counter and return next value.
    pub fn next_value(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }
}

/// Direct-WS compatibility wrapper.
///
/// Relay-server mode:
/// - `maybe_wrap_direct_ws_payload(...)` must return the original buffer.
///
/// Direct-WS mode:
/// - it wraps the payload with the destination party id so `DirectWsRelay` can
///   route the frame to exactly one peer instead of broadcasting it.
///
/// This wrapper is intentionally used only for encrypted unicast messages.
/// Broadcast messages like `broadcast_2` must stay unwrapped.
#[inline]
fn maybe_wrap_unicast_for_direct_ws(to_party: usize, buffer: Vec<u8>) -> Vec<u8> {
    crate::transport::direct_ws::maybe_wrap_direct_ws_payload(to_party, buffer)
}

/// broadcast_2
pub async fn broadcast_2<P, R, T1, T2>(
    setup: &P,
    relay: &mut FilteredMsgRelay<R>,
    tag: MessageTag,
    msg: (T1, T2),
) -> Result<(Vec<T1>, Vec<T2>), ProtocolError>
where
    P: ProtocolParticipant,
    R: Relay,
    T1: Wrap,
    T2: Wrap,
{
    #[cfg(feature = "tracing")]
    tracing::debug!("enter broadcast {:?}", tag);

    let my_party_id = setup.participant_index() as u8;
    let sizes = [msg.0.external_size(), msg.1.external_size()];
    let trailer: usize = sizes.iter().sum();

    let buffer = {
        // Do not hold SignedMessage across an await point to avoid
        // forcing ProtocolParticipant::MessageSignature to be Send
        // in case the future returned by run() has to be Send.
        let mut buffer = SignedMessage::<(), _>::new(
            &setup.msg_id(None, tag),
            setup.message_ttl().as_secs() as _,
            0,
            trailer,
        );

        let (_, mut out) = buffer.payload();

        out = msg.0.encode(out);
        msg.1.encode(out);

        buffer.sign(setup.signer())
    };

    // Keep broadcast unwrapped.
    relay.send(buffer).await?;

    let mut p0 = Pairs::new_with_item(my_party_id, msg.0);
    let mut p1 = Pairs::new_with_item(my_party_id, msg.1);

    let mut round = Round::new(setup.total_participants() - 1, tag, relay);

    while let Some((msg, party_id, is_abort)) = round.recv().await? {
        if is_abort {
            check_abort(setup, &msg, party_id, ProtocolError::AbortProtocol)?;
            round.put_back(&msg, ABORT_MESSAGE_TAG, party_id);
            continue;
        }

        let buf = match SignedMessage::<(), _>::verify_with_trailer(
            &msg,
            trailer,
            setup.verifier(party_id),
        ) {
            Some((_, msg)) => msg,
            None => {
                // We got message with the right ID but with a broken signature.
                round.put_back(&msg, tag, party_id);
                continue;
            }
        };

        let (buf, v1) = T1::decode(buf, sizes[0]).ok_or(ProtocolError::InvalidMessage)?;
        let (_buf, v2) = T2::decode(buf, sizes[1]).ok_or(ProtocolError::InvalidMessage)?;

        p0.push(party_id as _, v1);
        p1.push(party_id as _, v2);
    }

    #[cfg(feature = "tracing")]
    tracing::debug!("leave broadcast {:?}", tag);

    Ok((p0.into(), p1.into()))
}

/// Party sends a message to next party and receives a message from previous party.
pub async fn p2p_send_to_next_receive_from_prev<P, R, T>(
    setup: &P,
    mpc_encryption: &mut MPCEncryption,
    tag: MessageTag,
    msg: T,
    relay: &mut FilteredMsgRelay<R>,
) -> Result<T, ProtocolError>
where
    P: ProtocolParticipant,
    R: Relay,
    T: Wrap,
{
    let next_party_id = setup.next_party_index();
    let prev_party_id = setup.prev_party_index();

    let message_size = msg.external_size();
    let logical_payload_bytes = message_size as u64;
    let trailer: usize = message_size;

    let buffer = {
        let mut buffer = EncryptedMessage::<()>::new(
            &setup.msg_id(Some(next_party_id), tag),
            setup.message_ttl().as_secs() as _,
            0,
            trailer,
        );

        let (_, out) = buffer.payload();
        msg.encode(out);

        buffer
            .encrypt(
                &mpc_encryption.dec_key,
                &mpc_encryption.enc_pub_keys[next_party_id],
                mpc_encryption.nonce_counter.next_nonce(),
            )
            .ok_or(ProtocolError::SendMessage)?
    };

    let buffer = maybe_wrap_unicast_for_direct_ws(next_party_id, buffer);
    let transport_send_bytes = buffer.len() as u64;

    relay.send(buffer).await?;
    crate::profiler::record_p2p_send(logical_payload_bytes, transport_send_bytes);

    let mut round = Round::new(1, tag, relay);

    while let Some((msg, party_id, is_abort)) = round.recv().await? {
        if is_abort {
            check_abort(setup, &msg, party_id, ProtocolError::AbortProtocol)?;
            round.put_back(&msg, ABORT_MESSAGE_TAG, party_id);
            continue;
        }

        if party_id != prev_party_id {
            round.put_back(&msg, tag, party_id);
            continue;
        }

        let encrypted_recv_bytes = msg.len() as u64;
        let mut msg = Zeroizing::new(msg);

        let (_, trailer_payload) = match EncryptedMessage::<()>::decrypt(
            &mut msg,
            trailer,
            &mpc_encryption.dec_key,
            &mpc_encryption.enc_pub_keys[party_id],
        ) {
            Some(refs) => refs,
            _ => {
                round.put_back(&msg, tag, party_id);
                continue;
            }
        };

        let (_buf, v1) =
            T::decode(trailer_payload, message_size).ok_or(ProtocolError::InvalidMessage)?;

        crate::profiler::record_p2p_recv(logical_payload_bytes, encrypted_recv_bytes);

        return Ok(v1);
    }

    Err(ProtocolError::InvalidMessage)
}

/// Party sends a message to next party and receives a message from next party.
pub async fn p2p_send_to_next_receive_from_next<P, R, T>(
    setup: &P,
    mpc_encryption: &mut MPCEncryption,
    tag: MessageTag,
    msg: T,
    relay: &mut FilteredMsgRelay<R>,
) -> Result<T, ProtocolError>
where
    P: ProtocolParticipant,
    R: Relay,
    T: Wrap,
{
    let next_party_id = setup.next_party_index();

    let message_size = msg.external_size();
    let logical_payload_bytes = message_size as u64;
    let trailer: usize = message_size;

    let buffer = {
        let mut buffer = EncryptedMessage::<()>::new(
            &setup.msg_id(Some(next_party_id), tag),
            setup.message_ttl().as_secs() as _,
            0,
            trailer,
        );

        let (_, out) = buffer.payload();
        msg.encode(out);

        buffer
            .encrypt(
                &mpc_encryption.dec_key,
                &mpc_encryption.enc_pub_keys[next_party_id],
                mpc_encryption.nonce_counter.next_nonce(),
            )
            .ok_or(ProtocolError::SendMessage)?
    };

    let buffer = maybe_wrap_unicast_for_direct_ws(next_party_id, buffer);
    let transport_send_bytes = buffer.len() as u64;

    relay.send(buffer).await?;
    crate::profiler::record_p2p_send(logical_payload_bytes, transport_send_bytes);

    let mut round = Round::new(1, tag, relay);

    while let Some((msg, party_id, is_abort)) = round.recv().await? {
        if is_abort {
            check_abort(setup, &msg, party_id, ProtocolError::AbortProtocol)?;
            round.put_back(&msg, ABORT_MESSAGE_TAG, party_id);
            continue;
        }

        if party_id != next_party_id {
            round.put_back(&msg, tag, party_id);
            continue;
        }

        let encrypted_recv_bytes = msg.len() as u64;
        let mut msg = Zeroizing::new(msg);

        let (_, trailer_payload) = match EncryptedMessage::<()>::decrypt(
            &mut msg,
            trailer,
            &mpc_encryption.dec_key,
            &mpc_encryption.enc_pub_keys[party_id],
        ) {
            Some(refs) => refs,
            _ => {
                round.put_back(&msg, tag, party_id);
                continue;
            }
        };

        let (_buf, v1) =
            T::decode(trailer_payload, message_size).ok_or(ProtocolError::InvalidMessage)?;

        crate::profiler::record_p2p_recv(logical_payload_bytes, encrypted_recv_bytes);

        return Ok(v1);
    }

    Err(ProtocolError::InvalidMessage)
}

/// Party sends message 1 to next party and receives a message from previous party,
/// then sends message 2 to previous party and receives a message from next party.
/// Outputs `(msg_from_prev, msg_from_next)`.
pub async fn p2p_send_and_receive<P, R, T>(
    setup: &P,
    mpc_encryption: &mut MPCEncryption,
    tag1: MessageTag,
    tag2: MessageTag,
    msg1: T,
    msg2: T,
    relay: &mut FilteredMsgRelay<R>,
) -> Result<(T, T), ProtocolError>
where
    P: ProtocolParticipant,
    R: Relay,
    T: Wrap,
{
    let next_party_id = setup.next_party_index();
    let prev_party_id = setup.prev_party_index();

    let message_size1 = msg1.external_size();
    let message_size2 = msg2.external_size();

    let logical_payload_bytes1 = message_size1 as u64;
    let logical_payload_bytes2 = message_size2 as u64;

    let trailer1: usize = message_size1;
    let trailer2: usize = message_size2;

    let buffer1 = {
        let mut buffer = EncryptedMessage::<()>::new(
            &setup.msg_id(Some(next_party_id), tag1),
            setup.message_ttl().as_secs() as _,
            0,
            trailer1,
        );

        let (_, out) = buffer.payload();
        msg1.encode(out);

        buffer
            .encrypt(
                &mpc_encryption.dec_key,
                &mpc_encryption.enc_pub_keys[next_party_id],
                mpc_encryption.nonce_counter.next_nonce(),
            )
            .ok_or(ProtocolError::SendMessage)?
    };

    let buffer2 = {
        let mut buffer = EncryptedMessage::<()>::new(
            &setup.msg_id(Some(prev_party_id), tag2),
            setup.message_ttl().as_secs() as _,
            0,
            trailer2,
        );

        let (_, out) = buffer.payload();
        msg2.encode(out);

        buffer
            .encrypt(
                &mpc_encryption.dec_key,
                &mpc_encryption.enc_pub_keys[prev_party_id],
                mpc_encryption.nonce_counter.next_nonce(),
            )
            .ok_or(ProtocolError::SendMessage)?
    };

    let buffer1 = maybe_wrap_unicast_for_direct_ws(next_party_id, buffer1);
    let buffer2 = maybe_wrap_unicast_for_direct_ws(prev_party_id, buffer2);

    let transport_send_bytes1 = buffer1.len() as u64;
    let transport_send_bytes2 = buffer2.len() as u64;

    relay.send(buffer1).await?;
    crate::profiler::record_p2p_send(logical_payload_bytes1, transport_send_bytes1);

    relay.send(buffer2).await?;
    crate::profiler::record_p2p_send(logical_payload_bytes2, transport_send_bytes2);

    let mut msg_from_prev: Option<T> = None;

    let mut round = Round::new(1, tag1, relay);
    while let Some((msg, party_id, is_abort)) = round.recv().await? {
        if is_abort {
            check_abort(setup, &msg, party_id, ProtocolError::AbortProtocol)?;
            round.put_back(&msg, ABORT_MESSAGE_TAG, party_id);
            continue;
        }

        if party_id != prev_party_id {
            round.put_back(&msg, tag1, party_id);
            continue;
        }

        let encrypted_recv_bytes = msg.len() as u64;
        let mut msg = Zeroizing::new(msg);

        let (_, trailer_payload) = match EncryptedMessage::<()>::decrypt(
            &mut msg,
            trailer1,
            &mpc_encryption.dec_key,
            &mpc_encryption.enc_pub_keys[party_id],
        ) {
            Some(refs) => refs,
            _ => {
                round.put_back(&msg, tag1, party_id);
                continue;
            }
        };

        let (_buf, v1) =
            T::decode(trailer_payload, message_size1).ok_or(ProtocolError::InvalidMessage)?;

        crate::profiler::record_p2p_recv(logical_payload_bytes1, encrypted_recv_bytes);

        msg_from_prev = Some(v1);
        break;
    }

    let mut msg_from_next: Option<T> = None;

    let mut round = Round::new(1, tag2, relay);
    while let Some((msg, party_id, is_abort)) = round.recv().await? {
        if is_abort {
            check_abort(setup, &msg, party_id, ProtocolError::AbortProtocol)?;
            round.put_back(&msg, ABORT_MESSAGE_TAG, party_id);
            continue;
        }

        if party_id != next_party_id {
            round.put_back(&msg, tag2, party_id);
            continue;
        }

        let encrypted_recv_bytes = msg.len() as u64;
        let mut msg = Zeroizing::new(msg);

        let (_, trailer_payload) = match EncryptedMessage::<()>::decrypt(
            &mut msg,
            trailer2,
            &mpc_encryption.dec_key,
            &mpc_encryption.enc_pub_keys[party_id],
        ) {
            Some(refs) => refs,
            _ => {
                round.put_back(&msg, tag2, party_id);
                continue;
            }
        };

        let (_buf, v1) =
            T::decode(trailer_payload, message_size2).ok_or(ProtocolError::InvalidMessage)?;

        crate::profiler::record_p2p_recv(logical_payload_bytes2, encrypted_recv_bytes);

        msg_from_next = Some(v1);
        break;
    }

    match (msg_from_prev, msg_from_next) {
        (Some(from_prev), Some(from_next)) => Ok((from_prev, from_next)),
        _ => Err(ProtocolError::InvalidMessage),
    }
}

/// Party sends a message to previous party and receives a message from next party.
pub async fn p2p_send_to_prev_receive_from_next<P, R, T>(
    setup: &P,
    mpc_encryption: &mut MPCEncryption,
    tag: MessageTag,
    msg: T,
    relay: &mut FilteredMsgRelay<R>,
) -> Result<T, ProtocolError>
where
    P: ProtocolParticipant,
    R: Relay,
    T: Wrap,
{
    let next_party_id = setup.next_party_index();
    let prev_party_id = setup.prev_party_index();

    let message_size = msg.external_size();
    let logical_payload_bytes = message_size as u64;
    let trailer: usize = message_size;

    let buffer = {
        let mut buffer = EncryptedMessage::<()>::new(
            &setup.msg_id(Some(prev_party_id), tag),
            setup.message_ttl().as_secs() as _,
            0,
            trailer,
        );

        let (_, out) = buffer.payload();
        msg.encode(out);

        buffer
            .encrypt(
                &mpc_encryption.dec_key,
                &mpc_encryption.enc_pub_keys[prev_party_id],
                mpc_encryption.nonce_counter.next_nonce(),
            )
            .ok_or(ProtocolError::SendMessage)?
    };

    let buffer = maybe_wrap_unicast_for_direct_ws(prev_party_id, buffer);
    let transport_send_bytes = buffer.len() as u64;

    relay.send(buffer).await?;
    crate::profiler::record_p2p_send(logical_payload_bytes, transport_send_bytes);

    let mut round = Round::new(1, tag, relay);

    while let Some((msg, party_id, is_abort)) = round.recv().await? {
        if is_abort {
            check_abort(setup, &msg, party_id, ProtocolError::AbortProtocol)?;
            round.put_back(&msg, ABORT_MESSAGE_TAG, party_id);
            continue;
        }

        if party_id != next_party_id {
            round.put_back(&msg, tag, party_id);
            continue;
        }

        let encrypted_recv_bytes = msg.len() as u64;
        let mut msg = Zeroizing::new(msg);

        let (_, trailer_payload) = match EncryptedMessage::<()>::decrypt(
            &mut msg,
            trailer,
            &mpc_encryption.dec_key,
            &mpc_encryption.enc_pub_keys[party_id],
        ) {
            Some(refs) => refs,
            _ => {
                round.put_back(&msg, tag, party_id);
                continue;
            }
        };

        let (_buf, v1) =
            T::decode(trailer_payload, message_size).ok_or(ProtocolError::InvalidMessage)?;

        crate::profiler::record_p2p_recv(logical_payload_bytes, encrypted_recv_bytes);

        return Ok(v1);
    }

    Err(ProtocolError::InvalidMessage)
}

/// Party sends a message to previous party and receives a message from previous party.
pub async fn p2p_send_to_prev_receive_from_prev<P, R, T>(
    setup: &P,
    mpc_encryption: &mut MPCEncryption,
    tag: MessageTag,
    msg: T,
    relay: &mut FilteredMsgRelay<R>,
) -> Result<T, ProtocolError>
where
    P: ProtocolParticipant,
    R: Relay,
    T: Wrap,
{
    let prev_party_id = setup.prev_party_index();

    let message_size = msg.external_size();
    let logical_payload_bytes = message_size as u64;
    let trailer: usize = message_size;

    let buffer = {
        let mut buffer = EncryptedMessage::<()>::new(
            &setup.msg_id(Some(prev_party_id), tag),
            setup.message_ttl().as_secs() as _,
            0,
            trailer,
        );

        let (_, out) = buffer.payload();
        msg.encode(out);

        buffer
            .encrypt(
                &mpc_encryption.dec_key,
                &mpc_encryption.enc_pub_keys[prev_party_id],
                mpc_encryption.nonce_counter.next_nonce(),
            )
            .ok_or(ProtocolError::SendMessage)?
    };

    let buffer = maybe_wrap_unicast_for_direct_ws(prev_party_id, buffer);
    let transport_send_bytes = buffer.len() as u64;

    relay.send(buffer).await?;
    crate::profiler::record_p2p_send(logical_payload_bytes, transport_send_bytes);

    let mut round = Round::new(1, tag, relay);

    while let Some((msg, party_id, is_abort)) = round.recv().await? {
        if is_abort {
            check_abort(setup, &msg, party_id, ProtocolError::AbortProtocol)?;
            round.put_back(&msg, ABORT_MESSAGE_TAG, party_id);
            continue;
        }

        if party_id != prev_party_id {
            round.put_back(&msg, tag, party_id);
            continue;
        }

        let encrypted_recv_bytes = msg.len() as u64;
        let mut msg = Zeroizing::new(msg);

        let (_, trailer_payload) = match EncryptedMessage::<()>::decrypt(
            &mut msg,
            trailer,
            &mpc_encryption.dec_key,
            &mpc_encryption.enc_pub_keys[party_id],
        ) {
            Some(refs) => refs,
            _ => {
                round.put_back(&msg, tag, party_id);
                continue;
            }
        };

        let (_buf, v1) =
            T::decode(trailer_payload, message_size).ok_or(ProtocolError::InvalidMessage)?;

        crate::profiler::record_p2p_recv(logical_payload_bytes, encrypted_recv_bytes);

        return Ok(v1);
    }

    Err(ProtocolError::InvalidMessage)
}

/// Party sends a message to another party.
pub async fn send_to_party<P, R, T>(
    setup: &P,
    mpc_encryption: &mut MPCEncryption,
    tag: MessageTag,
    msg: T,
    to_party: usize,
    relay: &mut FilteredMsgRelay<R>,
) -> Result<(), ProtocolError>
where
    P: ProtocolParticipant,
    R: Relay,
    T: Wrap,
{
    let message_size = msg.external_size();
    let logical_payload_bytes = message_size as u64;
    let trailer: usize = message_size;

    let buffer = {
        let mut buffer = EncryptedMessage::<()>::new(
            &setup.msg_id(Some(to_party), tag),
            setup.message_ttl().as_secs() as _,
            0,
            trailer,
        );

        let (_, out) = buffer.payload();
        msg.encode(out);

        buffer
            .encrypt(
                &mpc_encryption.dec_key,
                &mpc_encryption.enc_pub_keys[to_party],
                mpc_encryption.nonce_counter.next_nonce(),
            )
            .ok_or(ProtocolError::SendMessage)?
    };

    let buffer = maybe_wrap_unicast_for_direct_ws(to_party, buffer);
    let transport_send_bytes = buffer.len() as u64;

    relay.send(buffer).await?;
    crate::profiler::record_p2p_send(logical_payload_bytes, transport_send_bytes);

    Ok(())
}

/// Party receives messages from selected other parties.
pub async fn receive_from_parties<P, R, T>(
    setup: &P,
    mpc_encryption: &mut MPCEncryption,
    tag: MessageTag,
    message_size: usize,
    from_parties: Vec<usize>,
    relay: &mut FilteredMsgRelay<R>,
) -> Result<Vec<T>, ProtocolError>
where
    P: ProtocolParticipant,
    R: Relay,
    T: Wrap,
{
    let logical_payload_bytes = message_size as u64;
    let trailer: usize = message_size;

    let mut p0 = Pairs::new();

    let mut round = Round::new(from_parties.len(), tag, relay);

    while let Some((msg, party_id, is_abort)) = round.recv().await? {
        if is_abort {
            check_abort(setup, &msg, party_id, ProtocolError::AbortProtocol)?;
            round.put_back(&msg, ABORT_MESSAGE_TAG, party_id);
            continue;
        }

        if !from_parties.contains(&party_id) {
            round.put_back(&msg, tag, party_id);
            continue;
        }

        let encrypted_recv_bytes = msg.len() as u64;
        let mut msg = Zeroizing::new(msg);

        let (_, trailer_payload) = match EncryptedMessage::<()>::decrypt(
            &mut msg,
            trailer,
            &mpc_encryption.dec_key,
            &mpc_encryption.enc_pub_keys[party_id],
        ) {
            Some(refs) => refs,
            _ => {
                round.put_back(&msg, tag, party_id);
                continue;
            }
        };

        let (_buf, v1) =
            T::decode(trailer_payload, message_size).ok_or(ProtocolError::InvalidMessage)?;

        crate::profiler::record_p2p_recv(logical_payload_bytes, encrypted_recv_bytes);

        p0.push(party_id, v1);
    }

    Ok(p0.into())
}
