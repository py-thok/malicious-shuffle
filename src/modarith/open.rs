use crate::field::{GFp, gfp_to_be_bytes};
use crypto_bigint::U256;
use mpc_mate::{coord::Relay, message::MessageTag};

use crate::{
    constants::OPEN_TO_MSG,
    profiler::{self, ProfiledProtocol},
    transport::{
        proto::FilteredMsgRelay,
        setup::{CommonSetupMessage, common::MPCEncryption},
        types::ProtocolError,
        utils::{
            TagOffsetCounter, p2p_send_to_next_receive_from_prev,
            p2p_send_to_prev_receive_from_next,
        },
    },
};

use super::types::ModArithmeticShare;

pub async fn run_output_modarith<T, R>(
    setup: &T,
    mpc_encryption: &mut MPCEncryption,
    tag_offset_counter: &mut TagOffsetCounter,
    relay: &mut FilteredMsgRelay<R>,
    x: &[ModArithmeticShare],
) -> Result<U256, ProtocolError>
where
    T: CommonSetupMessage,
    R: Relay,
{
    let _profile = profiler::enter(ProfiledProtocol::RunOutputModarith);

    let tag1 = MessageTag::tag1(OPEN_TO_MSG, tag_offset_counter.next_value());
    relay.ask_messages(setup, tag1, true).await?;

    profiler::record_ask_round();

    let to_send_next = x.iter().map(|v| v.value2).collect::<Vec<GFp>>();
    let share_from_prev =
        p2p_send_to_next_receive_from_prev(setup, mpc_encryption, tag1, to_send_next, relay)
            .await?;

    let tag2 = MessageTag::tag1(OPEN_TO_MSG, tag_offset_counter.next_value());
    relay.ask_messages(setup, tag2, true).await?;

    profiler::record_ask_round();

    let to_send_prev = x.iter().map(|v| v.value1).collect::<Vec<GFp>>();
    let share_from_next =
        p2p_send_to_prev_receive_from_next(setup, mpc_encryption, tag2, to_send_prev, relay)
            .await?;

    if share_from_next == share_from_prev {
        let mut bytes = [0u8; 32];

        let a = x[0].value1 + x[0].value2 + share_from_next[0];
        let b = x[1].value1 + x[1].value2 + share_from_next[1];
        let c = x[2].value1 + x[2].value2 + share_from_next[2];
        let d = x[3].value1 + x[3].value2 + share_from_next[3];

        bytes[..8].copy_from_slice(&gfp_to_be_bytes(a));
        bytes[8..16].copy_from_slice(&gfp_to_be_bytes(b));
        bytes[16..24].copy_from_slice(&gfp_to_be_bytes(c));
        bytes[24..].copy_from_slice(&gfp_to_be_bytes(d));

        return Ok(U256::from_be_slice(&bytes));
    }

    Err(ProtocolError::VerificationError)
}
