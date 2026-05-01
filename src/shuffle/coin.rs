use crypto_bigint::U256;
use mpc_mate::coord::Relay;

use crate::{
    common_randomness::CommonRandomness,
    modarith::open::run_output_modarith,
    profiler::{self, ProfiledProtocol},
    transport::{
        proto::FilteredMsgRelay,
        setup::{CommonSetupMessage, common::MPCEncryption},
        types::ProtocolError,
        utils::TagOffsetCounter,
    },
};

pub async fn run_coin<T, R>(
    setup: &T,
    mpc_encryption: &mut MPCEncryption,
    tag_offset_counter: &mut TagOffsetCounter,
    relay: &mut FilteredMsgRelay<R>,
    common_randomness: &mut CommonRandomness,
) -> Result<U256, ProtocolError>
where
    T: CommonSetupMessage,
    R: Relay,
{
    let _profile = profiler::enter(ProfiledProtocol::RunCoin);

    run_output_modarith(
        setup,
        mpc_encryption,
        tag_offset_counter,
        relay,
        &[common_randomness.random_mod_arith(); 4],
    )
    .await
}
