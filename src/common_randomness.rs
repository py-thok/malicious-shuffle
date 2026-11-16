use crate::constants::COMMON_RAND_MSG;
use crate::field::{GFp, GOLDILOCKS_MODULUS, gfp_from_u64};
use crate::modarith::types::ModArithmeticShare;
use crate::transport::proto::FilteredMsgRelay;
use crate::transport::setup::CommonSetupMessage;
use crate::transport::setup::common::MPCEncryption;
use crate::transport::types::ProtocolError;
use crate::transport::utils::{Seed, p2p_send_to_next_receive_from_prev};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use mpc_mate::coord::Relay;

#[derive(Clone, Debug)]
pub struct CommonRandomness {
    pub(crate) f1: ChaCha20Rng,
    pub(crate) f2: ChaCha20Rng,
}

impl CommonRandomness {
    pub fn new(key_prev: [u8; 32], key_next: [u8; 32]) -> Self {
        Self {
            f1: ChaCha20Rng::from_seed(key_prev),
            f2: ChaCha20Rng::from_seed(key_next),
        }
    }

    pub fn random_mod_arith(&mut self) -> ModArithmeticShare {
        ModArithmeticShare {
            value1: random_mod_p(&mut self.f2),
            value2: random_mod_p(&mut self.f1),
        }
    }

    pub fn random_with_next(&mut self) -> GFp {
        random_mod_p(&mut self.f2)
    }

    pub fn random_with_prev(&mut self) -> GFp {
        random_mod_p(&mut self.f1)
    }
}

/// Implementation of the Protocol 2.3.1.
pub async fn run_common_randomness<T, R>(
    setup: &T,
    seed: Seed,
    mpc_encryption: &mut MPCEncryption,
    relay: &mut FilteredMsgRelay<R>,
) -> Result<CommonRandomness, ProtocolError>
where
    T: CommonSetupMessage,
    R: Relay,
{
    let _profile = crate::profiler::enter(crate::profiler::ProfiledProtocol::RunCommonRandomness);

    relay.ask_messages(setup, COMMON_RAND_MSG, true).await?;
    crate::profiler::record_ask_round();

    let mut rng = ChaCha20Rng::from_seed(seed);

    let mut key_next = [0u8; 32];
    rng.fill_bytes(&mut key_next);

    let key_prev =
        p2p_send_to_next_receive_from_prev(setup, mpc_encryption, COMMON_RAND_MSG, key_next, relay)
            .await?;

    if key_prev == key_next {
        return Err(ProtocolError::VerificationError);
    }

    Ok(CommonRandomness::new(key_prev, key_next))
}

pub fn random_mod_p(rng: &mut ChaCha20Rng) -> GFp {
    loop {
        let value = rng.next_u64();

        if value < GOLDILOCKS_MODULUS {
            return gfp_from_u64(value);
        }
    }
}
