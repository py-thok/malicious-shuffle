use crate::{
    field::{GFp, gfp_from_u64},
    shuffle::helper::par_chunk,
};
use crypto_bigint::{Encoding, U256};
use mpc_mate::coord::Relay;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::{join, prelude::*};

use crate::{
    common_randomness::CommonRandomness,
    modarith::types::ModArithmeticShare,
    profiler::{self, ProfiledProtocol},
    shuffle::coin::run_coin,
    shuffle::{
        semi_honest_shuffle::run_semi_honest_shuffle,
        types::{PartyState, ProverInput, VerifierInput},
        verify::run_verify,
    },
    transport::{
        proto::FilteredMsgRelay,
        setup::{CommonSetupMessage, common::MPCEncryption},
        types::ProtocolError,
        utils::TagOffsetCounter,
    },
};
use ark_ff::Zero;

#[cfg(any(test, feature = "simple-relay"))]
use crate::transport::utils::Seed;

use super::{
    helper::invert_perm,
    types::{P0StateSHShuffle, P1StateSHShuffle, P2StateSHShuffle},
};

struct ComputeOutput {
    vec1: Vec<GFp>,
    vec2: Vec<GFp>,
    vec3: Vec<GFp>,
    vec4: Vec<GFp>,
    c_a: GFp,
    c_b: GFp,
}

#[inline]
fn sample_verification_masks(seed: U256, len: usize) -> Vec<GFp> {
    let mut rng = ChaCha20Rng::from_seed(seed.to_be_bytes());
    let mut out = Vec::with_capacity(4 * len);
    for _ in 0..4 * len {
        out.push(gfp_from_u64(rng.next_u64()));
    }
    out
}

#[inline(always)]
fn compute_p0(
    n: usize,
    state: P0StateSHShuffle,
    m1: &[GFp],
    m2: &[GFp],
    m3: &[GFp],
    m4: &[GFp],
    input: &[ModArithmeticShare],
) -> ComputeOutput {
    let chunk = par_chunk(n);

    let (inv_pi_next, inv_pi_prev) = join(
        || invert_perm(&state.pi_next),
        || invert_perm(&state.pi_prev),
    );

    let mut big_a1 = vec![GFp::zero(); 2 * n];
    let mut big_a2 = vec![GFp::zero(); 2 * n];
    let mut big_b2 = vec![GFp::zero(); 2 * n];
    let mut big_b3 = vec![GFp::zero(); 2 * n];

    let (c_a, c_b) = {
        let (a1_l, _) = big_a1.split_at_mut(n);
        let (a2_l, _) = big_a2.split_at_mut(n);
        let (b2_l, _) = big_b2.split_at_mut(n);
        let (b3_l, _) = big_b3.split_at_mut(n);

        a1_l.par_iter_mut()
            .zip(a2_l.par_iter_mut())
            .zip(b2_l.par_iter_mut())
            .zip(b3_l.par_iter_mut())
            .enumerate()
            .with_min_len(chunk)
            .map(|(i, (((a1, a2), b2), b3))| {
                let ipn = inv_pi_next[i];
                let ipp = inv_pi_prev[i];
                let pn = state.pi_next[i];

                *a1 = state.big_x2[i];
                *a2 = input[i].value2;
                *b2 = m2[ipn];
                *b3 = state.big_y1[i];

                let c1 = m1[i] * (input[pn].value1 + state.big_r_next[pn]);
                let c3 = m4[i] * (state.big_r_prev[i] + state.big_z2[ipp]);
                (c1, c3)
            })
            .reduce(
                || (GFp::zero(), GFp::zero()),
                |(ac1, ac3), (lc1, lc3)| (ac1 + lc1, ac3 + lc3),
            )
    };

    {
        let (_, a1_r) = big_a1.split_at_mut(n);
        let (_, a2_r) = big_a2.split_at_mut(n);
        let (_, b2_r) = big_b2.split_at_mut(n);
        let (_, b3_r) = big_b3.split_at_mut(n);

        a1_r.par_iter_mut()
            .zip(a2_r.par_iter_mut())
            .zip(b2_r.par_iter_mut())
            .zip(b3_r.par_iter_mut())
            .enumerate()
            .with_min_len(chunk)
            .for_each(|(i, (((a1r, a2r), b2r), b3r))| {
                *a1r = -m1[inv_pi_next[i]];
                *a2r = m3[inv_pi_prev[i]];
                *b2r = state.big_x2[i];
                *b3r = m4[state.pi_prev[i]];
            });
    }

    ComputeOutput {
        vec1: big_a1,
        vec2: big_a2,
        vec3: big_b2,
        vec4: big_b3,
        c_a,
        c_b,
    }
}

#[inline(always)]
fn compute_p1(
    n: usize,
    state: P1StateSHShuffle,
    m1: &[GFp],
    m2: &[GFp],
    m3: &[GFp],
    m4: &[GFp],
    input: &[ModArithmeticShare],
) -> ComputeOutput {
    let chunk = par_chunk(n);

    let (inv_pi_next, inv_pi_prev) = join(
        || invert_perm(&state.pi_next),
        || invert_perm(&state.pi_prev),
    );

    let mut big_a1 = vec![GFp::zero(); 2 * n];
    let mut big_b1 = vec![GFp::zero(); 2 * n];
    let mut big_b2 = vec![GFp::zero(); 2 * n];
    let mut big_a3 = vec![GFp::zero(); 2 * n];

    let (c_a, c_b) = {
        let (a1_l, _) = big_a1.split_at_mut(n);
        let (b1_l, _) = big_b1.split_at_mut(n);
        let (b2_l, _) = big_b2.split_at_mut(n);
        let (a3_l, _) = big_a3.split_at_mut(n);

        a1_l.par_iter_mut()
            .zip(b1_l.par_iter_mut())
            .zip(b2_l.par_iter_mut())
            .zip(a3_l.par_iter_mut())
            .enumerate()
            .with_min_len(chunk)
            .map(|(i, (((a1, b1), b2), a3))| {
                *a1 = state.big_x2[i];
                *b1 = m1[state.pi_next[i]];
                *b2 = m2[inv_pi_prev[i]];
                *a3 = m4[inv_pi_next[i]];

                let c2 = m2[i] * state.big_r_prev[state.pi_prev[i]] + m3[i] * state.big_t_o1[i];
                let c3 = m4[i] * state.big_r_next[state.pi_next[i]];
                (c2, c3)
            })
            .reduce(
                || (GFp::zero(), GFp::zero()),
                |(ac2, ac3), (lc2, lc3)| (ac2 + lc2, ac3 + lc3),
            )
    };

    {
        let (_, a1_r) = big_a1.split_at_mut(n);
        let (_, b1_r) = big_b1.split_at_mut(n);
        let (_, b2_r) = big_b2.split_at_mut(n);
        let (_, a3_r) = big_a3.split_at_mut(n);

        a1_r.par_iter_mut()
            .zip(b1_r.par_iter_mut())
            .zip(b2_r.par_iter_mut())
            .zip(a3_r.par_iter_mut())
            .enumerate()
            .with_min_len(chunk)
            .for_each(|(i, (((a1r, b1r), b2r), a3r))| {
                *a1r = -m1[inv_pi_prev[i]];
                *b1r = input[i].value1;
                *b2r = state.big_x2[i];
                *a3r = -state.big_t_o2[i];
            });
    }

    ComputeOutput {
        vec1: big_a1,
        vec2: big_b1,
        vec3: big_b2,
        vec4: big_a3,
        c_a,
        c_b,
    }
}

#[inline(always)]
fn compute_p2(
    n: usize,
    state: P2StateSHShuffle,
    m1: &[GFp],
    m2: &[GFp],
    m3: &[GFp],
    m4: &[GFp],
    input: &[ModArithmeticShare],
) -> ComputeOutput {
    let chunk = par_chunk(n);

    let (inv_pi_next, inv_pi_prev) = join(
        || invert_perm(&state.pi_next),
        || invert_perm(&state.pi_prev),
    );

    let mut big_b1 = vec![GFp::zero(); 2 * n];
    let mut big_a2 = vec![GFp::zero(); 2 * n];
    let mut big_a3 = vec![GFp::zero(); 2 * n];
    let mut big_b3 = vec![GFp::zero(); 2 * n];

    let (c_a, c_b) = {
        let (b1_l, _) = big_b1.split_at_mut(n);
        let (a2_l, _) = big_a2.split_at_mut(n);
        let (a3_l, _) = big_a3.split_at_mut(n);
        let (b3_l, _) = big_b3.split_at_mut(n);

        b1_l.par_iter_mut()
            .zip(a2_l.par_iter_mut())
            .zip(a3_l.par_iter_mut())
            .zip(b3_l.par_iter_mut())
            .enumerate()
            .with_min_len(chunk)
            .map(|(i, (((b1, a2), a3), b3))| {
                *b1 = m1[state.pi_prev[i]];
                *a2 = input[i].value1;
                *a3 = m4[inv_pi_prev[i]];
                *b3 = state.big_y1[i];

                let c1 = m1[i] * state.big_r_prev[i];
                let c2 = m2[i] * state.big_y1[i]
                    + m3[i] * (state.big_z1[i] - state.big_r_next[state.pi_next[i]]);
                (c1, c2)
            })
            .reduce(
                || (GFp::zero(), GFp::zero()),
                |(ac1, ac2), (lc1, lc2)| (ac1 + lc1, ac2 + lc2),
            )
    };

    {
        let (_, b1_r) = big_b1.split_at_mut(n);
        let (_, a2_r) = big_a2.split_at_mut(n);
        let (_, a3_r) = big_a3.split_at_mut(n);
        let (_, b3_r) = big_b3.split_at_mut(n);

        b1_r.par_iter_mut()
            .zip(a2_r.par_iter_mut())
            .zip(a3_r.par_iter_mut())
            .zip(b3_r.par_iter_mut())
            .enumerate()
            .with_min_len(chunk)
            .for_each(|(i, (((b1r, a2r), a3r), b3r))| {
                *b1r = input[i].value2;
                *a2r = m3[inv_pi_next[i]];
                *a3r = -state.big_t_o2[i];
                *b3r = m4[state.pi_next[i]];
            });
    }

    ComputeOutput {
        vec1: big_b1,
        vec2: big_a2,
        vec3: big_a3,
        vec4: big_b3,
        c_a,
        c_b,
    }
}

pub async fn run_malicious_shuffle<T, R>(
    setup: &T,
    mpc_encryption: &mut MPCEncryption,
    tag_offset_counter: &mut TagOffsetCounter,
    relay: &mut FilteredMsgRelay<R>,
    input: &[ModArithmeticShare],
    common_randomness: &mut CommonRandomness,
) -> Result<Vec<ModArithmeticShare>, ProtocolError>
where
    T: CommonSetupMessage,
    R: Relay,
{
    let _profile = profiler::enter(ProfiledProtocol::RunMaliciousShuffle);

    let n = input.len();
    let party_idx = setup.participant_index();

    let (sh_state, result) = run_semi_honest_shuffle(
        setup,
        mpc_encryption,
        tag_offset_counter,
        relay,
        input,
        common_randomness,
    )
    .await?;

    let pre_seed = run_coin(
        setup,
        mpc_encryption,
        tag_offset_counter,
        relay,
        common_randomness,
    )
    .await?;

    let big_m = sample_verification_masks(pre_seed, n);

    let big_m1 = &big_m[..n];
    let big_m2 = &big_m[n..2 * n];
    let big_m3 = &big_m[2 * n..3 * n];
    let big_m4 = &big_m[3 * n..];

    let f = match (party_idx, sh_state) {
        (0, PartyState::P0(state)) => compute_p0(n, state, big_m1, big_m2, big_m3, big_m4, input),
        (1, PartyState::P1(state)) => compute_p1(n, state, big_m1, big_m2, big_m3, big_m4, input),
        (2, PartyState::P2(state)) => compute_p2(n, state, big_m1, big_m2, big_m3, big_m4, input),
        _ => return Err(ProtocolError::InvalidMessage),
    };

    let (vp, vn, prover) = match party_idx {
        0 => (
            VerifierInput {
                inp: f.vec4,
                c: f.c_b,
            },
            VerifierInput {
                inp: f.vec1,
                c: f.c_a,
            },
            ProverInput {
                a: f.vec2,
                b: f.vec3,
            },
        ),
        1 => (
            VerifierInput {
                inp: f.vec3,
                c: f.c_a,
            },
            VerifierInput {
                inp: f.vec4,
                c: f.c_b,
            },
            ProverInput {
                a: f.vec1,
                b: f.vec2,
            },
        ),
        _ => (
            VerifierInput {
                inp: f.vec1,
                c: f.c_a,
            },
            VerifierInput {
                inp: f.vec2,
                c: f.c_b,
            },
            ProverInput {
                a: f.vec3,
                b: f.vec4,
            },
        ),
    };

    let verify_res = run_verify(
        setup,
        mpc_encryption,
        tag_offset_counter,
        relay,
        prover,
        vp,
        vn,
        common_randomness,
    )
    .await?;

    if verify_res {
        return Ok(result);
    }

    Err(ProtocolError::AbortProtocol(party_idx))
}

#[cfg(any(test, feature = "simple-relay"))]
async fn test_malicious_shuffle_protocol<T, R>(
    setup: T,
    seed: Seed,
    shares: Vec<ModArithmeticShare>,
    relay: R,
) -> Result<(usize, Vec<ModArithmeticShare>), ProtocolError>
where
    T: CommonSetupMessage,
    R: Relay,
{
    use crate::{common_randomness::run_common_randomness, transport::init::run_init};
    use merlin::Transcript;
    use mpc_mate::coord::SinkExt;

    let party_index = setup.participant_index();
    let mut relay = FilteredMsgRelay::new(relay);

    let mut init_seed = [0u8; 32];
    let mut common_randomness_seed = [0u8; 32];

    let mut transcript = Transcript::new(b"test");
    transcript.append_message(b"seed", &seed);
    transcript.challenge_bytes(b"init-seed", &mut init_seed);
    transcript.challenge_bytes(b"common-randomness-seed", &mut common_randomness_seed);

    let mut tag_offset_counter = TagOffsetCounter::new();

    let (_sid, mut mpc_encryption) = run_init(&setup, init_seed, &mut relay).await?;

    let mut common_randomness = run_common_randomness(
        &setup,
        common_randomness_seed,
        &mut mpc_encryption,
        &mut relay,
    )
    .await?;

    let result = run_malicious_shuffle(
        &setup,
        &mut mpc_encryption,
        &mut tag_offset_counter,
        &mut relay,
        &shares,
        &mut common_randomness,
    )
    .await;

    let _ = relay.close().await;

    match result {
        Ok(v) => Ok((party_index, v)),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        modarith::types::ModArithmeticShare,
        profiler::{self, ProfilerHandle},
        shuffle::malicious_shuffle::test_malicious_shuffle_protocol,
        transport::{
            direct_ws::DirectWsRelay, setup::ProtocolParticipant, test_utils::setup_mpc,
            types::ProtocolError,
        },
    };

    use crate::field::GFp;
    use std::{
        fs,
        path::PathBuf,
        time::{Duration, Instant},
    };
    use tokio::task::JoinSet;

    const DEFAULT_DIRECT_P2P_SHUFFLE_N: usize = 100_000;
    const DEFAULT_DIRECT_P2P_BASE_PORT: u16 = 17_000;

    const SHUFFLE_PROFILER_OUTPUT_DIR: &str = "target/shuffle-profiler";

    #[derive(Debug)]
    struct ProfiledShuffleRun {
        results: Vec<Vec<ModArithmeticShare>>,
        profilers: Vec<ProfilerHandle>,
    }

    fn shuffle_len_from_env(default_n: usize) -> usize {
        let raw = std::env::var("MALICIOUS_SHUFFLE_N").or_else(|_| std::env::var("SHUFFLE_N"));

        match raw {
            Ok(raw) => {
                let n = raw.parse::<usize>().unwrap_or_else(|err| {
                    panic!(
                        "MALICIOUS_SHUFFLE_N / SHUFFLE_N must be a positive usize, got '{}': {:?}",
                        raw, err
                    )
                });
                assert!(n > 0, "shuffle input size must be non-zero");
                n
            }
            Err(_) => default_n,
        }
    }

    fn duration_from_env(name: &str, default_secs: u64) -> Duration {
        let secs = std::env::var(name)
            .ok()
            .and_then(|raw| raw.parse::<u64>().ok())
            .filter(|secs| *secs > 0)
            .unwrap_or(default_secs);
        Duration::from_secs(secs)
    }

    fn build_constant_input_shares(
        n: usize,
        value: GFp,
    ) -> ([Vec<ModArithmeticShare>; 3], Vec<GFp>) {
        assert!(n > 0, "shuffle input size must be non-zero");
        let values = vec![value; n];
        let mut shares_p0 = Vec::with_capacity(n);
        let mut shares_p1 = Vec::with_capacity(n);
        let mut shares_p2 = Vec::with_capacity(n);
        for v in values.iter() {
            shares_p0.push(ModArithmeticShare::from_constant(v, 0));
            shares_p1.push(ModArithmeticShare::from_constant(v, 1));
            shares_p2.push(ModArithmeticShare::from_constant(v, 2));
        }
        ([shares_p0, shares_p1, shares_p2], values)
    }

    fn assert_shuffle_outputs_reconstruct_and_match(
        expected_values: &[GFp],
        results: &[Vec<ModArithmeticShare>],
    ) {
        assert_eq!(results.len(), 3, "expected results for exactly 3 parties");
        let share_shuffled_p0 = &results[0];
        let share_shuffled_p1 = &results[1];
        let share_shuffled_p2 = &results[2];
        assert_eq!(
            share_shuffled_p0.len(),
            expected_values.len(),
            "party 0 output length mismatch"
        );
        assert_eq!(
            share_shuffled_p1.len(),
            expected_values.len(),
            "party 1 output length mismatch"
        );
        assert_eq!(
            share_shuffled_p2.len(),
            expected_values.len(),
            "party 2 output length mismatch"
        );

        let mut shuffled_values = Vec::with_capacity(expected_values.len());
        for i in 0..share_shuffled_p0.len() {
            let value_p0 = share_shuffled_p0[i].reconstruct(&share_shuffled_p2[i].value2);
            let value_p1 = share_shuffled_p1[i].reconstruct(&share_shuffled_p0[i].value2);
            let value_p2 = share_shuffled_p2[i].reconstruct(&share_shuffled_p1[i].value2);
            assert_eq!(
                value_p0, value_p1,
                "party 0/1 reconstruction mismatch at index {}",
                i
            );
            assert_eq!(
                value_p1, value_p2,
                "party 1/2 reconstruction mismatch at index {}",
                i
            );
            shuffled_values.push(value_p0);
        }

        let mut expected = expected_values.to_vec();
        shuffled_values.sort();
        expected.sort();
        assert_eq!(expected, shuffled_values);
    }

    fn safe_file_component(value: &str) -> String {
        value
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    ch
                } else {
                    '_'
                }
            })
            .collect()
    }

    fn write_profiler_outputs(prefix: &str, profilers: &[ProfilerHandle]) -> PathBuf {
        let output_dir = PathBuf::from(SHUFFLE_PROFILER_OUTPUT_DIR);
        fs::create_dir_all(&output_dir)
            .expect("failed to create shuffle profiler output directory");
        for profiler in profilers {
            let party = profiler.party_index();
            let flat_path = output_dir.join(format!("{prefix}_party_{party}_flat.txt"));
            let tree_path = output_dir.join(format!("{prefix}_party_{party}_tree.txt"));
            let summary_path = output_dir.join(format!("{prefix}_party_{party}_summary.txt"));
            fs::write(&flat_path, profiler.format_flat_sequence())
                .expect("failed to write flat profiler output");
            fs::write(&tree_path, profiler.format_call_tree())
                .expect("failed to write tree profiler output");
            fs::write(&summary_path, profiler.format_summary())
                .expect("failed to write summary profiler output");
        }
        output_dir
    }

    fn ws_url_from_listen_addr(listen_addr: &str) -> String {
        let connect_addr = if let Some(port) = listen_addr.strip_prefix("0.0.0.0:") {
            format!("127.0.0.1:{port}")
        } else {
            listen_addr.to_owned()
        };
        format!("ws://{connect_addr}")
    }

    fn direct_p2p_endpoints_from_env(default_base_port: u16) -> ([String; 3], [String; 3]) {
        let base_port = std::env::var("DIRECT_WS_BASE_PORT")
            .ok()
            .and_then(|raw| raw.parse::<u16>().ok())
            .unwrap_or(default_base_port);

        let default_listen_addrs = [
            format!("127.0.0.1:{base_port}"),
            format!("127.0.0.1:{}", base_port + 1),
            format!("127.0.0.1:{}", base_port + 2),
        ];

        let listen_addrs = [
            std::env::var("DIRECT_WS_P0_LISTEN_ADDR")
                .unwrap_or_else(|_| default_listen_addrs[0].clone()),
            std::env::var("DIRECT_WS_P1_LISTEN_ADDR")
                .unwrap_or_else(|_| default_listen_addrs[1].clone()),
            std::env::var("DIRECT_WS_P2_LISTEN_ADDR")
                .unwrap_or_else(|_| default_listen_addrs[2].clone()),
        ];

        let ws_urls = [
            std::env::var("DIRECT_WS_P0_WS_URL")
                .unwrap_or_else(|_| ws_url_from_listen_addr(&listen_addrs[0])),
            std::env::var("DIRECT_WS_P1_WS_URL")
                .unwrap_or_else(|_| ws_url_from_listen_addr(&listen_addrs[1])),
            std::env::var("DIRECT_WS_P2_WS_URL")
                .unwrap_or_else(|_| ws_url_from_listen_addr(&listen_addrs[2])),
        ];

        (listen_addrs, ws_urls)
    }

    async fn sim_direct_p2p_profiled(
        listen_addrs: [String; 3],
        ws_urls: [String; 3],
        shares: &[Vec<ModArithmeticShare>; 3],
    ) -> ProfiledShuffleRun {
        let parties = setup_mpc(None, shares);
        let connect_timeout = duration_from_env("DIRECT_WS_CONNECT_TIMEOUT_SECS", 30);
        let party_timeout = duration_from_env("MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS", 300);
        let mut jset = JoinSet::new();
        let mut profilers = Vec::with_capacity(3);

        for (setup, seed, share) in parties {
            let party = setup.participant_index();
            let profiler = ProfilerHandle::new(party);
            let profiler_for_task = profiler.clone();
            profilers.push(profiler);
            let listen_addr = listen_addrs[party].clone();
            let peer_urls = ws_urls
                .iter()
                .enumerate()
                .filter_map(|(peer_party, url)| {
                    if peer_party == party {
                        None
                    } else {
                        Some((peer_party, url.clone()))
                    }
                })
                .collect::<Vec<(usize, String)>>();

            jset.spawn(async move {
                let relay = match tokio::time::timeout(
                    connect_timeout,
                    DirectWsRelay::connect_party(party, &listen_addr, peer_urls),
                )
                .await
                {
                    Ok(Ok(relay)) => relay,
                    Ok(Err(err)) => panic!(
                        "party {} DirectWsRelay::connect_party failed: {:?}",
                        party, err
                    ),
                    Err(_) => panic!(
                        "party {} DirectWsRelay::connect_party timed out after {:?}",
                        party, connect_timeout
                    ),
                };

                let party_future = profiler::profile_async(profiler_for_task, async move {
                    test_malicious_shuffle_protocol(setup, seed, share, relay).await
                });

                match tokio::time::timeout(party_timeout, party_future).await {
                    Ok(result) => result,
                    Err(_) => {
                        eprintln!(
                            "party {} malicious shuffle timed out after {:?}",
                            party, party_timeout
                        );
                        Err(ProtocolError::MissingMessage)
                    }
                }
            });
        }

        let mut results = vec![];
        while let Some(fini) = jset.join_next().await {
            let fini = fini.expect("direct p2p party task panicked");
            if let Err(ref err) = fini {
                println!("error {}", err);
            }
            let res = fini.expect("direct p2p malicious shuffle party failed");
            results.push(res);
        }
        results.sort_by_key(|r| r.0);
        profilers.sort_by_key(|profiler| profiler.party_index());
        ProfiledShuffleRun {
            results: results.into_iter().map(|r| r.1).collect(),
            profilers,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "binds local direct P2P TCP websocket ports"]
    async fn test_malicious_shuffle_direct_p2p_profiled() {
        let n = shuffle_len_from_env(DEFAULT_DIRECT_P2P_SHUFFLE_N);
        let (listen_addrs, ws_urls) = direct_p2p_endpoints_from_env(DEFAULT_DIRECT_P2P_BASE_PORT);
        let (shares, values) = build_constant_input_shares(n, GFp::from(1u32));
        let start = Instant::now();
        let profiled_run =
            sim_direct_p2p_profiled(listen_addrs.clone(), ws_urls.clone(), &shares).await;
        let elapsed = start.elapsed();

        profiler::assert_same_protocol_flow(&profiled_run.profilers)
            .expect("all three parties should execute the same profiled protocol flow");

        let addr_component = safe_file_component(&format!(
            "{}_{}_{}",
            listen_addrs[0], listen_addrs[1], listen_addrs[2]
        ));
        let profiler_prefix = format!(
            "malicious_shuffle_direct_p2p_n_{}_addrs_{}",
            n, addr_component
        );
        let profiler_output_dir = write_profiler_outputs(&profiler_prefix, &profiled_run.profilers);

        println!("--------------------------------------------------");
        println!("DIRECT-P2P MALICIOUS SHUFFLE RESULT");
        println!("n                   = {}", n);
        println!(
            "elapsed_ms          = {:.3}",
            elapsed.as_secs_f64() * 1000.0
        );
        println!("party 0 listen_addr = {}", listen_addrs[0]);
        println!("party 1 listen_addr = {}", listen_addrs[1]);
        println!("party 2 listen_addr = {}", listen_addrs[2]);
        println!("party 0 ws_url      = {}", ws_urls[0]);
        println!("party 1 ws_url      = {}", ws_urls[1]);
        println!("party 2 ws_url      = {}", ws_urls[2]);
        println!("profiler_dir        = {}", profiler_output_dir.display());
        println!("profiler_prefix     = {}", profiler_prefix);
        for profiler in &profiled_run.profilers {
            let party = profiler.party_index();
            println!(
                "party {} flat        = {}",
                party,
                profiler_output_dir
                    .join(format!("{profiler_prefix}_party_{party}_flat.txt"))
                    .display()
            );
            println!(
                "party {} tree        = {}",
                party,
                profiler_output_dir
                    .join(format!("{profiler_prefix}_party_{party}_tree.txt"))
                    .display()
            );
            println!(
                "party {} summary     = {}",
                party,
                profiler_output_dir
                    .join(format!("{profiler_prefix}_party_{party}_summary.txt"))
                    .display()
            );
        }
        println!("--------------------------------------------------");
        assert_shuffle_outputs_reconstruct_and_match(&values, &profiled_run.results);
    }
}
