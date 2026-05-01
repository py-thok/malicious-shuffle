use crate::{field::GFp, shuffle::helper::sub_permute};
use ark_ff::AdditiveGroup;
use rayon::{
    iter::{
        IndexedParallelIterator, IntoParallelIterator, IntoParallelRefIterator, ParallelIterator,
    },
    join,
};
use mpc_mate::{coord::Relay, message::MessageTag};

use crate::{
    common_randomness::CommonRandomness,
    constants::OPEN_TO_MSG,
    modarith::types::ModArithmeticShare,
    shuffle::types::{P0StateSHShuffle, P1StateSHShuffle, P2StateSHShuffle},
    transport::{
        proto::{FilteredMsgRelay, Wrap},
        setup::{CommonSetupMessage, common::MPCEncryption},
        types::ProtocolError,
        utils::{
            TagOffsetCounter, p2p_send_to_next_receive_from_next,
            p2p_send_to_prev_receive_from_next, p2p_send_to_prev_receive_from_prev,
            receive_from_parties, send_to_party,
        },
    },
};

use crate::profiler::{self, ProfiledProtocol};
#[cfg(any(test, feature = "simple-relay"))]
use crate::transport::utils::Seed;

use super::{
    helper::{add_permute, draw_pair, generate_r_and_perm_keys, perm_from_keys},
    types::PartyState,
};

pub async fn run_semi_honest_shuffle<T, R>(
    setup: &T,
    mpc_encryption: &mut MPCEncryption,
    tag_offset_counter: &mut TagOffsetCounter,
    relay: &mut FilteredMsgRelay<R>,
    input: &[ModArithmeticShare],
    common_randomness: &mut CommonRandomness,
) -> Result<(PartyState, Vec<ModArithmeticShare>), ProtocolError>
where
    T: CommonSetupMessage,
    R: Relay,
{
    let _profile = profiler::enter(ProfiledProtocol::RunSemiHonestShuffle);

    let n = input.len();
    if input.is_empty() {
        return Err(ProtocolError::InvalidMessage);
    }

    let party_idx = setup.participant_index();

    let (big_r_prev, big_r_next, pi_prev_keys, pi_next_keys) =
        generate_r_and_perm_keys(common_randomness, n);

    let (pi_prev, pi_next) = join(
        || perm_from_keys(pi_prev_keys),
        || perm_from_keys(pi_next_keys),
    );

    let (state, shuffled_values) = match party_idx {
        0 => {
            let big_t_o1 = (0..n)
                .map(|_| common_randomness.random_with_next())
                .collect::<Vec<GFp>>();

            let big_y1 = pi_next
                .par_iter()
                .map(|&p| input[p].value2 - big_r_next[p])
                .collect::<Vec<_>>();

            let open_tag_1 = MessageTag::tag1(OPEN_TO_MSG, tag_offset_counter.next_value());
            relay.ask_messages(setup, open_tag_1, true).await?;

            profiler::record_ask_round();

            let big_x2 = p2p_send_to_prev_receive_from_next(
                setup,
                mpc_encryption,
                open_tag_1,
                big_y1.clone(),
                relay,
            )
            .await?;

            let big_x3 = add_permute(&big_r_prev, &big_x2, &pi_prev);

            let big_z1: Vec<GFp> = big_x3
                .par_iter()
                .zip(big_t_o1.par_iter())
                .map(|(a, b)| a - b)
                .collect();

            let open_tag_2 = MessageTag::tag1(OPEN_TO_MSG, tag_offset_counter.next_value());
            relay.ask_messages(setup, open_tag_2, true).await?;

            profiler::record_ask_round();

            let big_z2 = p2p_send_to_prev_receive_from_prev(
                setup,
                mpc_encryption,
                open_tag_2,
                big_z1.clone(),
                relay,
            )
            .await?;

            let shares = big_t_o1
                .into_par_iter()
                .zip(big_z1.par_iter().zip(big_z2.par_iter()))
                .map(|(v1, (a, b))| ModArithmeticShare {
                    value1: v1,
                    value2: a + b,
                })
                .collect();

            let state_p0 = P0StateSHShuffle {
                big_r_prev,
                big_r_next,
                pi_prev,
                pi_next,
                big_x2,
                big_y1,
                big_z2,
            };

            (PartyState::P0(state_p0), shares)
        }

        1 => {
            let (big_t_o1, big_t_o2) = draw_pair(common_randomness, n);

            let big_x1 = pi_prev
                .par_iter()
                .map(|&p| big_r_prev[p] + input[p].value1 + input[p].value2)
                .collect::<Vec<_>>();

            let big_x2 = add_permute(&big_r_next, &big_x1, &pi_next);

            let shares = big_t_o2
                .par_iter()
                .zip(big_t_o1.clone().into_par_iter())
                .map(|(v1, v2)| ModArithmeticShare {
                    value1: *v1,
                    value2: v2,
                })
                .collect::<Vec<ModArithmeticShare>>();

            let open_tag_1 = MessageTag::tag1(OPEN_TO_MSG, tag_offset_counter.next_value());
            relay.ask_messages(setup, open_tag_1, true).await?;
            profiler::record_ask_round();

            send_to_party(setup, mpc_encryption, open_tag_1, big_x2.clone(), 0, relay).await?;

            let state_p1 = P1StateSHShuffle {
                big_r_prev,
                big_r_next,
                pi_prev,
                pi_next,
                big_t_o1,
                big_t_o2,
                big_x2,
            };

            tag_offset_counter.next_value();
            (PartyState::P1(state_p1), shares)
        }

        2 => {
            let open_tag_1 = MessageTag::tag1(OPEN_TO_MSG, tag_offset_counter.next_value());
            relay.ask_messages(setup, open_tag_1, true).await?;
            profiler::record_ask_round();

            let recv_big_y1: Vec<Vec<GFp>> = receive_from_parties(
                setup,
                mpc_encryption,
                open_tag_1,
                n * GFp::ZERO.external_size(),
                vec![0],
                relay,
            )
            .await?;

            let big_y1 = recv_big_y1[0].clone();

            let big_t_o2 = (0..n)
                .map(|_| common_randomness.random_with_prev())
                .collect::<Vec<GFp>>();

            let big_y2 = sub_permute(&big_y1, &big_r_prev, &pi_prev);
            let big_y3 = sub_permute(&big_y2, &big_r_next, &pi_next);

            let big_z2: Vec<GFp> = big_y3
                .par_iter()
                .zip(big_t_o2.par_iter())
                .map(|(a, b)| a - b)
                .collect();

            let open_tag_2 = MessageTag::tag1(OPEN_TO_MSG, tag_offset_counter.next_value());
            relay.ask_messages(setup, open_tag_2, true).await?;
            profiler::record_ask_round();

            let big_z1 = p2p_send_to_next_receive_from_next(
                setup,
                mpc_encryption,
                open_tag_2,
                big_z2.clone(),
                relay,
            )
            .await?;

            let shares = big_z1
                .par_iter()
                .zip(big_z2.par_iter())
                .zip(big_t_o2.par_iter())
                .map(|((a, b), v2)| ModArithmeticShare {
                    value1: a + b,
                    value2: *v2,
                })
                .collect();

            let state_p2 = P2StateSHShuffle {
                big_r_prev,
                big_r_next,
                pi_prev,
                pi_next,
                big_t_o2,
                big_y1,
                big_z1,
            };

            (PartyState::P2(state_p2), shares)
        }

        _ => return Err(ProtocolError::InvalidMessage),
    };

    Ok((state, shuffled_values))
}

#[cfg(any(test, feature = "simple-relay"))]
async fn test_semi_honest_shuffle_protocol<T, R>(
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

    let result = run_semi_honest_shuffle(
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
        Ok((_state, shuffled_shares)) => Ok((party_index, shuffled_shares)),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use crate::modarith::types::ModArithmeticShare;
    use crate::profiler::{self, ProfilerHandle};
    use crate::shuffle::semi_honest_shuffle::test_semi_honest_shuffle_protocol;
    use crate::transport::direct_ws::DirectWsRelay;
    use crate::transport::setup::ProtocolParticipant;
    use crate::transport::test_utils::setup_mpc;

    use crate::field::GFp;
    use std::{
        fs,
        path::PathBuf,
        time::Instant,
    };
    use tokio::task::JoinSet;

    const DEFAULT_DIRECT_WS_SHUFFLE_N: usize = 100_000;
    const DEFAULT_DIRECT_WS_BASE_PORT: u16 = 17_000;

    const SHUFFLE_PROFILER_OUTPUT_DIR: &str = "target/shuffle-profiler";

    #[derive(Debug)]
    struct ProfiledShuffleRun {
        results: Vec<Vec<ModArithmeticShare>>,
        profilers: Vec<ProfilerHandle>,
    }

    fn shuffle_len_from_env(default_n: usize) -> usize {
        match std::env::var("SEMI_HONEST_SHUFFLE_N").or_else(|_| std::env::var("SHUFFLE_N")) {
            Ok(raw) => {
                let n = raw.parse::<usize>().unwrap_or_else(|err| {
                    panic!(
                        "SEMI_HONEST_SHUFFLE_N / SHUFFLE_N must be a positive usize, got '{}': {:?}",
                        raw, err
                    )
                });

                assert!(n > 0, "shuffle input size must be non-zero");
                n
            }
            Err(_) => default_n,
        }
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

    fn direct_ws_endpoints_from_env(default_base_port: u16) -> ([String; 3], [String; 3]) {
        let base_port = std::env::var("DIRECT_WS_BASE_PORT")
            .ok()
            .map(|raw| {
                raw.parse::<u16>().unwrap_or_else(|err| {
                    panic!(
                        "DIRECT_WS_BASE_PORT must be a valid u16 port, got '{}': {:?}",
                        raw, err
                    )
                })
            })
            .unwrap_or(default_base_port);

        let p0_default = format!("127.0.0.1:{base_port}");
        let p1_default = format!("127.0.0.1:{}", base_port + 1);
        let p2_default = format!("127.0.0.1:{}", base_port + 2);

        let listen_addrs = [
            std::env::var("DIRECT_WS_P0_LISTEN_ADDR").unwrap_or(p0_default),
            std::env::var("DIRECT_WS_P1_LISTEN_ADDR").unwrap_or(p1_default),
            std::env::var("DIRECT_WS_P2_LISTEN_ADDR").unwrap_or(p2_default),
        ];

        let ws_urls = [
            std::env::var("DIRECT_WS_P0_WS_URL")
                .unwrap_or_else(|_| format!("ws://{}", listen_addrs[0])),
            std::env::var("DIRECT_WS_P1_WS_URL")
                .unwrap_or_else(|_| format!("ws://{}", listen_addrs[1])),
            std::env::var("DIRECT_WS_P2_WS_URL")
                .unwrap_or_else(|_| format!("ws://{}", listen_addrs[2])),
        ];

        (listen_addrs, ws_urls)
    }

    async fn sim_direct_ws_profiled(
        listen_addrs: &[String; 3],
        ws_urls: &[String; 3],
        shares: &[Vec<ModArithmeticShare>; 3],
    ) -> ProfiledShuffleRun {
        let parties = setup_mpc(None, shares);

        let mut jset = JoinSet::new();
        let mut profilers = Vec::with_capacity(3);

        for (setup, seed, share) in parties {
            let party = setup.participant_index();

            let listen_addr = listen_addrs[party].clone();

            let peer_urls = ws_urls
                .iter()
                .enumerate()
                .filter(|(peer_id, _)| *peer_id != party)
                .map(|(peer_id, ws_url)| (peer_id, ws_url.clone()))
                .collect::<Vec<(usize, String)>>();

            let profiler = ProfilerHandle::new(party);
            let profiler_for_task = profiler.clone();

            profilers.push(profiler);

            jset.spawn(async move {
                let relay = match DirectWsRelay::connect_party(party, &listen_addr, peer_urls).await
                {
                    Ok(relay) => relay,
                    Err(_) => {
                        panic!(
                            "party {} failed to create DirectWsRelay on {}",
                            party, listen_addr
                        );
                    }
                };

                profiler::profile_async(profiler_for_task, async move {
                    test_semi_honest_shuffle_protocol(setup, seed, share, relay).await
                })
                .await
            });
        }

        let mut results = vec![];

        while let Some(fini) = jset.join_next().await {
            let fini = fini.expect("direct_ws party task panicked");

            if let Err(ref err) = fini {
                println!("error {}", err);
            }

            let res = fini.expect("direct_ws semi-honest shuffle party failed");
            results.push(res);
        }

        results.sort_by_key(|r| r.0);
        profilers.sort_by_key(|profiler| profiler.party_index());

        ProfiledShuffleRun {
            results: results.into_iter().map(|r| r.1).collect(),
            profilers,
        }
    }
    /*

    DIRECT_WS_BASE_PORT=7100 \
    SEMI_HONEST_SHUFFLE_N=100000 \
    cargo test -r test_semi_honest_shuffle_direct_ws_profiled \
    -- --ignored --nocapture --test-threads=1

     */

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires three free direct websocket ports; override with DIRECT_WS_* env vars if needed"]
    async fn test_semi_honest_shuffle_direct_ws_profiled() {
        let n = shuffle_len_from_env(DEFAULT_DIRECT_WS_SHUFFLE_N);

        let (listen_addrs, ws_urls) = direct_ws_endpoints_from_env(DEFAULT_DIRECT_WS_BASE_PORT);

        let (shares, values) = build_constant_input_shares(n, GFp::from(1u32));

        let start = Instant::now();

        let profiled_run = sim_direct_ws_profiled(&listen_addrs, &ws_urls, &shares).await;

        let elapsed = start.elapsed();

        profiler::assert_same_protocol_flow(&profiled_run.profilers)
            .expect("all three parties should execute the same profiled protocol flow");

        let profiler_prefix = format!(
            "semi_honest_shuffle_direct_ws_n_{}_p0_{}_p1_{}_p2_{}",
            n,
            safe_file_component(&listen_addrs[0]),
            safe_file_component(&listen_addrs[1]),
            safe_file_component(&listen_addrs[2]),
        );

        let profiler_output_dir = write_profiler_outputs(&profiler_prefix, &profiled_run.profilers);

        println!("--------------------------------------------------");
        println!("DIRECT-WS SEMI-HONEST SHUFFLE RESULT");
        println!("n                 = {}", n);
        println!("elapsed_ms        = {:.3}", elapsed.as_secs_f64() * 1000.0);
        println!("profiler_dir      = {}", profiler_output_dir.display());
        println!("profiler_prefix   = {}", profiler_prefix);

        for profiler in &profiled_run.profilers {
            let party = profiler.party_index();

            println!(
                "party {} flat      = {}",
                party,
                profiler_output_dir
                    .join(format!("{profiler_prefix}_party_{party}_flat.txt"))
                    .display()
            );

            println!(
                "party {} tree      = {}",
                party,
                profiler_output_dir
                    .join(format!("{profiler_prefix}_party_{party}_tree.txt"))
                    .display()
            );

            println!(
                "party {} summary   = {}",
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
