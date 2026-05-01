use crate::{
    common_randomness::{CommonRandomness, random_mod_p},
    constants::OPEN_TO_MSG,
    field::GFp,
    polynomial::poly::Polynomial,
    profiler::{self, ProfiledProtocol},
    shuffle::helper::{
        build_polys_and_combine_fft, eval_polys_direct, pad_to, proof_dimensions, sample_gt_m,
        verify_relation,
    },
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
use rand_chacha::ChaCha20Rng;
use rayon::{
    iter::{IndexedParallelIterator, IntoParallelRefIterator, ParallelIterator},
    join,
};
use mpc_mate::{coord::Relay, message::MessageTag};

#[cfg(any(test, feature = "simple-relay"))]
use crate::transport::utils::Seed;

#[cfg(any(test, feature = "simple-relay"))]
use super::types::TestVerifyInput;
use super::types::{
    Dimensions, ProverInput, StateProver, StateVerifierNext, StateVerifierPrev, VerifierInput,
};

#[inline(always)]
fn rnd_vec(rng: &mut ChaCha20Rng, count: usize) -> Vec<GFp> {
    let mut v = Vec::with_capacity(count);
    for _ in 0..count {
        v.push(random_mod_p(rng));
    }
    v
}

#[inline(always)]
fn rnd_challenge(m: usize, rng: &mut ChaCha20Rng) -> GFp {
    sample_gt_m(m, || random_mod_p(rng))
}

fn compute_state_p0(
    prover: ProverInput,
    vp: VerifierInput,
    vn: VerifierInput,
    dimensions: Dimensions,
    h_len: usize,
    f1: &mut ChaCha20Rng,
    f2: &mut ChaCha20Rng,
) -> Result<(StateVerifierNext, StateVerifierPrev, StateProver), ProtocolError> {
    let w = rnd_vec(f2, dimensions.l);
    let h = rnd_vec(f2, h_len);
    let w_prime = rnd_vec(f2, dimensions.l);
    let r_vp = rnd_challenge(dimensions.m, f2);

    let r = rnd_challenge(dimensions.m, f1);
    let wp = rnd_vec(f1, dimensions.l);
    let h_prev = rnd_vec(f1, h_len);
    let w_prev = rnd_vec(f1, dimensions.l);

    let ((padded_vn, padded_vp), (a, b)) = join(
        || {
            join(
                || pad_to(vn.inp, dimensions.n),
                || pad_to(vp.inp, dimensions.n),
            )
        },
        || {
            join(
                || pad_to(prover.a, dimensions.n),
                || pad_to(prover.b, dimensions.n),
            )
        },
    );

    let poly_h_vn = Polynomial::new(h);

    let ((f_r, g_r), (poly_h_pr, h_sum)) = join(
        || {
            join(
                || eval_polys_direct(&w, &padded_vn, dimensions.m, dimensions.l, r),
                || eval_polys_direct(&w_prev, &padded_vp, dimensions.m, dimensions.l, r_vp),
            )
        },
        || {
            join(
                || build_polys_and_combine_fft(&wp, &a, &w_prime, &b, dimensions.m, dimensions.l),
                || poly_h_vn.sum_poly_evals(dimensions.m),
            )
        },
    );

    let f_r = f_r?;
    let g_r = g_r?;
    let poly_h_pr = poly_h_pr?;
    let h_sum = h_sum?;

    let x = poly_h_vn.evaluate(r);

    let h_coeffs = poly_h_pr.coefficients();
    let h_next: Vec<GFp> = h_coeffs
        .par_iter()
        .zip(h_prev.par_iter())
        .map(|(a, b)| *a - *b)
        .collect();

    Ok((
        StateVerifierNext {
            f_r,
            x,
            c_prime: vn.c - h_sum,
        },
        StateVerifierPrev { g_r, r_vp },
        StateProver { h_next },
    ))
}

fn compute_state_p1(
    prover: ProverInput,
    vp: VerifierInput,
    vn: VerifierInput,
    dimensions: Dimensions,
    h_len: usize,
    f1: &mut ChaCha20Rng,
    f2: &mut ChaCha20Rng,
) -> Result<(StateVerifierNext, StateVerifierPrev, StateProver), ProtocolError> {
    let wp = rnd_vec(f1, dimensions.l);
    let h_prev = rnd_vec(f1, h_len);
    let w_vp = rnd_vec(f1, dimensions.l);
    let r_vn = rnd_challenge(dimensions.m, f1);

    let w_prime = rnd_vec(f2, dimensions.l);
    let r_vp = rnd_challenge(dimensions.m, f2);
    let w_vn = rnd_vec(f2, dimensions.l);
    let h_vn = rnd_vec(f2, h_len);

    let ((a, b), (padded_vp, padded_vn)) = join(
        || {
            join(
                || pad_to(prover.a, dimensions.n),
                || pad_to(prover.b, dimensions.n),
            )
        },
        || {
            join(
                || pad_to(vp.inp, dimensions.n),
                || pad_to(vn.inp, dimensions.n),
            )
        },
    );

    let poly_h_vn = Polynomial::new(h_vn);

    let ((g_r, f_r), (poly_h_pr, (h_sum, x))) = join(
        || {
            join(
                || eval_polys_direct(&w_vp, &padded_vp, dimensions.m, dimensions.l, r_vp),
                || eval_polys_direct(&w_vn, &padded_vn, dimensions.m, dimensions.l, r_vn),
            )
        },
        || {
            join(
                || build_polys_and_combine_fft(&wp, &a, &w_prime, &b, dimensions.m, dimensions.l),
                || {
                    join(
                        || poly_h_vn.sum_poly_evals(dimensions.m),
                        || poly_h_vn.evaluate(r_vn),
                    )
                },
            )
        },
    );

    let g_r = g_r?;
    let f_r = f_r?;
    let poly_h_pr = poly_h_pr?;
    let h_sum = h_sum?;

    let h_coeffs = poly_h_pr.coefficients();
    let h_next: Vec<GFp> = h_coeffs
        .par_iter()
        .zip(h_prev.par_iter())
        .map(|(a, b)| *a - *b)
        .collect();

    Ok((
        StateVerifierNext {
            f_r,
            x,
            c_prime: vn.c - h_sum,
        },
        StateVerifierPrev { g_r, r_vp },
        StateProver { h_next },
    ))
}

fn compute_state_p2(
    prover: ProverInput,
    vp: VerifierInput,
    vn: VerifierInput,
    dimensions: Dimensions,
    h_len: usize,
    f1: &mut ChaCha20Rng,
    f2: &mut ChaCha20Rng,
) -> Result<(StateVerifierNext, StateVerifierPrev, StateProver), ProtocolError> {
    let w_vp = rnd_vec(f1, dimensions.l);
    let r_vn = rnd_challenge(dimensions.m, f1);
    let w_pr = rnd_vec(f1, dimensions.l);

    let r_vp = rnd_challenge(dimensions.m, f2);
    let w_vn = rnd_vec(f2, dimensions.l);
    let h_vn = rnd_vec(f2, h_len);
    let w_prime = rnd_vec(f2, dimensions.l);

    let ((a, b), (padded_vp, padded_vn)) = join(
        || {
            join(
                || pad_to(prover.a, dimensions.n),
                || pad_to(prover.b, dimensions.n),
            )
        },
        || {
            join(
                || pad_to(vp.inp, dimensions.n),
                || pad_to(vn.inp, dimensions.n),
            )
        },
    );

    let poly_h_vn = Polynomial::new(h_vn);

    let ((g_r, f_r), (poly_h_pr, (h_sum, x))) = join(
        || {
            join(
                || eval_polys_direct(&w_vp, &padded_vp, dimensions.m, dimensions.l, r_vp),
                || eval_polys_direct(&w_vn, &padded_vn, dimensions.m, dimensions.l, r_vn),
            )
        },
        || {
            join(
                || build_polys_and_combine_fft(&w_pr, &a, &w_prime, &b, dimensions.m, dimensions.l),
                || {
                    join(
                        || poly_h_vn.sum_poly_evals(dimensions.m),
                        || poly_h_vn.evaluate(r_vn),
                    )
                },
            )
        },
    );

    let g_r = g_r?;
    let f_r = f_r?;
    let poly_h_pr = poly_h_pr?;
    let h_sum = h_sum?;

    let h_coeffs = poly_h_pr.coefficients();
    let h_prev: Vec<GFp> = (0..h_coeffs.len()).map(|_| random_mod_p(f1)).collect();

    let h_next: Vec<GFp> = h_coeffs
        .par_iter()
        .zip(h_prev.par_iter())
        .map(|(a, b)| *a - *b)
        .collect();

    Ok((
        StateVerifierNext {
            f_r,
            x,
            c_prime: vn.c - h_sum,
        },
        StateVerifierPrev { g_r, r_vp },
        StateProver { h_next },
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn run_verify<T, R>(
    setup: &T,
    mpc: &mut MPCEncryption,
    tags: &mut TagOffsetCounter,
    relay: &mut FilteredMsgRelay<R>,
    prover: ProverInput,
    vp: VerifierInput,
    vn: VerifierInput,
    cr: &mut CommonRandomness,
) -> Result<bool, ProtocolError>
where
    T: CommonSetupMessage,
    R: Relay,
{
    let _profile = profiler::enter(ProfiledProtocol::RunVerify);

    let idx = setup.participant_index();
    let dim = proof_dimensions(prover.a.len())?;
    let vp_c = vp.c;
    let h_len = (dim.m + 1).next_power_of_two() * 2;

    let (state_vn, state_vp, state_prover) = {
        let f1 = &mut cr.f1;
        let f2 = &mut cr.f2;

        match idx {
            0 => compute_state_p0(prover, vp, vn, dim, h_len, f1, f2)?,
            1 => compute_state_p1(prover, vp, vn, dim, h_len, f1, f2)?,
            _ => compute_state_p2(prover, vp, vn, dim, h_len, f1, f2)?,
        }
    };

    let tag1 = MessageTag::tag1(OPEN_TO_MSG, tags.next_value());
    relay.ask_messages(setup, tag1, true).await?;
    profiler::record_ask_round();

    let h_recv =
        p2p_send_to_next_receive_from_prev(setup, mpc, tag1, state_prover.h_next, relay).await?;

    let poly_h_vp = Polynomial::new(h_recv);
    let h_vp_sum = poly_h_vp.sum_poly_evals(dim.m)?;
    let x_vp = poly_h_vp.evaluate(state_vp.r_vp);
    let c_prime_vp = vp_c - h_vp_sum;

    let mut msg_to_prev = Vec::with_capacity(state_vp.g_r.len() + 2);
    msg_to_prev.extend_from_slice(&state_vp.g_r);
    msg_to_prev.push(x_vp);
    msg_to_prev.push(c_prime_vp);

    let mut msg_to_next = Vec::with_capacity(state_vn.f_r.len() + 2);
    msg_to_next.extend_from_slice(&state_vn.f_r);
    msg_to_next.push(state_vn.x);
    msg_to_next.push(state_vn.c_prime);

    let tag2 = MessageTag::tag1(OPEN_TO_MSG, tags.next_value());
    relay.ask_messages(setup, tag2, true).await?;
    profiler::record_ask_round();
    let recv_vp = p2p_send_to_prev_receive_from_next(setup, mpc, tag2, msg_to_next, relay).await?;

    let tag3 = MessageTag::tag1(OPEN_TO_MSG, tags.next_value());
    relay.ask_messages(setup, tag3, true).await?;
    profiler::record_ask_round();
    let recv_vn = p2p_send_to_next_receive_from_prev(setup, mpc, tag3, msg_to_prev, relay).await?;

    let (ok_vp, ok_vn) = join(
        || {
            verify_relation(
                x_vp + recv_vp[dim.l],
                &state_vp.g_r,
                &recv_vp[..dim.l],
                c_prime_vp + recv_vp[dim.l + 1],
            )
        },
        || {
            verify_relation(
                state_vn.x + recv_vn[dim.l],
                &recv_vn[..dim.l],
                &state_vn.f_r,
                state_vn.c_prime + recv_vn[dim.l + 1],
            )
        },
    );

    Ok(ok_vp && ok_vn)
}

#[cfg(any(test, feature = "simple-relay"))]
async fn test_verify_protocol<T, R>(
    setup: T,
    seed: Seed,
    shares: TestVerifyInput,
    relay: R,
) -> Result<(usize, bool), ProtocolError>
where
    T: CommonSetupMessage,
    R: Relay,
{
    use crate::{common_randomness::run_common_randomness, transport::init::run_init};
    use merlin::Transcript;
    use mpc_mate::coord::SinkExt;

    let mut relay = FilteredMsgRelay::new(relay);
    let mut init_seed = [0u8; 32];
    let mut common_randomness_seed = [0u8; 32];

    let mut transcript = Transcript::new(b"test");
    transcript.append_message(b"seed", &seed);
    transcript.challenge_bytes(b"init-seed", &mut init_seed);
    transcript.challenge_bytes(b"common-randomness-seed", &mut common_randomness_seed);

    let mut tags = TagOffsetCounter::new();
    let (_sid, mut mpc) = run_init(&setup, init_seed, &mut relay).await?;
    let mut cr =
        run_common_randomness(&setup, common_randomness_seed, &mut mpc, &mut relay).await?;

    let result = run_verify(
        &setup,
        &mut mpc,
        &mut tags,
        &mut relay,
        shares.prover,
        shares.verifier[0].clone(),
        shares.verifier[1].clone(),
        &mut cr,
    )
    .await?;

    let _ = relay.close().await;
    Ok((setup.participant_index(), result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::GFp;
    use crate::{shuffle::types::TestVerifyInput, transport::test_utils::setup_mpc};
    use mpc_mate::coord::{MessageRelayService, Relay, SimpleMessageRelay};
    use tokio::task::JoinSet;

    fn u(v: u32) -> GFp {
        GFp::from(v)
    }

    async fn sim<S, R>(coord: S, shares: &[TestVerifyInput; 3]) -> Vec<bool>
    where
        S: MessageRelayService<MessageRelay = R>,
        R: Relay + Send + 'static,
    {
        let parties = setup_mpc(None, shares);
        let mut jset = JoinSet::new();

        for (setup, seed, shares) in parties {
            let relay = coord.connect().await.unwrap();
            jset.spawn(test_verify_protocol(setup, seed, shares, relay));
        }

        let mut results = Vec::new();
        while let Some(res) = jset.join_next().await {
            match res.unwrap() {
                Ok(v) => results.push(v),
                Err(e) => panic!("protocol error: {e}"),
            }
        }

        results.sort_by_key(|r| r.0);
        results.into_iter().map(|r| r.1).collect()
    }

    fn assert_unanimous(results: &[bool]) {
        assert_eq!(results.len(), 3, "expected results from all 3 parties");
        assert_eq!(results[0], results[1], "parties 0 and 1 disagree");
        assert_eq!(results[1], results[2], "parties 1 and 2 disagree");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_verify_accept() {
        let vec: Vec<GFp> = (1u32..=10).map(u).collect();
        let mk = |inp: Vec<GFp>, c: u32| VerifierInput { inp, c: u(c) };

        let shares = [
            TestVerifyInput {
                prover: ProverInput {
                    a: vec.clone(),
                    b: vec.clone(),
                },
                verifier: [mk(vec.clone(), 200), mk(vec.clone(), 185)],
            },
            TestVerifyInput {
                prover: ProverInput {
                    a: vec.clone(),
                    b: vec.clone(),
                },
                verifier: [mk(vec.clone(), 200), mk(vec.clone(), 185)],
            },
            TestVerifyInput {
                prover: ProverInput {
                    a: vec.clone(),
                    b: vec.clone(),
                },
                verifier: [mk(vec.clone(), 200), mk(vec.clone(), 185)],
            },
        ];

        let results = sim(SimpleMessageRelay::new(), &shares).await;
        assert_unanimous(&results);
        assert!(results[0], "Valid shuffle should verify as true");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_verify_reject() {
        let vec: Vec<GFp> = (1u32..=10).map(u).collect();
        let mk = |inp: Vec<GFp>, c: u32| VerifierInput { inp, c: u(c) };

        let shares = [
            TestVerifyInput {
                prover: ProverInput {
                    a: vec.clone(),
                    b: vec.clone(),
                },
                verifier: [mk(vec.clone(), 999), mk(vec.clone(), 999)],
            },
            TestVerifyInput {
                prover: ProverInput {
                    a: vec.clone(),
                    b: vec.clone(),
                },
                verifier: [mk(vec.clone(), 999), mk(vec.clone(), 999)],
            },
            TestVerifyInput {
                prover: ProverInput {
                    a: vec.clone(),
                    b: vec.clone(),
                },
                verifier: [mk(vec.clone(), 999), mk(vec.clone(), 999)],
            },
        ];

        let results = sim(SimpleMessageRelay::new(), &shares).await;
        assert_unanimous(&results);
        assert!(!results[0], "Tampered checksum should fail verification");
    }
}
