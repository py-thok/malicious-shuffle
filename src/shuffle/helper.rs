use crate::{
    common_randomness::{CommonRandomness, random_mod_p},
    field::{GFp, gfp_to_u64},
    polynomial::poly::{Polynomial, from_gfp},
    transport::types::ProtocolError,
};

use super::types::Dimensions;
use ark_ff::AdditiveGroup;
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use rayon::prelude::*;

#[inline(always)]
pub(crate) fn par_chunk(n: usize) -> usize {
    (n / (rayon::current_num_threads() * 4)).max(64)
}

#[inline]
pub(crate) fn sub_permute(lhs: &[GFp], rhs: &[GFp], perm: &[usize]) -> Vec<GFp> {
    perm.par_iter().map(|&p| lhs[p] - rhs[p]).collect()
}

#[inline]
pub(crate) fn add_permute(lhs: &[GFp], rhs: &[GFp], perm: &[usize]) -> Vec<GFp> {
    perm.par_iter().map(|&p| lhs[p] + rhs[p]).collect()
}

#[inline]
pub(crate) fn generate_r_and_perm_keys(
    cr: &mut CommonRandomness,
    n: usize,
) -> (Vec<GFp>, Vec<GFp>, Vec<u64>, Vec<u64>) {
    let mut big_r_prev = Vec::with_capacity(n);
    let mut big_r_next = Vec::with_capacity(n);
    let mut pi_prev_keys = Vec::with_capacity(n);
    let mut pi_next_keys = Vec::with_capacity(n);
    for _ in 0..n {
        big_r_prev.push(random_mod_p(&mut cr.f1));
        big_r_next.push(random_mod_p(&mut cr.f2));

        pi_prev_keys.push(crate::field::gfp_to_u64(random_mod_p(&mut cr.f1)));
        pi_next_keys.push(crate::field::gfp_to_u64(random_mod_p(&mut cr.f2)));
    }
    (big_r_prev, big_r_next, pi_prev_keys, pi_next_keys)
}

#[inline]
pub(crate) fn perm_from_keys(keys: Vec<u64>) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..keys.len()).collect();
    indices.par_sort_unstable_by_key(|&i| keys[i]);
    indices
}

#[inline]
pub(crate) fn draw_pair(cr: &mut CommonRandomness, n: usize) -> (Vec<GFp>, Vec<GFp>) {
    let mut v1 = Vec::with_capacity(n);
    let mut v2 = Vec::with_capacity(n);
    for _ in 0..n {
        v1.push(random_mod_p(&mut cr.f1));
        v2.push(random_mod_p(&mut cr.f2));
    }
    (v1, v2)
}

#[inline(always)]
pub(crate) fn invert_perm(perm: &[usize]) -> Vec<usize> {
    let mut inv = vec![0usize; perm.len()];
    for (i, &p) in perm.iter().enumerate() {
        inv[p] = i;
    }
    inv
}

pub(crate) fn proof_dimensions(input_len: usize) -> Result<Dimensions, ProtocolError> {
    if input_len == 0 {
        return Err(ProtocolError::InvalidMessage);
    }
    let m = input_len.isqrt().max(1);
    let l = input_len.div_ceil(m);
    Ok(Dimensions { m, l, n: m * l })
}

pub(crate) fn pad_to(mut v: Vec<GFp>, n: usize) -> Vec<GFp> {
    v.resize(n, GFp::ZERO);
    v
}

pub(crate) fn sample_gt_m<F>(m: usize, mut f: F) -> GFp
where
    F: FnMut() -> GFp,
{
    let domain = GeneralEvaluationDomain::<GFp>::new(m + 1).unwrap();
    let mut forbidden: Vec<GFp> = domain.elements().map(from_gfp).collect();
    forbidden.sort_unstable_by_key(|x| gfp_to_u64(*x));

    loop {
        let candidate = f();
        if forbidden
            .binary_search_by_key(&gfp_to_u64(candidate), |x| gfp_to_u64(*x))
            .is_err()
        {
            return candidate;
        }
    }
}

pub fn combine_products_fft(
    polys_f: &[Polynomial],
    polys_g: &[Polynomial],
    m: usize,
) -> Result<Polynomial, ProtocolError> {
    let n = (2 * m + 1).next_power_of_two();
    let domain = GeneralEvaluationDomain::<GFp>::new(n).ok_or(ProtocolError::InvalidMessage)?;

    let h_eval = polys_f
        .par_iter()
        .zip(polys_g.par_iter())
        .fold(
            || (vec![GFp::ZERO; n], vec![GFp::ZERO; n], vec![GFp::ZERO; n]),
            |(mut acc, mut f_buf, mut g_buf), (f, g)| {
                f_buf.clear();
                f_buf.extend_from_slice(f.coefficients());
                f_buf.resize(n, GFp::ZERO);

                g_buf.clear();
                g_buf.extend_from_slice(g.coefficients());
                g_buf.resize(n, GFp::ZERO);

                domain.fft_in_place(&mut f_buf);
                domain.fft_in_place(&mut g_buf);

                for ((a, fv), gv) in acc.iter_mut().zip(f_buf.iter()).zip(g_buf.iter()) {
                    *a += *fv * *gv;
                }

                (acc, f_buf, g_buf)
            },
        )
        .map(|(acc, _, _)| acc)
        .reduce(
            || vec![GFp::ZERO; n],
            |mut acc, local| {
                for (a, b) in acc.iter_mut().zip(local.iter()) {
                    *a += *b;
                }
                acc
            },
        );

    let mut h_coeffs = h_eval;
    domain.ifft_in_place(&mut h_coeffs);
    Ok(Polynomial::new(h_coeffs))
}

pub(crate) fn build_polys_and_combine_fft(
    first_row_f: &[GFp],
    data_f: &[GFp],
    first_row_g: &[GFp],
    data_g: &[GFp],
    m: usize,
    l: usize,
) -> Result<Polynomial, ProtocolError> {
    let small = GeneralEvaluationDomain::<GFp>::new(m + 1).ok_or(ProtocolError::InvalidMessage)?;
    let s_small = small.size();

    let n = (2 * m + 1).next_power_of_two();
    let big = GeneralEvaluationDomain::<GFp>::new(n).ok_or(ProtocolError::InvalidMessage)?;

    let h_eval = (0..l)
        .into_par_iter()
        .fold(
            || (vec![GFp::ZERO; n], vec![GFp::ZERO; n], vec![GFp::ZERO; n]),
            |(mut acc, mut f_buf, mut g_buf), j| {
                f_buf.clear();
                f_buf.push(first_row_f[j]);
                for k in 1..=m {
                    f_buf.push(data_f[(k - 1) * l + j]);
                }
                f_buf.resize(s_small, GFp::ZERO);
                small.ifft_in_place(&mut f_buf);
                f_buf.resize(n, GFp::ZERO);
                big.fft_in_place(&mut f_buf);

                g_buf.clear();
                g_buf.push(first_row_g[j]);
                for k in 1..=m {
                    g_buf.push(data_g[(k - 1) * l + j]);
                }
                g_buf.resize(s_small, GFp::ZERO);
                small.ifft_in_place(&mut g_buf);
                g_buf.resize(n, GFp::ZERO);
                big.fft_in_place(&mut g_buf);

                for ((a, fv), gv) in acc.iter_mut().zip(f_buf.iter()).zip(g_buf.iter()) {
                    *a += *fv * *gv;
                }

                (acc, f_buf, g_buf)
            },
        )
        .map(|(acc, _, _)| acc)
        .reduce(
            || vec![GFp::ZERO; n],
            |mut acc, local| {
                for (a, b) in acc.iter_mut().zip(local.iter()) {
                    *a += *b;
                }
                acc
            },
        );

    let mut h_coeffs = h_eval;
    big.ifft_in_place(&mut h_coeffs);
    Ok(Polynomial::new(h_coeffs))
}

pub(crate) fn eval_polys_direct(
    first_row: &[GFp],
    data: &[GFp],
    m: usize,
    l: usize,
    r: GFp,
) -> Result<Vec<GFp>, ProtocolError> {
    let domain = GeneralEvaluationDomain::<GFp>::new(m + 1).ok_or(ProtocolError::InvalidMessage)?;
    let n_dom = domain.size();

    let mut r_pow_n = r;
    let log_n = n_dom.trailing_zeros();
    for _ in 0..log_n {
        r_pow_n = r_pow_n * r_pow_n;
    }
    let scalar = (r_pow_n - GFp::from(1u64)) * domain.size_inv();

    let mut denoms: Vec<GFp> = Vec::with_capacity(m + 1);
    let mut nums: Vec<GFp> = Vec::with_capacity(m + 1);
    let mut omega_i = GFp::from(1u64);
    let omega = domain.group_gen();
    for _ in 0..=m {
        denoms.push(r - omega_i);
        nums.push(omega_i);
        omega_i *= omega;
    }
    ark_ff::fields::batch_inversion(&mut denoms);
    let weights: Vec<GFp> = nums
        .into_iter()
        .zip(denoms)
        .map(|(n, d_inv)| n * d_inv)
        .collect();

    let chunk = par_chunk(l);
    let result: Vec<GFp> = (0..l)
        .into_par_iter()
        .with_min_len(chunk)
        .map(|j| {
            let mut acc = weights[0] * first_row[j];
            for k in 1..=m {
                acc += weights[k] * data[(k - 1) * l + j];
            }
            scalar * acc
        })
        .collect();

    Ok(result)
}

const MIN_PAR_VERIFY: usize = 512;
pub(crate) fn verify_relation(x: GFp, lhs: &[GFp], rhs: &[GFp], c: GFp) -> bool {
    if c != GFp::ZERO {
        return false;
    }

    let acc = if lhs.len() < MIN_PAR_VERIFY {
        lhs.iter()
            .zip(rhs.iter())
            .fold(GFp::ZERO, |s, (a, b)| s + *a * *b)
    } else {
        lhs.par_iter()
            .zip(rhs.par_iter())
            .map(|(a, b)| *a * *b)
            .reduce(|| GFp::ZERO, |s, v| s + v)
    };

    x == acc
}
