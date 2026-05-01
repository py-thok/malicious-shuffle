use crate::{field::GFp, transport::types::ProtocolError};
use ark_ff::AdditiveGroup;
use ark_poly::{
    DenseUVPolynomial, EvaluationDomain, GeneralEvaluationDomain, univariate::DensePolynomial,
};
use std::ops::{Add, Mul};

#[inline]
pub fn to_gfp(v: &GFp) -> GFp {
    *v
}

#[inline]
pub fn from_gfp(v: GFp) -> GFp {
    v
}

fn ntt_multiply(lhs: &[GFp], rhs: &[GFp]) -> Vec<GFp> {
    if lhs.is_empty() || rhs.is_empty() {
        return Vec::new();
    }

    let a = DensePolynomial::from_coefficients_vec(lhs.to_vec());
    let b = DensePolynomial::from_coefficients_vec(rhs.to_vec());

    let product = &a * &b;
    product.coeffs
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Polynomial {
    coefficients: Vec<GFp>,
}

impl Polynomial {
    #[must_use]
    pub fn new(coefficients: Vec<GFp>) -> Self {
        Self { coefficients }
    }

    #[must_use]
    pub fn zero() -> Self {
        Self {
            coefficients: Vec::new(),
        }
    }

    #[must_use]
    pub fn coefficients(&self) -> &[GFp] {
        &self.coefficients
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.coefficients.iter().all(|c| c == &GFp::ZERO)
    }

    pub fn interpolate(points: &[GFp]) -> Result<Self, ProtocolError> {
        let n = points.len();
        if n == 0 {
            return Err(ProtocolError::InvalidMessage);
        }

        let domain = GeneralEvaluationDomain::<GFp>::new(n).ok_or(ProtocolError::InvalidMessage)?;
        let mut buf: Vec<GFp> = Vec::with_capacity(domain.size());
        buf.extend_from_slice(points);
        domain.ifft_in_place(&mut buf);

        Ok(Self { coefficients: buf })
    }

    #[must_use]
    pub fn evaluate(&self, x: GFp) -> GFp {
        let mut acc = GFp::ZERO;
        for coeff in self.coefficients.iter().rev() {
            acc = acc * x + *coeff;
        }
        acc
    }

    pub fn sum_poly_evals(&self, m: usize) -> Result<GFp, ProtocolError> {
        let domain =
            GeneralEvaluationDomain::<GFp>::new(m + 1).ok_or(ProtocolError::InvalidMessage)?;
        let s = domain.size();

        let mut reduced = vec![GFp::ZERO; s];
        for (i, c) in self.coefficients.iter().enumerate() {
            reduced[i % s] += *c;
        }

        domain.fft_in_place(&mut reduced);

        let acc = reduced
            .iter()
            .take(m + 1)
            .skip(1)
            .copied()
            .fold(GFp::ZERO, |s, v| s + v);

        Ok(acc)
    }

    #[must_use]
    pub fn add_poly(&self, rhs: &Self) -> Self {
        let len = self.coefficients.len().max(rhs.coefficients.len());
        let mut result = vec![GFp::ZERO; len];
        (0..len).for_each(|i| {
            let l = self.coefficients.get(i).copied().unwrap_or(GFp::ZERO);
            let r = rhs.coefficients.get(i).copied().unwrap_or(GFp::ZERO);
            result[i] = l + r;
        });
        Self {
            coefficients: result,
        }
    }

    #[must_use]
    pub fn multiply_poly(&self, rhs: &Self) -> Self {
        Self {
            coefficients: ntt_multiply(&self.coefficients, &rhs.coefficients),
        }
    }
}

impl Add for Polynomial {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        self.add_poly(&rhs)
    }
}

impl Add for &Polynomial {
    type Output = Polynomial;

    fn add(self, rhs: &Polynomial) -> Self::Output {
        self.add_poly(rhs)
    }
}

impl Mul for Polynomial {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        self.multiply_poly(&rhs)
    }
}

impl Mul for &Polynomial {
    type Output = Polynomial;

    fn mul(self, rhs: &Polynomial) -> Self::Output {
        self.multiply_poly(rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::gfp_from_u64;

    fn u(v: u64) -> GFp {
        gfp_from_u64(v)
    }

    #[test]
    fn multiply_empty() {
        assert!(ntt_multiply(&[], &[u(1), u(2)]).is_empty());
    }

    #[test]
    fn ntt_multiply_constant_polynomials() {
        let result = ntt_multiply(&[u(3)], &[u(4)]);
        assert_eq!(result, vec![u(12)]);
    }

    #[test]
    fn ntt_ultiply_linear_polynomials() {
        let result = ntt_multiply(&[u(1), u(1)], &[u(1), u(1)]);
        assert_eq!(result, vec![u(1), u(2), u(1)]);
    }

    #[test]
    fn evaluate_zero_polynomial() {
        let p = Polynomial::zero();
        assert_eq!(p.evaluate(u(42)), u(0));
    }

    #[test]
    fn evaluate_constant_polynomial() {
        let p = Polynomial::new(vec![u(7)]);
        assert_eq!(p.evaluate(u(0)), u(7));
        assert_eq!(p.evaluate(u(100)), u(7));
    }

    #[test]
    fn evaluate_linear_polynomial() {
        let p = Polynomial::new(vec![u(2), u(3)]);
        assert_eq!(p.evaluate(u(4)), u(14));
    }

    #[test]
    fn interpolate_empty_input() {
        assert!(Polynomial::interpolate(&[]).is_err());
    }

    #[test]
    fn interpolate_single_point_is_constant() {
        let p = Polynomial::interpolate(&[u(5)]).unwrap();
        assert_eq!(p.evaluate(u(1)), u(5));
    }

    #[test]
    fn add_same_length() {
        let a = Polynomial::new(vec![u(1), u(2)]);
        let b = Polynomial::new(vec![u(3), u(4)]);
        let c = &a + &b;
        assert_eq!(c.coefficients(), &[u(4), u(6)]);
    }

    #[test]
    fn add_different_lengths() {
        let a = Polynomial::new(vec![u(1)]);
        let b = Polynomial::new(vec![u(0), u(0), u(5)]);
        let c = &a + &b;
        assert_eq!(c.coefficients(), &[u(1), u(0), u(5)]);
    }

    #[test]
    fn multiply_by_zero_polynomial() {
        let a = Polynomial::new(vec![u(1), u(2)]);
        let zero = Polynomial::zero();
        let result = &a * &zero;
        assert!(result.is_zero());
    }

    #[test]
    fn multiply_linear_polynomials() {
        let a = Polynomial::new(vec![u(1), u(1)]);
        let b = Polynomial::new(vec![u(1), u(1)]);
        let c = &a * &b;
        assert_eq!(c.coefficients(), &[u(1), u(2), u(1)]);
    }

    #[test]
    fn sum_poly_evals_constant_polynomial() {
        let c = 3u64;
        let m = 3usize;
        let p = Polynomial::new(vec![u(c)]);
        let sum = p.sum_poly_evals(m).unwrap();
        assert_eq!(sum, u(c * m as u64));
    }
}
