use ark_ff::{Fp64, MontBackend, MontConfig, PrimeField};

#[derive(MontConfig)]
#[modulus = "18446744069414584321"]
#[generator = "7"]
pub struct GoldilocksConfig;

pub type GFp = Fp64<MontBackend<GoldilocksConfig, 1>>;

pub const GOLDILOCKS_MODULUS: u64 = 18446744069414584321;

#[inline]
pub fn gfp_from_u64(value: u64) -> GFp {
    GFp::from(value)
}

#[inline]
pub fn gfp_to_u64(value: GFp) -> u64 {
    value.into_bigint().0[0]
}

#[inline]
pub fn gfp_from_be_bytes(bytes: &[u8]) -> GFp {
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes[..8]);
    GFp::from(u64::from_be_bytes(out))
}

#[inline]
pub fn gfp_to_be_bytes(value: GFp) -> [u8; 8] {
    gfp_to_u64(value).to_be_bytes()
}
