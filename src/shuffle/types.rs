use crate::field::GFp;

#[derive(Clone, Copy, Debug)]
pub struct Dimensions {
    pub m: usize,
    pub l: usize,
    pub n: usize,
}

#[derive(Clone, Debug)]
pub struct ProverInput {
    pub(crate) a: Vec<GFp>,
    pub(crate) b: Vec<GFp>,
}

#[derive(Clone, Debug)]
pub struct VerifierInput {
    pub(crate) inp: Vec<GFp>,
    pub(crate) c: GFp,
}

#[derive(Clone, Debug)]
pub struct StateVerifierNext {
    pub(crate) f_r: Vec<GFp>,
    pub(crate) x: GFp,
    pub(crate) c_prime: GFp,
}

#[derive(Clone, Debug)]
pub struct StateVerifierPrev {
    pub(crate) g_r: Vec<GFp>,
    pub(crate) r_vp: GFp,
}

#[derive(Clone, Debug)]
pub struct StateProver {
    pub(crate) h_next: Vec<GFp>,
}

#[allow(unused)]
#[derive(Clone, Debug)]
pub struct TestVerifyInput {
    pub(crate) prover: ProverInput,
    pub(crate) verifier: [VerifierInput; 2],
}

pub struct P0StateSHShuffle {
    pub(crate) big_r_prev: Vec<GFp>,
    pub(crate) big_r_next: Vec<GFp>,

    pub(crate) pi_prev: Vec<usize>,
    pub(crate) pi_next: Vec<usize>,

    pub(crate) big_x2: Vec<GFp>,

    pub(crate) big_y1: Vec<GFp>,

    pub(crate) big_z2: Vec<GFp>,
}

pub struct P1StateSHShuffle {
    pub(crate) big_r_prev: Vec<GFp>,
    pub(crate) big_r_next: Vec<GFp>,

    pub(crate) pi_prev: Vec<usize>,
    pub(crate) pi_next: Vec<usize>,

    pub(crate) big_t_o1: Vec<GFp>,
    pub(crate) big_t_o2: Vec<GFp>,

    pub(crate) big_x2: Vec<GFp>,
}

pub struct P2StateSHShuffle {
    pub(crate) big_r_prev: Vec<GFp>,
    pub(crate) big_r_next: Vec<GFp>,

    pub(crate) pi_prev: Vec<usize>,
    pub(crate) pi_next: Vec<usize>,

    pub(crate) big_t_o2: Vec<GFp>,
    pub(crate) big_y1: Vec<GFp>,

    pub(crate) big_z1: Vec<GFp>,
}

pub enum PartyState {
    P0(P0StateSHShuffle),
    P1(P1StateSHShuffle),
    P2(P2StateSHShuffle),
}
