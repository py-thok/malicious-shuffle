use crate::field::{GFp, gfp_from_u64, gfp_to_u64};
use ark_ff::AdditiveGroup;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

fn reduce_mod_p(value: GFp) -> GFp {
    value
}

#[derive(Clone, Debug, Copy)]
pub struct ModArithmeticShare {
    pub value1: GFp,
    pub value2: GFp,
}

impl Serialize for ModArithmeticShare {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        (gfp_to_u64(self.value1), gfp_to_u64(self.value2)).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ModArithmeticShare {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let (value1, value2) = <(u64, u64)>::deserialize(deserializer)?;
        Ok(Self {
            value1: gfp_from_u64(value1),
            value2: gfp_from_u64(value2),
        })
    }
}

impl ModArithmeticShare {
    pub fn zero() -> Self {
        Self {
            value1: GFp::ZERO,
            value2: GFp::ZERO,
        }
    }

    pub fn new(value1: GFp, value2: GFp) -> Self {
        Self {
            value1: reduce_mod_p(value1),
            value2: reduce_mod_p(value2),
        }
    }

    pub fn from_constant(value: &GFp, party_index: usize) -> ModArithmeticShare {
        let v = reduce_mod_p(*value);
        match party_index {
            0 => Self {
                value1: v,
                value2: GFp::ZERO,
            },
            1 => Self {
                value1: GFp::ZERO,
                value2: v,
            },
            _ => Self::zero(),
        }
    }

    pub fn reconstruct(&self, value2_from_prev: &GFp) -> GFp {
        *value2_from_prev + self.value1 + self.value2
    }
}
