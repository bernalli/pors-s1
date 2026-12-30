// SPDX-License-Identifier: MIT
//! Parameter sets for the single-layer daily lane.

pub(crate) const MAX_K: usize = 16;
pub(crate) const MAX_L: usize = 27;
pub const R_LEN: usize = 16;
pub const SIGNATURE_HEADER_LEN: usize = R_LEN + 4 + 3;
pub(crate) const CTR_W_MAX: u32 = 0xff_ffff;

/// Parameters for a tree and its signature, with `N` bytes per hash node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Params<const N: usize> {
    pub(crate) name: &'static str,
    pub(crate) id: u8,
    pub(crate) xmss_height: u8,
    pub(crate) pors_height: u8,
    pub(crate) k: usize,
    pub(crate) z: u8,
    pub(crate) w: u8,
    pub(crate) l: usize,
    pub(crate) s: u16,
    pub(crate) m_max: usize,
}

impl<const N: usize> Params<N> {
    pub const fn name(self) -> &'static str {
        self.name
    }

    pub const fn id(self) -> u8 {
        self.id
    }

    pub const fn n(self) -> usize {
        N
    }

    pub const fn xmss_height(self) -> u8 {
        self.xmss_height
    }

    pub const fn pors_height(self) -> u8 {
        self.pors_height
    }

    pub const fn k(self) -> usize {
        self.k
    }

    pub const fn z(self) -> u8 {
        self.z
    }

    pub const fn w(self) -> u8 {
        self.w
    }

    pub const fn l(self) -> usize {
        self.l
    }

    pub const fn s(self) -> u16 {
        self.s
    }

    pub const fn m_max(self) -> usize {
        self.m_max
    }

    pub(crate) const fn signature_len(self, auth_nodes: usize) -> usize {
        SIGNATURE_HEADER_LEN + N * (self.k + auth_nodes + self.l + self.xmss_height as usize)
    }

    pub const fn max_signature_len(self) -> usize {
        self.signature_len(self.m_max)
    }

    /// Maximum number of WOTS+C digits that may equal `w - 1`.
    pub const fn top_digit_cap(self) -> usize {
        match self.id {
            8 => 3,
            #[cfg(test)]
            TEST_CAPPED_ID => 0,
            _ => self.l,
        }
    }

    /// Number of trailing WOTS+C chains narrowed to radix `w/2 = 32`
    /// (`step = 32..62`, exact 160-bit WOTS+C digest `25*6 + 2*5 = 160`).
    pub const fn short_chains(self) -> usize {
        match self.id {
            8 => {
                assert!(self.l == 27 && self.w == 64);
                2
            }
            _ => 0,
        }
    }

    /// Initial `ADRS.step` for WOTS+C chain `chain_idx`.
    #[inline]
    pub const fn chain_start(self, chain_idx: usize) -> u8 {
        if chain_idx >= self.l - self.short_chains() {
            self.w / 2
        } else {
            0
        }
    }

    pub const fn with_m_max(mut self, name: &'static str, m_max: usize) -> Self {
        let fixed = self.k + self.l + self.xmss_height as usize;
        assert!(m_max <= (usize::MAX - SIGNATURE_HEADER_LEN) / N - fixed);
        self.name = name;
        self.m_max = m_max;
        self
    }

    pub const fn cached_signature_len(self, auth_nodes: usize, cache_t: u8) -> usize {
        SIGNATURE_HEADER_LEN
            + N * (self.k + auth_nodes + self.l + (self.xmss_height - cache_t) as usize)
    }

    pub const fn with_v2_shape(
        mut self,
        name: &'static str,
        id: u8,
        pors: (u8, usize, u8),
        s: u16,
        m_max: usize,
    ) -> Self {
        let (pors_height, k, z) = pors;
        assert!(N == 16 || N == 20);
        assert!(pors_height >= 1 && pors_height <= 25);
        assert!(k >= 1 && k <= MAX_K);
        assert!(z < 32);
        assert!(z as usize + k * pors_height as usize + self.xmss_height as usize <= 256);
        assert!(m_max <= k * pors_height as usize);
        assert!(s as usize <= self.l * (self.w as usize - 1));
        if id == 8 {
            assert!(N == 20 && self.l == 27 && self.w == 64);
        }
        self.name = name;
        self.id = id;
        self.pors_height = pors_height;
        self.k = k;
        self.z = z;
        self.s = s;
        self.m_max = m_max;
        self
    }
}

// SPEC §4.2 reserves a paramId field without assigning profile IDs.
pub const S1_20_160: Params<20> = Params {
    name: "S1-20-160",
    id: 1,
    xmss_height: 15,
    pors_height: 16,
    k: 12,
    z: 14,
    w: 64,
    l: 27,
    s: 1210,
    m_max: 131,
};

pub const S1_20_160_M127: Params<20> = S1_20_160.with_m_max("S1-20-160-m127", 127);
pub const S1_20_160_M125: Params<20> = S1_20_160.with_m_max("S1-20-160-m125", 125);
pub const S1_20_160_M124: Params<20> = S1_20_160.with_m_max("S1-20-160-m124", 124);
pub const S1_20_160_M123: Params<20> = S1_20_160.with_m_max("S1-20-160-m123", 123);

pub const S1_20_134: Params<20> = Params {
    name: "S1-20-134",
    id: 2,
    xmss_height: 14,
    pors_height: 16,
    k: 10,
    z: 14,
    w: 64,
    l: 27,
    s: 1210,
    m_max: 107,
};

pub const S1_16_128: Params<16> = Params {
    name: "S1-16-128",
    id: 3,
    xmss_height: 14,
    pors_height: 16,
    k: 10,
    z: 14,
    w: 64,
    l: 22,
    s: 1000,
    m_max: 107,
};

pub const S1_20_160_STARK: Params<20> = Params {
    name: "S1-20-160-STARK",
    id: 4,
    xmss_height: 15,
    pors_height: 16,
    k: 12,
    z: 14,
    w: 64,
    l: 27,
    s: 1243,
    m_max: 131,
};

pub const S1_20_160_BALANCED: Params<20> = Params {
    name: "S1-20-160-BALANCED",
    id: 5,
    xmss_height: 16,
    pors_height: 15,
    k: 14,
    z: 12,
    w: 64,
    l: 27,
    s: 1250,
    m_max: 134,
};

pub const S1_20_160L_FAST: Params<20> = Params {
    name: "S1-20-160L-FAST",
    id: 6,
    xmss_height: 16,
    pors_height: 14,
    k: 16,
    z: 12,
    w: 64,
    l: 27,
    s: 1255,
    m_max: 135,
};

pub const S1_20_160L_TIGHT: Params<20> = Params {
    name: "S1-20-160L-TIGHT",
    id: 7,
    xmss_height: 16,
    pors_height: 16,
    k: 12,
    z: 14,
    w: 64,
    l: 27,
    s: 1241,
    m_max: 129,
};

/// Unified EVM + L0-STARK profile. Keep the full row visible to the hygiene checker.
pub const S1_20_160_V2: Params<20> = Params {
    name: "S1-20-160-V2",
    id: 8,
    xmss_height: 15,
    pors_height: 18,
    k: 11,
    z: 2,
    w: 64,
    l: 27,
    s: 1215,
    m_max: 121,
};

const _: () = assert!(S1_20_160_V2.short_chains() == 2);

#[cfg(test)]
pub(crate) const TEST_CAPPED_ID: u8 = 0xfd;

#[cfg(test)]
pub(crate) const TEST: Params<16> = Params {
    name: "test",
    id: 0xff,
    xmss_height: 4,
    pors_height: 8,
    k: 4,
    z: 4,
    w: 64,
    l: 4,
    s: 126,
    m_max: 20,
};
