// SPDX-License-Identifier: MIT
//! Parameter sets for the SHA-256 layout-v2 profiles (`n = 20` bytes).

use crate::layout::N;

pub(crate) const MAX_K: usize = 16;
pub(crate) const MAX_L: usize = 27;
pub(crate) const WOTS_MAX_STEPS: u32 = 63;
pub const R_LEN: usize = 16;
pub const SIGNATURE_HEADER_LEN: usize = R_LEN + 4 + 3;
pub(crate) const CTR_W_MAX: u32 = 0xff_ffff;

/// One profile. `top_height == 0` is the single-tree scheme (`d = 1`);
/// otherwise a top XMSS tree of that height certifies `2^top_height` bottom
/// trees of height `xmss_height` (`d = 2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Params {
    pub(crate) name: &'static str,
    pub(crate) id: u8,
    pub(crate) top_height: u8,
    pub(crate) xmss_height: u8,
    pub(crate) pors_height: u8,
    pub(crate) k: usize,
    pub(crate) z: u8,
    pub(crate) w: u8,
    pub(crate) l: usize,
    pub(crate) s: u16,
    pub(crate) m_max: usize,
}

impl Params {
    pub const fn name(self) -> &'static str {
        self.name
    }

    pub const fn id(self) -> u8 {
        self.id
    }

    /// Number of XMSS layers `d`.
    pub const fn layers(self) -> u8 {
        if self.top_height > 0 { 2 } else { 1 }
    }

    pub const fn top_height(self) -> u8 {
        self.top_height
    }

    /// Height of the tree that signs PORS roots (the only tree when `d = 1`).
    pub const fn xmss_height(self) -> u8 {
        self.xmss_height
    }

    /// Hypertree height `h`: the signature picks one of `2^h` leaves.
    pub const fn total_height(self) -> u8 {
        self.top_height + self.xmss_height
    }

    /// Height of the tree built by keygen and cached by the signer.
    pub const fn outer_height(self) -> u8 {
        if self.top_height > 0 {
            self.top_height
        } else {
            self.xmss_height
        }
    }

    /// Soft signature budget at the design leaf load `Q / 2^h = 1/16`.
    pub const fn q_max(self) -> u64 {
        1 << (self.total_height() - 4)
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

    pub const fn top_digit_cap(self) -> usize {
        if self.id == S1_20_160_V2_SHA2.id {
            3
        } else {
            self.l
        }
    }

    /// Number of trailing WOTS+C chains narrowed to radix `w/2 = 32`
    /// (`step = 32..62`, exact 160-bit WOTS+C digest `25*6 + 2*5 = 160`).
    pub const fn short_chains(self) -> usize {
        match self.id {
            9..=11 => {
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

    /// Bitmask OR-ed into big-endian `state[4]` (bytes 16..20 of `D_w`) to force
    /// bit 5 of trailing short chains (digits 25 and 26 -> bits 105 and 99).
    #[inline]
    pub const fn digest_state4_mask(self) -> u32 {
        if self.short_chains() == 2 {
            0x0000_0208
        } else {
            0
        }
    }

    pub const fn m_max(self) -> usize {
        self.m_max
    }

    pub const fn signature_len(self, auth_nodes: usize) -> usize {
        let bottom =
            SIGNATURE_HEADER_LEN + N * (self.k + auth_nodes + self.l + self.xmss_height as usize);
        if self.top_height > 0 {
            // Second layer: ctrW, the WOTS+C chain values, and the top path.
            bottom + 3 + N * (self.l + self.top_height as usize)
        } else {
            bottom
        }
    }

    pub const fn max_signature_len(self) -> usize {
        self.signature_len(self.m_max)
    }

    /// Compressions of the WOTS+C public-key hash after the key midstate.
    pub const fn wots_pk_blocks(self) -> u64 {
        // ADRS (3 words), the chain ends, one padding word, two length words.
        (3 + 5 * self.l + 3).div_ceil(16) as u64
    }

    /// Exact compressions for one WOTS+C public key: `l` secrets,
    /// `l·(w−1) - 32·short_chains` chain steps, and the public-key hash.
    pub const fn wots_leaf_blocks(self) -> u64 {
        self.l as u64 * self.w as u64 - 32 * self.short_chains() as u64 + self.wots_pk_blocks()
    }

    /// Exact compressions for an XMSS (sub)tree of `2^height` leaves.
    pub const fn tree_blocks(self, height: u8) -> u64 {
        (self.wots_leaf_blocks() << height) + (1 << height) - 1
    }

    /// Exact compressions for keygen, including the key-context block.
    pub const fn keygen_blocks(self) -> u64 {
        1 + self.tree_blocks(self.outer_height())
    }

    /// Exact compressions for the PORS tree of one signature: a secret and a
    /// leaf hash per leaf, plus the internal nodes.
    pub const fn pors_tree_blocks(self) -> u64 {
        (3 << self.pors_height) - 1
    }
}

const fn checked(params: Params) -> Params {
    assert!(params.w == 64 && params.l <= MAX_L && params.k <= MAX_K);
    assert!(params.z <= 16 && params.pors_height <= 18);
    assert!(params.total_height() >= 4 && params.total_height() <= 25);
    // H_msg yields z zero bits, k PORS indices, and the hypertree leaf.
    let bits =
        params.z as usize + params.k * params.pors_height as usize + params.total_height() as usize;
    assert!(bits <= 256);
    params
}

/// SPEC `S1-20-160` parameters (paramId 1) on the SHA-256 v2 layout.
pub const S1_20_160: Params = checked(Params {
    name: "S1-20-160",
    id: 1,
    top_height: 0,
    xmss_height: 15,
    pors_height: 16,
    k: 12,
    z: 14,
    w: 64,
    l: 27,
    s: 1210,
    m_max: 131,
});

/// `S1-20-160-BALANCED` parameters (paramId 5) on the SHA-256 v2 layout.
pub const S1_20_160_BALANCED: Params = checked(Params {
    name: "S1-20-160-BALANCED",
    id: 5,
    top_height: 0,
    xmss_height: 16,
    pors_height: 15,
    k: 14,
    z: 12,
    w: 64,
    l: 27,
    s: 1250,
    m_max: 134,
});

/// Two-layer high-budget profile of design note 09 §A.4: the `S1-20-160`
/// PORS and WOTS+C constants under a top tree of height 12 over bottom trees
/// of height 8. `h = 20` keeps the leaf load at 1/16 for `Q = 65,536`.
pub const S1_20_160_D2: Params = checked(Params {
    name: "S1-20-160-D2",
    id: 8,
    top_height: 12,
    xmss_height: 8,
    pors_height: 16,
    k: 12,
    z: 14,
    w: 64,
    l: 27,
    s: 1210,
    m_max: 131,
});

/// Unified v2 off-chain high-budget profile (`d = 2, h = 14 + 6, Q = 65,536`):
/// mixed-radix `25×w=64 + 2×w=32` (`S_packed = 882`, `S_eff = 818`, `E[ctrW] = 235`)
/// cuts keygen/bottom rebuilds by `-3.68%` and verify by `-3.36%` at `160 / 153.49 / 147.89` security.
pub const S1_20_160_V2_D2: Params = checked(Params {
    name: "S1-20-160-V2-D2",
    id: 9,
    top_height: 14,
    xmss_height: 6,
    pors_height: 15,
    k: 15,
    z: 4,
    w: 64,
    l: 27,
    s: 882,
    m_max: 130,
});

/// Compact unified v2 off-chain `d = 2` profile (`h = 13 + 7, Q = 65,536`):
/// mixed-radix `25×w=64 + 2×w=32` (`S_packed = 882`, `S_eff = 818`),
/// `4,346 B` max sig, `327 KB` full top cache, `160 / 153.39 / 148.34` security.
pub const S1_20_160_V2_D2C: Params = checked(Params {
    name: "S1-20-160-V2-D2C",
    id: 10,
    top_height: 13,
    xmss_height: 7,
    pors_height: 16,
    k: 13,
    z: 6,
    w: 64,
    l: 27,
    s: 882,
    m_max: 129,
});

/// Unified v2 EVM+STARK parameter shape (`h = 15, H = 18, k = 11, z = 2, m_max = 121, S = 1215, top digit cap = 3`)
/// instantiated on the single-block SHA-256 v2 layout.
pub const S1_20_160_V2_SHA2: Params = checked(Params {
    name: "S1-20-160-V2-SHA2",
    id: 11,
    top_height: 0,
    xmss_height: 15,
    pors_height: 18,
    k: 11,
    z: 2,
    w: 64,
    l: 27,
    s: 1215,
    m_max: 121,
});

const _: () = {
    assert!(S1_20_160_V2_D2.digest_state4_mask() != 0);
    assert!(S1_20_160_V2_D2C.digest_state4_mask() != 0);
    assert!(S1_20_160_V2_SHA2.digest_state4_mask() != 0);
};

#[cfg(test)]
pub(crate) const TEST: Params = checked(Params {
    name: "test",
    id: 0xfe,
    top_height: 0,
    xmss_height: 4,
    pors_height: 8,
    k: 4,
    z: 4,
    w: 64,
    l: 4,
    s: 126,
    m_max: 20,
});

#[cfg(test)]
pub(crate) const TEST_D2: Params = checked(Params {
    name: "test-d2",
    id: 0xfd,
    top_height: 3,
    xmss_height: 2,
    pors_height: 8,
    k: 4,
    z: 4,
    w: 64,
    l: 4,
    s: 126,
    m_max: 20,
});
