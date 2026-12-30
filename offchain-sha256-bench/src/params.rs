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
