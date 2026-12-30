// SPDX-License-Identifier: MIT

use super::*;
use crate::layout::{block_seed, context_block, derive_p, key_tag};
use crate::params::{TEST, TEST_D2};
use crate::tree::CACHE_HEADER_LEN;

const CALL: Call<'static> = Call {
    chain_id: 1,
    account: [0x22; 20],
    nonce: 7,
    valid_until: 0,
    to: [0x33; 20],
    value: 0,
    data: b"test call",
};

fn rekey() -> Rekey {
    Rekey {
        account: CALL.account,
        new_epoch: 3,
        config: std::array::from_fn(|i| Slot {
            root: [0xa0 + i as u8; 20],
            key_tag: 12 + i as u32,
        }),
    }
}

fn spec(params: Params) -> KeySpec {
    KeySpec {
        params,
        seed: std::array::from_fn(|i| 0x51 + 3 * i as u8),
        p: derive_p(&[0x11; 20], &[0x42; 32]),
        key_tag: key_tag(1, 0).unwrap(),
    }
}

/// The specification of every hash: plain SHA-256 over the byte string
/// `B0 ‖ ADRS ‖ payload`, computed by the portable byte-oriented digest.
fn reference(ctx: &KeyContext, adrs: Adrs, payload: &[u8]) -> [u8; 32] {
    let mut message = context_block(&ctx.p, ctx.key_tag, ctx.params.id()).to_vec();
    message.extend_from_slice(&adrs.to_bytes());
    message.extend_from_slice(payload);
    sha256::digest(Backend::Portable, &message)
}

fn reference_node(ctx: &KeyContext, adrs: Adrs, payload: &[u8]) -> [u8; N] {
    let mut node = [0u8; N];
    node.copy_from_slice(&reference(ctx, adrs, payload)[..N]);
    node
}

/// Byte-level WOTS+C public key: one generic SHA-256 call per hash.
fn reference_wots_pk(ctx: &KeyContext, seed: &[u8; 32], layer: u8, instance: u32) -> [u8; N] {
    let params = ctx.params;
    let mut ends = Vec::new();
    for chain in 0..params.l() as u32 {
        let at = |domain: Domain, step: u8| Adrs {
            node_idx: chain,
            step,
            ..Adrs::new(domain, layer, instance)
        };
        let mut value = reference_node(ctx, at(Domain::SkWots, 0), seed);
        for step in params.chain_start(chain as usize)..params.w() - 1 {
            value = reference_node(ctx, at(Domain::WotsHash, step), &value);
        }
        ends.extend_from_slice(&value);
    }
    reference_node(ctx, Adrs::new(Domain::WotsPk, layer, instance), &ends)
}

/// Byte-level XMSS root of one tree.
fn reference_root(ctx: &KeyContext, seed: &[u8; 32], id: TreeId) -> [u8; N] {
    let mut level: Vec<[u8; N]> = (0..1u32 << id.height)
        .map(|leaf| reference_wots_pk(ctx, seed, id.layer, id.instance(leaf)))
        .collect();
    for height in 1..=id.height {
        level = level
            .chunks(2)
            .enumerate()
            .map(|(i, pair)| {
                let adrs = Adrs {
                    node_idx: i as u32,
                    height,
                    ..id.node()
                };
                reference_node(ctx, adrs, &[pair[0], pair[1]].concat())
            })
            .collect();
    }
    level[0]
}

#[test]
fn profile_sizes_budgets_and_exact_block_counts() {
    assert_eq!(S1_20_160.max_signature_len(), 3723);
    assert_eq!(S1_20_160_BALANCED.max_signature_len(), 3843);
    assert_eq!(S1_20_160_D2.max_signature_len(), 4366);
    // Design note 09 §A.4: the second layer costs 643 bytes.
    assert_eq!(
        S1_20_160_D2.max_signature_len() - S1_20_160.max_signature_len(),
        643
    );
    assert_eq!(
        [
            S1_20_160.q_max(),
            S1_20_160_BALANCED.q_max(),
            S1_20_160_D2.q_max()
        ],
        [2_048, 4_096, 65_536]
    );
    assert_eq!(
        [
            S1_20_160.layers(),
            S1_20_160_BALANCED.layers(),
            S1_20_160_D2.layers()
        ],
        [1, 1, 2]
    );

    // One compression per chain step: 27 secrets, 27·63 steps, 9 for the key.
    assert_eq!(S1_20_160.wots_leaf_blocks(), 1_737);
    assert_eq!(S1_20_160.keygen_blocks(), 56_950_784);
    assert_eq!(S1_20_160_BALANCED.keygen_blocks(), 113_901_568);
    assert_eq!(S1_20_160_D2.keygen_blocks(), 7_118_848);
    // Layout v1 needed 113,639,422 and 227,278,846 compressions.
    assert!(2 * S1_20_160.keygen_blocks() < 113_639_422 + 270_000);
    assert!(2 * S1_20_160_BALANCED.keygen_blocks() < 227_278_846 + 530_000);
    assert_eq!(S1_20_160.pors_tree_blocks(), 196_607);
    assert_eq!(S1_20_160_BALANCED.pors_tree_blocks(), 98_303);
    // A bottom tree of the two-layer profile, rebuilt for every signature.
    assert_eq!(S1_20_160_D2.tree_blocks(8), 444_927);
}

#[test]
fn single_block_layout_is_plain_sha256_of_context_adrs_payload() {
    for backend in [Backend::Auto, Backend::Portable] {
        let ctx = KeyContext::new(S1_20_160_BALANCED, [0x5a; 20], 0x0102_0304, backend);
        let adrs = Adrs {
            domain: Domain::WotsHash,
            layer: 1,
            instance: 0x000f_edcb,
            node_idx: 0x0001_a2b3,
            height: 9,
            step: 61,
        };
        let left: Node = [
            0x0102_0304,
            0x0506_0708,
            0x090a_0b0c,
            0x0d0e_0f10,
            0x1112_1314,
        ];
        let right: Node = [
            0xa1a2_a3a4,
            0xa5a6_a7a8,
            0xa9aa_abac,
            0xadae_afb0,
            0xb1b2_b3b4,
        ];
        let seed: [u8; 32] = std::array::from_fn(|i| 0xc0 + i as u8);
        let hashes = &mut HashCounter::new();

        // Chain step and PORS leaf: ADRS ‖ value.
        assert_eq!(
            node_bytes(&ctx.th1(adrs, &left, hashes)),
            reference_node(&ctx, adrs, &node_bytes(&left))
        );
        assert_eq!(
            node_bytes(&ctx.chain(Adrs { step: 0, ..adrs }, left, 61, 1, hashes)),
            reference_node(&ctx, adrs, &node_bytes(&left))
        );
        // Merkle node: ADRS ‖ left ‖ right.
        let both = [node_bytes(&left), node_bytes(&right)].concat();
        assert_eq!(
            node_bytes(&ctx.th2(adrs, &left, &right, hashes)),
            reference_node(&ctx, adrs, &both)
        );
        let mut parents = [[0u32; 5]; 5];
        let children: Vec<Node> = (0..10).map(|i| [i, i + 1, i + 2, i + 3, i + 4]).collect();
        ctx.parents(adrs, 7, &children, &mut parents, hashes);
        for (i, parent) in parents.iter().enumerate() {
            let pair = [
                node_bytes(&children[2 * i]),
                node_bytes(&children[2 * i + 1]),
            ]
            .concat();
            let at = Adrs {
                node_idx: 7 + i as u32,
                ..adrs
            };
            assert_eq!(node_bytes(parent), reference_node(&ctx, at, &pair));
        }
        // Secret derivation: ADRS ‖ sk_seed, with the seed last.
        assert_eq!(
            node_bytes(&ctx.secret(adrs, &seed_words(&seed), hashes)),
            reference_node(&ctx, adrs, &seed)
        );
        // Everything above was one compression per hash.
        assert_eq!(hashes.blocks(), 1 + 1 + 1 + 5 + 1);

        // H_msg: ADRS ‖ μ ‖ ctrF.
        let mu: State = std::array::from_fn(|i| 0x0f1e_2d3c ^ (i as u32 * 0x0101_0101));
        let mut payload = sha256::state_bytes(&mu).to_vec();
        payload.extend_from_slice(&0x89ab_cdefu32.to_be_bytes());
        let before = hashes.blocks();
        assert_eq!(
            sha256::state_bytes(&ctx.hash_state(&h_msg_block(&mu, 0x89ab_cdef), hashes)),
            reference(&ctx, Adrs::new(Domain::HMsg, 0, 0), &payload)
        );
        // WOTS+C digest: ADRS ‖ root ‖ ctrW.
        let digest_adrs = Adrs::new(Domain::WotsDigest, 1, 0x0abc);
        let mut payload = node_bytes(&left).to_vec();
        payload.extend_from_slice(&[0x12, 0x34, 0x56]);
        assert_eq!(
            sha256::state_bytes(&ctx.hash_state(
                &wots::digest_block(digest_adrs.words(), &left, 0x12_3456),
                hashes
            )),
            reference(&ctx, digest_adrs, &payload)
        );
        assert_eq!(hashes.blocks() - before, 2);

        // WOTS+C public key: ADRS ‖ 27 chain ends, nine compressions.
        let ends: Vec<Node> = (0..27).map(|i| [i, !i, i * 3, i ^ 0x55aa, 7]).collect();
        let bytes: Vec<u8> = ends.iter().flat_map(node_bytes).collect();
        let before = hashes.blocks();
        assert_eq!(
            node_bytes(&wots::compress(&ctx, 1, 0x0abc, &ends, hashes)),
            reference_node(&ctx, Adrs::new(Domain::WotsPk, 1, 0x0abc), &bytes)
        );
        assert_eq!(hashes.blocks() - before, 9);

        // Variable-length hashes (μ and PRF_R) use the same prefix.
        for len in [0, 1, 43, 44, 52, 100, 131] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let (head, tail) = data.split_at(len / 2);
            assert_eq!(
                sha256::state_bytes(&ctx.digest(adrs, &[head, tail], hashes)),
                reference(&ctx, adrs, &data)
            );
        }
    }
}

#[test]
fn keygen_root_matches_byte_level_reference() {
    for (params, workers) in [
        (TEST, Workers::One),
        (TEST, Workers::Four),
        (TEST_D2, Workers::One),
        (TEST_D2, Workers::Eight),
    ] {
        let spec = spec(params);
        let mut hashes = HashCounter::new();
        let key = keygen(&spec, CacheTier::Full, workers, &mut hashes);
        let ctx = KeyContext::new(params, spec.p, spec.key_tag, Backend::Portable);
        // The public key depends only on the outer tree: for d = 2 that is
        // the top tree, whose leaves are layer-1 WOTS+C keys.
        assert_eq!(
            key.public_key().root(),
            reference_root(&ctx, &spec.seed, outer_tree(&params))
        );
        assert_eq!(hashes.blocks(), params.keygen_blocks());
    }
}

#[test]
fn armv8_and_portable_backends_are_bit_identical() {
    let rekey = rekey();
    for params in [TEST, TEST_D2] {
        let spec = spec(params);
        let mut auto_blocks = HashCounter::new();
        let mut portable_blocks = HashCounter::new();
        let auto = keygen_on(&spec, 0, Workers::One, Backend::Auto, &mut auto_blocks);
        let portable = keygen_on(
            &spec,
            0,
            Workers::One,
            Backend::Portable,
            &mut portable_blocks,
        );
        assert_eq!(auto.public_key().root(), portable.public_key().root());
        assert_eq!(auto_blocks, portable_blocks);

        let call = sign_call(&auto, &CALL, Workers::One, &mut auto_blocks).unwrap();
        let other = sign_call(&portable, &CALL, Workers::One, &mut portable_blocks).unwrap();
        assert_eq!(call, other);
        let rotation = sign_rekey(&auto, &rekey, Workers::One, &mut auto_blocks).unwrap();
        let other = sign_rekey(&portable, &rekey, Workers::One, &mut portable_blocks).unwrap();
        assert_eq!(rotation, other);
        // Final batches can add 0..=17 blocks at 18 lanes and 0..=3 at 4 lanes.
        // Both batch sizes start at the same counter on each 36-counter boundary,
        // so the maximum difference is 18 - 2 = 16 blocks.
        // Call and rekey each search ctrF once and ctrW once per layer.
        let searches = 2 * (1 + u64::from(params.layers()));
        assert!(auto_blocks.blocks() + 3 * searches >= portable_blocks.blocks());
        assert!(auto_blocks.blocks() <= portable_blocks.blocks() + 16 * searches);

        // Each backend verifies the other's signatures with equal work.
        let mut auto_verify = HashCounter::new();
        let mut portable_verify = HashCounter::new();
        assert_eq!(
            verify_call(&portable.public_key(), &CALL, &call, &mut portable_verify),
            Ok(())
        );
        assert_eq!(
            verify_call(&auto.public_key(), &CALL, &call, &mut auto_verify),
            Ok(())
        );
        assert_eq!(
            verify_rekey(
                &portable.public_key(),
                &rekey,
                &rotation,
                &mut portable_verify
            ),
            Ok(())
        );
        assert_eq!(
            verify_rekey(&auto.public_key(), &rekey, &rotation, &mut auto_verify),
            Ok(())
        );
        assert_eq!(auto_verify, portable_verify);
    }
}

#[test]
fn one_four_and_eight_workers_are_deterministic() {
    let rekey = rekey();
    for params in [TEST, TEST_D2] {
        let spec = spec(params);
        let mut expected = None;
        for workers in [Workers::One, Workers::Four, Workers::Eight] {
            let mut hashes = HashCounter::new();
            let key = keygen(&spec, CacheTier::Full, workers, &mut hashes);
            assert_eq!(hashes.blocks(), params.keygen_blocks());
            let public = key.public_key();
            let call = sign_call(&key, &CALL, workers, &mut hashes).unwrap();
            let rotation = sign_rekey(&key, &rekey, workers, &mut hashes).unwrap();
            assert_eq!(verify_call(&public, &CALL, &call, &mut hashes), Ok(()));
            assert_eq!(
                verify_rekey(&public, &rekey, &rotation, &mut hashes),
                Ok(())
            );
            // Signing writes no state: signing again gives the same bytes.
            assert_eq!(sign_call(&key, &CALL, workers, &mut hashes).unwrap(), call);
            let run = (public.root(), call, rotation);
            assert_eq!(*expected.get_or_insert(run.clone()), run);
        }
    }
}

#[test]
fn every_cache_tier_signs_identically_and_restores_against_the_root() {
    for params in [TEST, TEST_D2] {
        let spec = spec(params);
        let height = params.outer_height();
        let full = keygen(
            &spec,
            CacheTier::Full,
            Workers::One,
            &mut HashCounter::new(),
        );
        let public = full.public_key();
        let expected = sign_call(&full, &CALL, Workers::One, &mut HashCounter::new()).unwrap();
        assert_eq!(full.cache_cut(), 0);
        assert!(full.with_cache_cut(height + 1).is_none());

        for cut in 0..=height {
            let stored = tree::stored_len(height, cut);
            for workers in [Workers::One, Workers::Four] {
                // Built directly at this tier: same root and the same work.
                let mut hashes = HashCounter::new();
                let direct = keygen_on(&spec, cut, workers, Backend::Auto, &mut hashes);
                assert_eq!(hashes.blocks(), params.keygen_blocks());
                assert_eq!(direct.public_key().root(), public.root());
                assert_eq!((direct.cache_cut(), direct.cache_bytes()), (cut, stored));
                let mut sign_blocks = HashCounter::new();
                assert_eq!(
                    sign_call(&direct, &CALL, workers, &mut sign_blocks).unwrap(),
                    expected
                );
                // A larger cache cannot be recovered from a smaller one.
                assert!(direct.with_cache_cut(cut.wrapping_sub(1)).is_none());
            }

            // Derived from the full cache.
            let derived = full.with_cache_cut(cut).unwrap();
            assert_eq!(
                sign_call(&derived, &CALL, Workers::One, &mut HashCounter::new()).unwrap(),
                expected
            );

            // Exported, sealed, unsealed, and restored with no keygen.
            let blob = derived.export_cache();
            assert_eq!(blob.len(), CACHE_HEADER_LEN + stored);
            let mut sealed = blob.clone();
            cache_cipher(&spec, &mut sealed);
            assert_ne!(sealed, blob);
            cache_cipher(&spec, &mut sealed);
            assert_eq!(sealed, blob);

            let mut hashes = HashCounter::new();
            let restored = restore(&spec, public.root(), &blob, &mut hashes).unwrap();
            let seed_check = if cut == 0 {
                params.wots_leaf_blocks()
            } else {
                0
            };
            assert_eq!(hashes.blocks(), (1 << (height - cut)) - 1 + seed_check);
            assert_eq!(restored.cache_cut(), cut);
            assert_eq!(
                sign_call(&restored, &CALL, Workers::Four, &mut hashes).unwrap(),
                expected
            );

            // Any altered node byte fails authentication against the root.
            let hashes = &mut HashCounter::new();
            for position in CACHE_HEADER_LEN..blob.len() {
                let mut bad = blob.clone();
                bad[position] ^= 0x80;
                assert_eq!(
                    restore(&spec, public.root(), &bad, hashes).err(),
                    Some(Error::CacheMismatch),
                    "cut {cut}, byte {position}"
                );
            }
            // A header for another key, tier, or length is refused outright.
            for position in 0..CACHE_HEADER_LEN {
                let mut bad = blob.clone();
                bad[position] ^= 0x01;
                assert_eq!(
                    restore(&spec, public.root(), &bad, hashes).err(),
                    Some(Error::InvalidCache),
                    "cut {cut}, header byte {position}"
                );
            }
            assert_eq!(
                restore(&spec, public.root(), &blob[..blob.len() - 1], hashes).err(),
                Some(Error::InvalidCache)
            );
            let other_key = KeySpec {
                key_tag: spec.key_tag + 1,
                ..spec
            };
            assert_eq!(
                restore(&other_key, public.root(), &blob, hashes).err(),
                Some(Error::InvalidCache)
            );

            let wrong_seed = KeySpec {
                seed: [0; 32],
                ..spec
            };
            match restore(&wrong_seed, public.root(), &blob, hashes) {
                Err(error) => assert_eq!((error, cut), (Error::CacheMismatch, 0)),
                Ok(key) => {
                    assert_ne!(cut, 0);
                    assert_eq!(
                        sign_call(&key, &CALL, Workers::One, hashes).err(),
                        Some(Error::CacheMismatch)
                    );
                }
            }

            // A valid cache under the wrong root is caught on load when it
            // holds nodes, and by the rebuilt subtree root when it does not.
            let mut wrong_root = public.root();
            wrong_root[N - 1] ^= 1;
            match restore(&spec, wrong_root, &blob, hashes) {
                Err(error) => assert_eq!((error, cut < height), (Error::CacheMismatch, true)),
                Ok(key) => {
                    assert_eq!(cut, height);
                    assert_eq!(
                        sign_call(&key, &CALL, Workers::One, hashes).err(),
                        Some(Error::CacheMismatch)
                    );
                }
            }
        }
    }
}

#[test]
fn production_tiers_have_the_documented_cuts() {
    for (params, cuts) in [
        (S1_20_160, [0, 2, 5, 15]),
        (S1_20_160_BALANCED, [0, 3, 6, 16]),
        (S1_20_160_D2, [0, 0, 2, 12]),
    ] {
        for (tier, cut) in CacheTier::ALL.into_iter().zip(cuts) {
            assert_eq!(tier.cut(params.outer_height()), cut, "{}", params.name());
        }
    }
}

#[test]
fn signatures_bind_action_key_and_every_byte() {
    let rekey = rekey();
    let hashes = &mut HashCounter::new();
    let key = keygen(&spec(TEST), CacheTier::Full, Workers::One, hashes);
    let public = key.public_key();
    let sig = sign_call(&key, &CALL, Workers::One, hashes).unwrap();
    assert_eq!(verify_call(&public, &CALL, &sig, hashes), Ok(()));
    let rotation = sign_rekey(&key, &rekey, Workers::One, hashes).unwrap();
    assert_eq!(verify_rekey(&public, &rekey, &rotation, hashes), Ok(()));

    assert!(verify_rekey(&public, &rekey, &sig, hashes).is_err());
    assert!(verify_call(&public, &CALL, &rotation, hashes).is_err());
    assert!(verify_call(&public, &Call { nonce: 8, ..CALL }, &sig, hashes).is_err());
    let other_chain = Call {
        chain_id: 2,
        ..CALL
    };
    assert!(verify_call(&public, &other_chain, &sig, hashes).is_err());

    let mut extra = sig.clone();
    extra.push(0);
    assert_eq!(
        verify_call(&public, &CALL, &extra, hashes),
        Err(Error::WrongLength)
    );
    assert_eq!(
        verify_call(&public, &CALL, &sig[..sig.len() - 1], hashes),
        Err(Error::WrongLength)
    );
    assert_eq!(
        verify_call(&public, &CALL, &sig[..10], hashes),
        Err(Error::WrongLength)
    );
    for position in 0..sig.len() {
        let mut changed = sig.clone();
        changed[position] ^= 1;
        assert!(
            verify_call(&public, &CALL, &changed, hashes).is_err(),
            "byte {position}"
        );
    }

    // Another generation or slot of the same seed is a different key, and
    // so is the same seed under another account's P.
    let base = spec(TEST);
    for other in [
        KeySpec {
            key_tag: key_tag(1, 1).unwrap(),
            ..base
        },
        KeySpec {
            key_tag: key_tag(2, 0).unwrap(),
            ..base
        },
        KeySpec {
            p: derive_p(&[0x11; 20], &[0x43; 32]),
            ..base
        },
    ] {
        let other = keygen(&other, CacheTier::Full, Workers::One, hashes).public_key();
        assert_ne!(other.root(), public.root());
        assert!(verify_call(&other, &CALL, &sig, hashes).is_err());
        // The honest root under the wrong context does not verify either.
        let mixed = PublicKey::new(TEST, other.p(), other.key_tag(), public.root());
        assert!(verify_call(&mixed, &CALL, &sig, hashes).is_err());
    }

    // A noncanonical REKEY configuration is refused by signer and verifier.
    let mut duplicate = rekey;
    duplicate.config[1].root = duplicate.config[0].root;
    assert_eq!(
        sign_rekey(&key, &duplicate, Workers::One, hashes).err(),
        Some(Error::InvalidConfig)
    );
    assert!(verify_rekey(&public, &duplicate, &rotation, hashes).is_err());
}

#[test]
fn two_layer_roundtrip_and_negative_rejections() {
    let rekey = rekey();
    let params = TEST_D2;
    let hashes = &mut HashCounter::new();
    let key = keygen(&spec(params), CacheTier::Full, Workers::One, hashes);
    let public = key.public_key();
    let n = N;
    // Offsets of the second layer inside a signature with `m` Octopus nodes.
    let offsets = |m: usize| {
        let bottom_path = SIGNATURE_HEADER_LEN + n * (params.k() + m + params.l());
        let ctr_w1 = bottom_path + n * usize::from(params.xmss_height());
        let chains1 = ctr_w1 + 3;
        let top_path = chains1 + n * params.l();
        (bottom_path, ctr_w1, chains1, top_path)
    };

    // Distinct messages land on distinct bottom trees and leaves.
    let mut first_bytes = std::collections::BTreeSet::new();
    for nonce in 0..24 {
        let call = Call { nonce, ..CALL };
        let workers = if nonce % 2 == 0 {
            Workers::One
        } else {
            Workers::Four
        };
        let sig = sign_call(&key, &call, workers, hashes).unwrap();
        let m = (sig.len() - params.signature_len(0)) / n;
        assert_eq!(sig.len(), params.signature_len(m));
        assert!(m <= params.m_max());
        assert_eq!(verify_call(&public, &call, &sig, hashes), Ok(()));
        // The same message signs to the same bytes on any worker count.
        assert_eq!(sign_call(&key, &call, Workers::Eight, hashes).unwrap(), sig);
        let (.., chains1, _) = offsets(m);
        first_bytes.insert(sig[chains1..chains1 + n].to_vec());
    }
    // Eight bottom trees exist; 24 messages reach more than one of them.
    assert!(first_bytes.len() > 1 && first_bytes.len() <= 8);

    let sig = sign_call(&key, &CALL, Workers::One, hashes).unwrap();
    let m = (sig.len() - params.signature_len(0)) / n;
    let (bottom_path, ctr_w1, chains1, top_path) = offsets(m);
    assert_eq!(top_path + n * usize::from(params.top_height()), sig.len());

    // Every byte of every region is bound: header, PORS, both WOTS+C
    // layers, both counters, and both authentication paths.
    for position in 0..sig.len() {
        let mut bad = sig.clone();
        bad[position] ^= 0x01;
        assert!(
            verify_call(&public, &CALL, &bad, hashes).is_err(),
            "byte {position}"
        );
    }
    for (region, position, expected) in [
        ("bottom path", bottom_path, Error::WrongWotsSum),
        ("top chain value", chains1 + 5, Error::WrongRoot),
        ("top path", top_path + 1, Error::WrongRoot),
        ("last byte", sig.len() - 1, Error::WrongRoot),
    ] {
        let mut bad = sig.clone();
        bad[position] ^= 0x40;
        // A changed bottom root changes the layer-1 digits, which almost
        // always breaks the target sum before the root comparison.
        let result = verify_call(&public, &CALL, &bad, hashes);
        assert!(
            result == Err(expected) || result == Err(Error::WrongRoot),
            "{region}: {result:?}"
        );
    }
    // The layer-1 counter is ground: a different one misses the target sum
    // or yields different digits.
    let mut bad = sig.clone();
    bad[ctr_w1 + 2] ^= 0x01;
    assert!(verify_call(&public, &CALL, &bad, hashes).is_err());

    // Truncation, extension, and removal of the second layer are rejected.
    let mut extra = sig.clone();
    extra.push(0);
    assert_eq!(
        verify_call(&public, &CALL, &extra, hashes),
        Err(Error::WrongLength)
    );
    assert_eq!(
        verify_call(&public, &CALL, &sig[..sig.len() - 1], hashes),
        Err(Error::WrongLength)
    );
    assert_eq!(
        verify_call(&public, &CALL, &sig[..ctr_w1], hashes),
        Err(Error::WrongLength)
    );

    // Wrong message, wrong action, and wrong key.
    assert!(verify_call(&public, &Call { nonce: 8, ..CALL }, &sig, hashes).is_err());
    assert!(verify_rekey(&public, &rekey, &sig, hashes).is_err());
    let rotation = sign_rekey(&key, &rekey, Workers::Four, hashes).unwrap();
    assert_eq!(verify_rekey(&public, &rekey, &rotation, hashes), Ok(()));
    assert!(verify_call(&public, &CALL, &rotation, hashes).is_err());
    let other_spec = KeySpec {
        seed: [9; 32],
        ..spec(params)
    };
    let other = keygen(&other_spec, CacheTier::Full, Workers::One, hashes).public_key();
    assert!(verify_call(&other, &CALL, &sig, hashes).is_err());

    // The single-layer profile with the same seed is a different key, and a
    // two-layer signature does not parse under it.
    let single = keygen(&spec(TEST), CacheTier::Full, Workers::One, hashes).public_key();
    assert_ne!(single.root(), public.root());
    assert!(verify_call(&single, &CALL, &sig, hashes).is_err());
}

#[test]
fn derived_secrets_use_the_seed_last_single_block_form() {
    // The cache key and the chain secrets are H(B0 ‖ ADRS ‖ sk_seed).
    let spec = spec(TEST);
    let ctx = KeyContext::new(TEST, spec.p, spec.key_tag, Backend::Portable);
    let adrs = Adrs::new(Domain::CacheKey, 0, 0);
    let key = ctx.hash_state(
        &block_seed(adrs.words(), &seed_words(&spec.seed)),
        &mut HashCounter::new(),
    );
    assert_eq!(sha256::state_bytes(&key), reference(&ctx, adrs, &spec.seed));

    // The keystream block is SHA-256(K_cache ‖ u64 counter).
    let mut blob = vec![0u8; 70];
    cache_cipher(&spec, &mut blob);
    for (counter, chunk) in blob.chunks(32).enumerate() {
        let mut message = sha256::state_bytes(&key).to_vec();
        message.extend_from_slice(&(counter as u64).to_be_bytes());
        let expected = sha256::digest(Backend::Portable, &message);
        assert_eq!(chunk, &expected[..chunk.len()]);
    }
}
