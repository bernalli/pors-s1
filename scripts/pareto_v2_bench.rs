// SPDX-License-Identifier: MIT
// Included at crate root by pors_s1_pareto_v2.py in a temporary release build.
// Public synthetic fixtures only. Emit aggregated timing and sizes, never key material.
use std::time::Instant;
const FOUR: Workers = Workers::Four;

fn build(ctx: KeyContext<20>, seed: &[u8; 32], hashes: &mut HashCounter) -> MerkleTree<20> {
    let h = ctx.params.xmss_height;
    let leaves = generate_nodes(1 << h, FOUR, hashes, |i, c| {
        wots::public_key(ctx, seed, i, c)
    });
    MerkleTree::build(
        leaves,
        h,
        ctx.address(Domain::XmssNode, 0),
        ctx,
        FOUR,
        hashes,
    )
}

fn layer(ctx: KeyContext<20>, height: u8, tree: u32) -> KeyContext<20> {
    KeyContext {
        layer: 0,
        tree,
        params: Params {
            xmss_height: height,
            ..ctx.params
        },
        ..ctx
    }
}

fn append_path(out: &mut Vec<u8>, tree: &MerkleTree<20>, height: u8, leaf: u32) {
    for i in 0..height {
        out.extend_from_slice(&tree.at(i, (leaf >> i) ^ 1));
    }
}

fn sign_two(key: &Keypair<20>, bot: u8, call: &Call, c: &mut HashCounter) -> Vec<u8> {
    let ctx = key.public.ctx;
    let action = Action::Call(call);
    let r = randomizer(key, action.domain(), &action.fields(), c);
    let msg = mu(&key.public, action.domain(), &r, &action.fields(), c);
    let params = Params {
        xmss_height: ctx.params.xmss_height + bot,
        ..ctx.params
    };
    let (counter, mut chosen) = parallel::find(u32::MAX, FOUR, c, |i, c| {
        let d = h_msg(&ctx.p, &msg, i.to_be_bytes(), c);
        let s = octopus::select(params, &d).ok()?;
        octopus::auth_count(params, &s).ok()?;
        Some(s)
    })
    .unwrap();
    let index = chosen.leaf >> bot;
    chosen.leaf &= (1 << bot) - 1;
    let bottom = layer(ctx, bot, index);
    let xmss = build(bottom, &key.seed, c);
    let mut sig = r.to_vec();
    sig.extend_from_slice(&counter.to_be_bytes());
    sig.extend_from_slice(&[0; 3]);
    let root = octopus::open(bottom, &key.seed, &chosen, &mut sig, FOUR, c).unwrap();
    let w = wots::sign(bottom, &key.seed, chosen.leaf, &root, &mut sig, FOUR, c).unwrap();
    sig[20..23].copy_from_slice(&w);
    append_path(&mut sig, &xmss, bot, chosen.leaf);
    let pos = sig.len();
    sig.extend_from_slice(&[0; 3]);
    let w = wots::sign(ctx, &key.seed, index, &xmss.root(), &mut sig, FOUR, c).unwrap();
    sig[pos..pos + 3].copy_from_slice(&w);
    append_path(&mut sig, &key.xmss, ctx.params.xmss_height, index);
    sig
}

fn climb(
    ctx: KeyContext<20>,
    leaf: u32,
    mut root: [u8; 20],
    sig: &mut &[u8],
    c: &mut HashCounter,
) -> [u8; 20] {
    for i in 0..ctx.params.xmss_height {
        let sibling = read_node(sig).unwrap();
        let (a, b) = if (leaf >> i) & 1 == 0 {
            (&root, &sibling)
        } else {
            (&sibling, &root)
        };
        root = ctx.parent(
            ctx.address(Domain::XmssNode, 0),
            i + 1,
            leaf >> (i + 1),
            a,
            b,
            c,
        );
    }
    root
}

fn verify_two(pk: &PublicKey<20>, bot: u8, call: &Call, mut sig: &[u8], c: &mut HashCounter) {
    let ctx = pk.ctx;
    let params = Params {
        xmss_height: ctx.params.xmss_height + bot,
        ..ctx.params
    };
    let action = Action::Call(call);
    let msg = mu(
        pk,
        action.domain(),
        &read_node(&mut sig).unwrap(),
        &action.fields(),
        c,
    );
    let d = h_msg(&ctx.p, &msg, read_node(&mut sig).unwrap(), c);
    let mut chosen = octopus::select(params, &d).unwrap();
    let m = octopus::auth_count(params, &chosen).unwrap();
    let index = chosen.leaf >> bot;
    chosen.leaf &= (1 << bot) - 1;
    let bottom = layer(ctx, bot, index);
    let w = read_node(&mut sig).unwrap();
    let (sk, rest) = sig.split_at(20 * params.k);
    let (auth, rest) = rest.split_at(20 * m);
    let root = octopus::verify(bottom, &chosen, sk, auth, c).unwrap();
    let (values, mut path) = rest.split_at(20 * params.l);
    let x = wots::verify(bottom, chosen.leaf, &root, w, values, c).unwrap();
    let child = climb(bottom, chosen.leaf, x, &mut path, c);
    let w = read_node(&mut path).unwrap();
    let (values, mut path) = path.split_at(20 * params.l);
    let x = wots::verify(ctx, index, &child, w, values, c).unwrap();
    assert_eq!(climb(ctx, index, x, &mut path, c), pk.root);
    assert!(path.is_empty());
}

fn sample<const N: usize>(
    name: &str,
    params: Params<N>,
    alg: HashAlgorithm,
    bot: u8,
    sign: impl Fn(&Keypair<N>, u8, &Call, &mut HashCounter) -> Vec<u8>,
    verify: impl Fn(&PublicKey<N>, u8, &Call, &[u8], &mut HashCounter),
) {
    let p = adrs::derive_p(alg, &[17; 20], &[66; 32]);
    let mut keys = vec![];
    let mut times = vec![];
    let mut check = vec![];
    let mut sizes = vec![];
    let pairs = alg == HashAlgorithm::Keccak256;
    for tag in 4..=if pairs { 5 } else { 4 } {
        let seed = [tag as u8; 32];
        let mut c = HashCounter::new(alg);
        let start = Instant::now();
        let key = if bot > 0 {
            let ctx = KeyContext {
                params,
                p,
                key_tag: tag,
                layer: 1,
                tree: 0,
            };
            let leaves = generate_nodes(1 << params.xmss_height, FOUR, &mut c, |i, c| {
                wots::public_key(ctx, &seed, i, c)
            });
            let xmss = MerkleTree::build(
                leaves,
                params.xmss_height,
                ctx.address(Domain::XmssNode, 0),
                ctx,
                FOUR,
                &mut c,
            );
            Keypair {
                public: PublicKey {
                    ctx,
                    root: xmss.root(),
                },
                seed,
                xmss,
            }
        } else {
            keygen(params, seed, p, tag, FOUR, &mut c)
        };
        println!(
            "{} {} keygen {:.3}ms calls {} units {}",
            name,
            alg.backend(),
            start.elapsed().as_secs_f64() * 1000.,
            c.calls,
            c.units
        );
        keys.push(key);
    }
    for nonce in 0..=if pairs { 15 } else { 30 } {
        let call = Call {
            chain_id: 1,
            account: [4; 20],
            nonce,
            valid_until: 0,
            to: [8; 20],
            value: 0,
            data: b"sample",
        };
        let mut txs = [0, 4, 6, 8].map(|t| {
            let mut raw = vec![1, if t == 0 { 3 } else { 131 }];
            raw.extend_from_slice(&nonce.to_be_bytes());
            raw.extend_from_slice(&call.valid_until.to_be_bytes());
            raw.extend_from_slice(&call.to);
            raw.extend_from_slice(&call.value.to_be_bytes());
            raw.extend_from_slice(&6u16.to_be_bytes());
            raw.extend_from_slice(call.data);
            raw
        });
        for key in &keys {
            let mut c = HashCounter::new(alg);
            let start = Instant::now();
            let sig = sign(key, bot, &call, &mut c);
            let ms = start.elapsed().as_secs_f64() * 1000.;
            let start = Instant::now();
            verify(&key.public, bot, &call, &sig, &mut c);
            if nonce > 0 {
                check.push(start.elapsed().as_secs_f64() * 1e6);
                times.push(ms);
                sizes.push(sig.len());
            }
            if pairs && nonce == 1 {
                for (raw, t) in txs.iter_mut().zip([0, 4, 6, 8]) {
                    raw.extend_from_slice(&sig[..sig.len() - t * N]);
                }
            }
        }
        if pairs && nonce == 1 {
            for (raw, t) in txs.iter().zip([0, 4, 6, 8]) {
                let z = raw.iter().filter(|&&b| b == 0).count();
                let tokens = raw.len() * 4 - z * 3;
                println!(
                    "{} t{} bytes {} Z {} T {} floor {} ceiling {}",
                    name,
                    t,
                    raw.len(),
                    z,
                    tokens,
                    21000 + 10 * tokens,
                    6 * tokens
                );
            }
        }
    }
    times.sort_by(f64::total_cmp);
    check.sort_by(f64::total_cmp);
    sizes.sort();
    println!(
        "{} n={} sign avg/median/p95 {:.3}/{:.3}/{:.3}ms <limit {} verify median {:.2}us bytes {}..{}",
        name,
        times.len(),
        times.iter().sum::<f64>() / 30.,
        (times[14] + times[15]) / 2.,
        times[28],
        times
            .iter()
            .filter(|&&x| x < if pairs { 200. } else { 30. })
            .count(),
        (check[14] + check[15]) / 2.,
        sizes[0],
        sizes[29]
    );
}

fn single<const N: usize>(name: &str, p: Params<N>, a: HashAlgorithm) {
    sample(
        name,
        p,
        a,
        0,
        |key, _, call, c| sign_call(key, call, FOUR, c).unwrap(),
        |pk, _, call, sig, c| verify_call(pk, call, sig, c).unwrap(),
    );
}

fn main() {
    use HashAlgorithm::{Keccak256, Sha256};
    let filter = std::env::args().nth(1).unwrap_or_default();
    if filter.is_empty() || filter == "v1" {
        single("v1-SHA2", S1_20_160_BALANCED, Sha256);
        single("v1-EVM", S1_20_160_STARK, Keccak256);
        single("v1-compact", S1_16_128, Keccak256);
    }
    if filter.is_empty() || filter == "sha" {
        for (id, h) in [(81, 5), (82, 7), (83, 8), (84, 9), (85, 10)] {
            let bot = if h == 10 { 9 } else { 10 };
            sample(
                &format!("SHA2-{h}+{bot}"),
                Params {
                    id,
                    xmss_height: h,
                    pors_height: 15,
                    k: 15,
                    z: 7,
                    m_max: 135,
                    s: 850,
                    ..S1_20_160
                },
                Sha256,
                bot,
                sign_two,
                verify_two,
            );
        }
        for h in 16..=18 {
            single(
                &format!("SHA2-h{h}"),
                Params {
                    id: 60 + h,
                    xmss_height: h,
                    pors_height: 17,
                    k: 12,
                    z: 10,
                    m_max: 135,
                    s: 850,
                    ..S1_20_160
                },
                Sha256,
            );
        }
    }
    if filter.is_empty() || filter == "evm" {
        single(
            "EVM",
            Params {
                id: 70,
                xmss_height: 18,
                pors_height: 18,
                k: 10,
                z: 5,
                m_max: 118,
                s: 1229,
                ..S1_20_160
            },
            Keccak256,
        );
    }
    if filter.is_empty() || filter == "compact" {
        single(
            "compact",
            Params {
                id: 71,
                xmss_height: 20,
                pors_height: 16,
                k: 9,
                z: 6,
                m_max: 86,
                s: 1038,
                ..S1_16_128
            },
            Keccak256,
        );
    }
}
