# PORS-S1 and PORS-U2 operational cost calculations

This report covers gas and throughput arithmetic for supplied workloads. The classical and quantum security frontiers, CONSTRAINTS compliance and Pareto selection are unverified.

## Prague and calldata pricing

The historical two-signature model uses `N = 63 + 2 * B_sig` packed calldata bytes, `T = 156 + 2 * 3.98828 * B_sig` tokens and `E = 15,000 + 192 * K` execution gas. Here `B_sig` is the signature size in bytes and `K` is the total verifier Keccak call count for both signatures. The token coefficient is the fixed decimal input used by [`scripts/pors_s1_dp.py`](scripts/pors_s1_dp.py). The dollar conversion uses 3 gwei and $3,000 per ETH. [Current measurements](BENCHMARKS.md#keccak-v2-transaction-receipts)

Prague gas is `21,000 + max(4*T + E, 10*T)`. Fractional gas in the model comes from the modeled token count. A specific calldata payload yields an integer token count. The 64 gas/B column uses `21,000 + max(4*T + E, 64*N)`. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) · [EIP-7976](https://eips.ethereum.org/EIPS/eip-7976)

The draft frame floor projection uses the packed size `N` as a proxy for the encoded frame size, at the ordinary 64 gas/B rate. Encoding and execution data are needed for a transaction charge. The settlement calculator accepts actual encoded lengths and post-refund execution and state gas. [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141#gas-accounting)

| Profile | B/sig | Tokens | Execution gas | Ceiling | Headroom | Prague gas | USD | 64 gas/B | Frame floor projection |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PORS-S1-20 | 3,183 | 25,545.39048 | 136,728 | 153,272.34288 | 16,544.34288 | 276,453.9048 | 2.4880851432 | 432,456 | 420,456 |
| PORS-S1-20-Dual | 3,203 | 25,704.92168 | 136,920 | 154,229.53008 | 17,309.53008 | 278,049.2168 | 2.5024429512 | 435,016 | 423,016 |
| PORS-S1-20-Tight | 2,963 | 23,790.54728 | 134,424 | 142,743.28368 | 8,319.28368 | 258,905.4728 | 2.3301492552 | 404,296 | 392,296 |
| PORS-S1-20-w32 | 3,283 | 26,343.04648 | 100,440 | 158,058.27888 | 57,618.27888 | 284,430.4648 | 2.5598741832 | 445,256 | 433,256 |
| PORS-U2-20 | 4,046 | 32,429.16176 | 159,960 | 194,574.97056 | 34,614.97056 | 345,291.6176 | 3.1076245584 | 542,920 | 530,920 |
| PORS-S1-16 | 2,471 | 19,866.07976 | 116,568 | 119,196.47856 | 2,628.47856 | 219,660.7976 | 1.9769471784 | 341,320 | 329,320 |
| PORS-S1-16-Tight | 2,295 | 18,462.2052 | 114,264 | 110,773.2312 | -3,490.7688 | 209,112.8208 | 1.8820153872 | 318,792 | 306,792 |
| PORS-U2-16 | 3,050 | 24,484.508 | 134,616 | 146,907.048 | 12,291.048 | 265,845.08 | 2.39260572 | 415,432 | 403,432 |

PORS-S1-16-Tight exceeds the modeled execution ceiling by 3,490.7688 gas. With 517 verifier calls, the execution term determines the Prague charge of 209,112.8208 gas.

## Baselines

The direct approvals use the measured verifier execution from `glaux-eth/pq-stark-prover` (`v1.2.0`) and two all-nonzero packed public-key/signature payloads. Falcon's size refers to the Round-3 KAT 0 fixture. [Direct verifier inputs](https://github.com/glaux-eth/pq-stark-prover/blob/v1.2.0/docs/pq-signature-comparison.md) · [FIPS 204, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26)

| Profile | B/sig | Two-signature configuration | Prague gas | USD |
| --- | ---: | --- | ---: | ---: |
| SLH-DSA-SHA2-128s | 7,856 | Direct approvals, modeled | 1,987,058 | 17.883522 |
| leanSPHINCS-160 | 6,772 | Direct approvals, modeled | 565,960 | 5.09364 |
| Falcon-512 | 666 | Direct approvals, modeled | 1,734,636 | 15.611724 |
| ML-DSA-65 | 3,309 | Direct approvals, modeled | 12,308,082 | 110.772738 |

## Key generation and signing time

Apply `keccak_ms(hashes, cores)` to the independently counted workload of each operation. At 4.35 million Keccak calls per second per Apple Silicon core, 4,350,000 calls project to **1,000 ms** on one core and **250 ms** on four cores under ideal scaling. Profile-specific PORS keygen and signing counts were unavailable for this calculation.
