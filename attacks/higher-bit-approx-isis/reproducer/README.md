# Higher-Bit Approximate-ISIS public reproducer

This standard-library Python package reproduces the zero-query public-block
forgery against the explicit matrix Construction 1 of IACR ePrint 2022/1144.
It instantiates the complete printed dimensions for TW-1 and TW-2, generates
the original uniform `Ahat` block modulo `q`, applies the paper's
coefficientwise `HighBits_d/B` map, and solves the resulting public square
block modulo 32.

Run the primary full-dimension attack and singular controls:

```sh
./reproducer/reproduce.sh --quick
```

Run the primary attack plus a separately implemented full-dimension replay:

```sh
./reproducer/reproduce.sh --full
```

Successful output contains:

```text
"result": "ATTACK REPRODUCTION: PASS"
"fresh_message_forgery": "ACCEPTED"
"signing_queries": 0
```

## Attack

Write `B=b^d` and `Q=q/B`. The predecessor key generation imported by the
target begins with

```text
A0 = [I_n, Ahat | F - [I_n,Ahat]R],  Ahat <- uniform Z_q^(n x n).
```

After compression, the identity block is zero and the next block
`C=floor(Ahat/B)` is exactly uniform over `Z_Q^(n x n)`. For TW-1 and TW-2,
`Q=32`. If `C mod 2` is invertible, choose a fresh message, compute
`h=H(message)`, set `t_i=ceil(h_i/B) mod Q`, solve `Cz=t`, and return the
complete signature

```text
(0_n, z, 0_(m-2n)).
```

Every verifier residual coefficient is in `[0,B-1]`. The reproducer checks
the exact public product, both unsigned and centered norm conventions, the
paper's Section-6.4 threshold floor, the displayed norm values, a
one-coordinate tamper control, and a singular honest-key control.

The public block is invertible with exact probability
`prod_i(1-2^-i)`, approximately `0.288788095`. This is a constant success
probability over honest key generation, not an attacker-selected-key premise.

## Scope

The claim is paper-level and restricted to the explicitly printed matrix
construction and TW-1/TW-2. The paper publishes no author executable, codec,
or exact hash adapter; the proof works for every vector in `Z_q^n` and uses
only ordinary in-range signature coordinates. The natural Ring completion is
corroborative but is not the counted endpoint. TW-3 is excluded. The scripts
make no all-keys claim and no technique-novelty claim.

`direct_matrix.py` is the primary implementation.
`independent_matrix.py` imports no primary attack module and performs fresh
binary eliminations during lifting. Python 3.10 or newer is sufficient; there
are no third-party dependencies and every run uses one worker.
