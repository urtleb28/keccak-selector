# keccak-selector

A small Rust command-line tool for computing Ethereum function selectors. The
selector is the first four bytes of the Keccak-256 digest of a canonical
signature. The Keccak-256 implementation is local and uses only the standard
library.

## Quick start

```sh
cargo run --quiet -- selector "transfer(address,uint256)"
```

```text
0xa9059cbb
```

## Command reference

| Invocation | Behaviour |
| --- | --- |
| `keccak-selector selector <signature>` | Print the 4-byte selector as lowercase hex. |
| `keccak-selector hash <text>` | Print the full Keccak-256 digest of UTF-8 text. |
| `keccak-selector -h` | Print usage and exit with status 0. |
| `keccak-selector --help` | Alias for `-h`. |

The program reads no environment variables. Output is written to standard
output; diagnostics are written to standard error.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Command completed successfully. |
| `2` | Missing command, malformed signature, or unknown invocation. |

## Sample session

```console
$ cargo run --quiet -- selector "balanceOf(address)"
0x70a08231
$ cargo run --quiet -- selector "transfer(address,uint256)"
0xa9059cbb
$ cargo run --quiet -- hash "hello"
0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8
```

## Signature rules

- A signature must contain a name followed by a parenthesised parameter list.
- Whitespace is rejected; pass the canonical form as a single argument.
- Parameter types may contain ASCII letters, digits, underscores, and brackets.
- An empty parameter list is accepted, for example `totalSupply()`.

## Tests

```sh
cargo test
```

The unit tests include known Keccak-256 vectors and selector vectors.
