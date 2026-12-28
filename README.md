# galben-poas-asr

Implements the activity proof component of Galben consensus.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/poas/asr`).

## Features

- Ancestor window calculation and validation
- Activity proof generation from chain history
- Activity proof verification

## Activity proof

The active seniority requirement (ASR) asks each producer to hash the identifiers of up to 1,000 consecutive ancestors, ending with the parent:

```text
initial result = SHA3-384(chain ID || producer public key)
result         = SHA3-384(previous result || block hash)
```

The last result is the 48-byte activity proof. The block header stores it together with the hash of the first evaluated block (112 bytes in total). Through height 1,000 the window contains every ancestor, including genesis. Genesis itself has no proof.

## Functions

| Function | Purpose |
| --- | --- |
| `Window` | First height and number of ancestors for a block height |
| `CheckWindow` | Checks count, heights, links and parent without hashing the challenges |
| `Generate` | Validates the window and creates a `Proof` |
| `Proof.Verify` | Recalculates the proof and compares it with the declared values |

Pass ancestors in ascending height order, taken from the validated branch of the parent. `CheckWindow` is cheap and can run early. Call `Proof.Verify` only after the final proof-of-work check, since it repeats every challenge.

`WindowSize` and `Proof.VerifyWindow` accept a smaller window for experimental testnet rules. Valid sizes are 1 to 1,000. An invalid window returns `ErrWindow`.

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The Galben module versions pinned in `go.mod`, from the module cache or a configured proxy. To work on several modules together, add their sibling checkouts to a local Go workspace.

## Testing

Run both build profiles from this repository directory:

```sh
go test ./...
go test -tags=testnet ./...
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.
