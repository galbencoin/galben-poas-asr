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
| `WindowSize.Window` | First height and number of ancestors for a block height |
| `WindowSize.CheckWindow` | Checks count, heights, links and parent without hashing the challenges |
| `WindowSize.Generate` | Validates the window and creates a `Proof` |
| `Proof.VerifyWindow` | Recalculates the proof and compares it with the declared values |

Pass ancestors in ascending height order, taken from the validated branch of the parent. `CheckWindow` is cheap and can run early. Call `Proof.VerifyWindow` only after the final proof-of-work check, since it repeats every challenge.

`WindowSize(N)` is the compiled window. `WindowSize` and `Proof.VerifyWindow` accept a smaller window for experimental testnet rules. Valid sizes are 1 to 1,000. An invalid window returns `ErrWindow`.

## Flow

```text
ancestors from the parent branch
  -> CheckWindow   count, heights, links and parent (no challenge hashing)
  -> compute       one SHA3-384 per ancestor, each one using the previous result
  -> Proof         first block hash and final result
```

A producer calls `Generate` when it builds a block. A validator calls `CheckWindow` early and `Proof.VerifyWindow` last.

## Ports and adapters

The module has no interfaces and does not read the chain. The caller supplies the ancestors as values, which keeps the proof independent of the storage.

| Module | Relation |
| --- | --- |
| `galben-state` | `View.Ancestors` supplies the window for a child block |
| `galben-mining` | Calls `WindowSize.Generate` for a new block |
| `galben-validation` | Checks the window and verifies the proof |
| `galben-block` | Default window and sizes of the header fields |
| `galben-crypto`, `galben-identity`, `galben-protocol` | Imported for hashing, the public key and the chain ID |

## Example

Save this as `example_test.go` in this directory and run `go test -run Example`.

```go
package asr_test

import (
	"fmt"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/poas/asr"
	"galben.org/node/internal/protocol"
)

func Example() {
	var id [protocol.ChainIDSize]byte
	id[0] = 1
	key, err := identity.GenerateKey()
	if err != nil {
		panic(err)
	}

	// Two ancestors, from genesis to the parent of the block at height 2.
	genesis := asr.Ancestor{Height: 0, Hash: [64]byte{1}}
	parent := asr.Ancestor{Height: 1, Hash: [64]byte{2}, PreviousBlockHash: genesis.Hash}
	branch := []asr.Ancestor{genesis, parent}

	proof, err := asr.WindowSize(asr.N).Generate(id, key.PublicKey(), 2, parent.Hash, branch)
	fmt.Println(err, proof.FirstBlockHash == genesis.Hash)
	fmt.Println(proof.VerifyWindow(asr.N, id, key.PublicKey(), 2, parent.Hash, branch))
	// Output:
	// <nil> true
	// <nil>
}
```

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The Galben module versions pinned in `go.mod`, from the module cache or a configured proxy. To work on several modules together, add their sibling checkouts to a local Go workspace.

## Build

This is a library, so `go build` only checks that it compiles:

```sh
go build ./...
go build -tags=testnet ./...
```

## Testing

Run both build profiles from this repository directory:

```sh
go test ./...
go test -tags=testnet ./...
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.
