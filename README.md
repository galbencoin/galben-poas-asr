# galben-poas-asr

Implements the activity proof component of Galben consensus.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/poas/asr`).

## Features

- Ancestor window calculation and validation
- Activity proof generation from chain history
- Activity proof verification

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The related Galben modules in sibling directories, using the shared Go workspace.

## Testing

Run from this repository directory:

```sh
go test ./...
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.
