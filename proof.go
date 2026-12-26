package asr

import (
	"errors"

	"galben.org/node/internal/crypto"
	"galben.org/node/internal/identity"
	"galben.org/node/internal/protocol"
)

// Ancestor contains identifiers from the node's validated branch.
type Ancestor struct {
	Height            uint64
	Hash              [FirstBlockHashSize]byte
	PreviousBlockHash [FirstBlockHashSize]byte
}

type Proof struct {
	FirstBlockHash [FirstBlockHashSize]byte
	ActivityProof  [ActivityProofSize]byte
}

var ErrWindow = errors.New("invalid ASR ancestor window")

// Window returns the first height and exact count in ascending order.
func Window(height uint64) (uint64, uint64) {
	return WindowSize(N).Window(height)
}

// WindowSize selects the maximum number of ancestors for one network.
type WindowSize uint64

func (n WindowSize) Window(height uint64) (uint64, uint64) {
	count := min(height, uint64(n))
	return height - count, count
}

// CheckWindow can run before the final PoW check without hashing challenges.
func CheckWindow(height uint64, parent [FirstBlockHashSize]byte, branch []Ancestor) error {
	return WindowSize(N).CheckWindow(height, parent, branch)
}

func (n WindowSize) CheckWindow(height uint64, parent [FirstBlockHashSize]byte, branch []Ancestor) error {
	if n == 0 || n > N {
		return ErrWindow
	}
	start, count := n.Window(height)
	if uint64(len(branch)) != count {
		return ErrWindow
	}
	if height == 0 {
		if parent != [FirstBlockHashSize]byte{} {
			return ErrWindow
		}
		return nil
	}
	if branch[len(branch)-1].Hash != parent {
		return ErrWindow
	}
	for i := range branch {
		if branch[i].Height != start+uint64(i) || (i > 0 && branch[i].PreviousBlockHash != branch[i-1].Hash) {
			return ErrWindow
		}
	}
	return nil
}

func compute(id [protocol.ChainIDSize]byte, key identity.PublicKey, branch []Ancestor) Proof {
	if len(branch) == 0 {
		return Proof{}
	}
	result := crypto.SHA3Sum384(append(id[:], key[:]...))
	var challenge [ActivityProofSize + FirstBlockHashSize]byte
	for i := range branch {
		copy(challenge[:], result[:])
		copy(challenge[ActivityProofSize:], branch[i].Hash[:])
		result = crypto.SHA3Sum384(challenge[:])
	}
	return Proof{FirstBlockHash: branch[0].Hash, ActivityProof: result}
}

func Generate(id [protocol.ChainIDSize]byte, key identity.PublicKey, height uint64, parent [FirstBlockHashSize]byte, branch []Ancestor) (Proof, error) {
	return WindowSize(N).Generate(id, key, height, parent, branch)
}

func (n WindowSize) Generate(id [protocol.ChainIDSize]byte, key identity.PublicKey, height uint64, parent [FirstBlockHashSize]byte, branch []Ancestor) (Proof, error) {
	if err := n.CheckWindow(height, parent, branch); err != nil {
		return Proof{}, err
	}
	return compute(id, key, branch), nil
}

// Verify recomputes the challenges after the caller has verified final PoW.
func (p Proof) Verify(id [protocol.ChainIDSize]byte, key identity.PublicKey, height uint64, parent [FirstBlockHashSize]byte, branch []Ancestor) error {
	return p.VerifyWindow(N, id, key, height, parent, branch)
}

func (p Proof) VerifyWindow(n WindowSize, id [protocol.ChainIDSize]byte, key identity.PublicKey, height uint64, parent [FirstBlockHashSize]byte, branch []Ancestor) error {
	if err := n.CheckWindow(height, parent, branch); err != nil {
		return err
	}
	if height > 0 && p.FirstBlockHash != branch[0].Hash {
		return ErrWindow
	}
	if p != compute(id, key, branch) {
		return errors.New("invalid activity proof")
	}
	return nil
}
