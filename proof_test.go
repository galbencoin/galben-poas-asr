// Ancestor windows and fixed activity proofs.

package asr

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"testing"

	"galben.org/node/internal/identity"
)

func TestWindow(t *testing.T) {
	id, key := [32]byte{1}, identity.PublicKey{2}
	for _, h := range []uint64{0, 1, 999, 1000, 1001, 5000} {
		start, count := WindowSize(N).Window(h)
		if count != min(h, 1000) || start != h-count {
			t.Fatal(start, count)
		}
		branch := make([]Ancestor, count)
		var parent [64]byte
		digest := sha3.Sum384(append(id[:], key[:]...))
		for i := range branch {
			a := &branch[i]
			a.Height = start + uint64(i)
			a.PreviousBlockHash = parent
			binary.BigEndian.PutUint64(a.Hash[:], a.Height+1)
			parent = a.Hash
			digest = sha3.Sum384(append(digest[:], parent[:]...))
		}
		proof, err := WindowSize(N).Generate(id, key, h, parent, branch)
		if err != nil {
			t.Fatal("Generate", "height", h, "window", N, err)
		}
		if err := proof.VerifyWindow(N, id, key, h, parent, branch); err != nil {
			t.Fatal("Verify", "height", h, "window", N, err)
		}
		if h == 0 {
			if proof != (Proof{}) {
				t.Fatal("genesis")
			}
			continue
		}
		if digest != proof.ActivityProof || proof.FirstBlockHash != branch[0].Hash {
			t.Fatal("challenge order")
		}
		proof.ActivityProof[0] ^= 1
		if proof.VerifyWindow(N, id, key, h, parent, branch) == nil {
			t.Fatal("altered proof")
		}
		if WindowSize(N).CheckWindow(h, parent, branch[1:]) == nil {
			t.Fatal("missing ancestor")
		}
		if count > 1 {
			branch[1].PreviousBlockHash[0] ^= 1
			if WindowSize(N).CheckWindow(h, parent, branch) == nil {
				t.Fatal("discontinuous branch")
			}
		}
	}
}

// makeBranch returns consecutive ancestors and the hash of the last one.
// Unless start is zero, the first ancestor links to a block outside the branch.
func makeBranch(start, count uint64) ([]Ancestor, [FirstBlockHashSize]byte) {
	branch := make([]Ancestor, count)
	var parent [FirstBlockHashSize]byte
	binary.BigEndian.PutUint64(parent[:], start)
	for i := range branch {
		a := &branch[i]
		a.Height = start + uint64(i)
		a.PreviousBlockHash = parent
		binary.BigEndian.PutUint64(a.Hash[:], a.Height+1)
		parent = a.Hash
	}
	return branch, parent
}

func TestWindowSizes(t *testing.T) {
	id, key := [32]byte{1}, identity.PublicKey{2}
	for _, test := range []struct {
		size                 WindowSize
		height, start, count uint64
	}{
		{1, 0, 0, 0},
		{1, 1, 0, 1},
		{1, 2, 1, 1},
		{2, 3, 1, 2},
		{3, 2, 0, 2},
		{3, 3, 0, 3},
		{3, 5, 2, 3},
		{1000, 1000, 0, 1000},
		{1000, 1001, 1, 1000},
		{1000, math.MaxUint64, math.MaxUint64 - 1000, 1000},
	} {
		if start, count := test.size.Window(test.height); start != test.start || count != test.count {
			t.Fatal("Window", "height", test.height, "window", test.size, start, count)
		}
		branch, parent := makeBranch(test.start, test.count)
		proof, err := test.size.Generate(id, key, test.height, parent, branch)
		if err != nil {
			t.Fatal("Generate", "height", test.height, "window", test.size, err)
		}
		if err := proof.VerifyWindow(test.size, id, key, test.height, parent, branch); err != nil {
			t.Fatal("VerifyWindow", "height", test.height, "window", test.size, err)
		}
		if test.count == 0 {
			if proof != (Proof{}) {
				t.Fatal("genesis")
			}
			continue
		}
		if proof.FirstBlockHash != branch[0].Hash {
			t.Fatal("first block hash", "height", test.height, "window", test.size)
		}
	}
}

// Each case breaks a single window condition.
func TestWindowRejections(t *testing.T) {
	id, key := [32]byte{1}, identity.PublicKey{2}
	reject := func(name string, size WindowSize, height uint64, parent [64]byte, branch []Ancestor) {
		t.Helper()
		if err := size.CheckWindow(height, parent, branch); !errors.Is(err, ErrWindow) {
			t.Error(name, "CheckWindow", err)
		}
		if proof, err := size.Generate(id, key, height, parent, branch); proof != (Proof{}) || !errors.Is(err, ErrWindow) {
			t.Error(name, "Generate", err)
		}
		// The proof matches the branch, so only the window check can fail.
		if err := compute(id, key, branch).VerifyWindow(size, id, key, height, parent, branch); !errors.Is(err, ErrWindow) {
			t.Error(name, "VerifyWindow", err)
		}
	}
	reject("zero size", 0, 0, [64]byte{}, nil)
	reject("excessive size", N+1, 0, [64]byte{}, nil)
	reject("genesis parent", 3, 0, [64]byte{1}, nil)
	reject("genesis ancestor", 3, 0, [64]byte{}, []Ancestor{{}})

	branch, parent := makeBranch(2, 3)
	reject("wrong parent", 3, 5, [64]byte{9}, branch)
	reject("missing ancestor", 3, 5, branch[1].Hash, branch[:2])
	longer, longerParent := makeBranch(2, 4)
	reject("extra ancestor", 3, 5, longerParent, longer)
	for i := range branch {
		altered := slices.Clone(branch)
		altered[i].Height++
		reject("wrong height", 3, 5, parent, altered)
	}
	for i := 1; i < len(branch); i++ {
		altered := slices.Clone(branch)
		altered[i].PreviousBlockHash[0] ^= 1
		reject("broken link", 3, 5, parent, altered)
	}
}

func TestProofRejections(t *testing.T) {
	id, key := [32]byte{1}, identity.PublicKey{2}
	branch, parent := makeBranch(2, 3)
	proof, err := WindowSize(3).Generate(id, key, 5, parent, branch)
	if err != nil {
		t.Fatal(err)
	}
	altered := proof
	altered.FirstBlockHash[0] ^= 1
	if err := altered.VerifyWindow(3, id, key, 5, parent, branch); !errors.Is(err, ErrWindow) {
		t.Error("first block hash", err)
	}
	altered = proof
	altered.ActivityProof[0] ^= 1
	for name, err := range map[string]error{
		"activity proof": altered.VerifyWindow(3, id, key, 5, parent, branch),
		"chain ID":       proof.VerifyWindow(3, [32]byte{3}, key, 5, parent, branch),
		"public key":     proof.VerifyWindow(3, id, identity.PublicKey{4}, 5, parent, branch),
	} {
		if err == nil || errors.Is(err, ErrWindow) {
			t.Error(name, err)
		}
	}
	for _, genesis := range []Proof{{FirstBlockHash: [64]byte{1}}, {ActivityProof: [48]byte{1}}} {
		if genesis.VerifyWindow(3, id, key, 0, [64]byte{}, nil) == nil {
			t.Error("nonzero genesis proof")
		}
	}
}

// The expected proofs were computed separately with Python's hashlib.sha3_384.
func TestFixedProofs(t *testing.T) {
	id, key := [32]byte{1}, identity.PublicKey{2}
	for _, test := range []struct {
		size                 WindowSize
		height, start, count uint64
		want                 string
	}{
		{1000, 1, 0, 1, "65a960e65cbb3e6b336885f26bae83cfba532231443b7d693e517b822038650754419b6230d9be608a060a4add790b65"},
		{3, 10, 7, 3, "487a2db25a735ce971f970a4b99b70310527ae3a9bcc0ed4befc1d3668fe6ccf9197ab4c2a34fd3e0419ab06a22362e6"},
	} {
		branch, parent := makeBranch(test.start, test.count)
		proof, err := test.size.Generate(id, key, test.height, parent, branch)
		if err != nil {
			t.Fatal("Generate", "height", test.height, "window", test.size, err)
		}
		if got := hex.EncodeToString(proof.ActivityProof[:]); got != test.want {
			t.Error("height", test.height, "window", test.size, got)
		}
	}
}
