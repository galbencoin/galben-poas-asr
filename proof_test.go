package asr

import (
	"crypto/sha3"
	"encoding/binary"
	"testing"

	"galben.org/node/internal/identity"
)

func TestWindow(t *testing.T) {
	id, key := [32]byte{1}, identity.PublicKey{2}
	for _, h := range []uint64{0, 1, 999, 1000, 1001, 5000} {
		start, count := Window(h)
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
		proof, err := Generate(id, key, h, parent, branch)
		if err != nil || proof.Verify(id, key, h, parent, branch) != nil {
			t.Fatal(h, err)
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
		if proof.Verify(id, key, h, parent, branch) == nil {
			t.Fatal("altered proof")
		}
		if CheckWindow(h, parent, branch[1:]) == nil {
			t.Fatal("missing ancestor")
		}
		if count > 1 {
			branch[1].PreviousBlockHash[0] ^= 1
			if CheckWindow(h, parent, branch) == nil {
				t.Fatal("discontinuous branch")
			}
		}
	}
}
