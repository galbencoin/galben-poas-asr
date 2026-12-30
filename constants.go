package asr

// Window limit and field sizes of the activity proof.
const (
	// Maximum number of consecutive blocks required for ASR.
	N = 1_000

	// Size of the first block hash in bytes.
	FirstBlockHashSize = 64

	// Size of the SHA3-384 activity proof in bytes.
	ActivityProofSize = 48

	// Total size of the ASR fields in the block header.
	HeaderSize = FirstBlockHashSize + ActivityProofSize
)
