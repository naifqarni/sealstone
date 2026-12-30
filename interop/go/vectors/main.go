// Command vectors prints C2SP cosignature test vectors made with Go's
// reference implementation (filippo.io/torchwood, crypto/mldsa), for the
// Rust tests in crates/core/src/note.rs.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"log"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type fixedTime struct{ *torchwood.CosignatureSigner }

func main() {
	text := torchwood.Checkpoint{Origin: "vectors.sealstone.test/log", Tree: tlog.Tree{N: 12345, Hash: tlog.Hash{1, 2, 3}}}.String()
	mk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		log.Fatal(err)
	}
	ms, err := torchwood.NewCosignatureSigner("witness.vectors.test/pq", mk)
	if err != nil {
		log.Fatal(err)
	}
	ek := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, 32))
	es, err := torchwood.NewCosignatureSigner("witness.vectors.test/pq", ek)
	if err != nil {
		log.Fatal(err)
	}
	msg, err := note.Sign(&note.Note{Text: text}, ms, es)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("MLDSA_VKEY=%s\n", ms.Verifier().String())
	fmt.Printf("ED_VKEY=%s\n", es.Verifier().String())
	fmt.Printf("NOTE=%q\n", string(msg))
}
