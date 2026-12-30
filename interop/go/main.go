// Command logsim is an independent (Go) C2SP transparency log used to
// check that sealstone-witness interoperates with the Go ecosystem
// (golang.org/x/mod/sumdb/{note,tlog} and filippo.io/torchwood). It plays a
// log against a running witness and checks every rule of
// c2sp.org/tlog-witness from the outside.
//
//	go run . -witness http://127.0.0.1:7380 -witness-vkey <vkey> -seed <hex32>
//	go run . -print-vkey -seed <hex32> -origin <origin>
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

var (
	witnessURL  = flag.String("witness", "http://127.0.0.1:7380", "witness submission prefix")
	witnessVkey = flag.String("witness-vkey", "", "witness cosignature vkey")
	witnessPQ   = flag.String("witness-pq-vkey", "", "witness ML-DSA-44 cosignature vkey (optional; then both are required)")
	origin      = flag.String("origin", "interop.sealstone.test/go-log", "log origin")
	seedHex     = flag.String("seed", "", "hex Ed25519 seed for the log key")
	printVkey   = flag.Bool("print-vkey", false, "print the log vkey and exit")
)

type memHashes map[int64]tlog.Hash

func (m memHashes) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		h, ok := m[x]
		if !ok {
			return nil, fmt.Errorf("missing hash %d", x)
		}
		out[i] = h
	}
	return out, nil
}

type tree struct {
	hashes memHashes
	n      int64
}

func (t *tree) add(data []byte) {
	hs, err := tlog.StoredHashes(t.n, data, t.hashes)
	if err != nil {
		log.Fatal(err)
	}
	for i, h := range hs {
		t.hashes[tlog.StoredHashIndex(0, t.n)+int64(i)] = h
	}
	t.n++
}

func (t *tree) root(n int64) tlog.Hash {
	h, err := tlog.TreeHash(n, t.hashes)
	if err != nil {
		log.Fatal(err)
	}
	return h
}

func (t *tree) proof(old, n int64) tlog.TreeProof {
	if old == 0 || old == n {
		return nil
	}
	p, err := tlog.ProveTree(n, old, t.hashes)
	if err != nil {
		log.Fatal(err)
	}
	return p
}

var signer note.Signer

// signerKey builds a sumdb/note private key string from a fixed seed.
func signerKey(name string, priv ed25519.PrivateKey) (string, error) {
	pub := priv.Public().(ed25519.PublicKey)
	h := sha256.Sum256(append(append([]byte(name+"\n"), 0x01), pub...))
	id := hex.EncodeToString(h[:4])
	return "PRIVATE+KEY+" + name + "+" + id + "+" + base64.StdEncoding.EncodeToString(append([]byte{0x01}, priv.Seed()...)), nil
}

func signed(n int64, root tlog.Hash) []byte {
	text := torchwood.Checkpoint{Origin: *origin, Tree: tlog.Tree{N: n, Hash: root}}.String()
	msg, err := note.Sign(&note.Note{Text: text}, signer)
	if err != nil {
		log.Fatal(err)
	}
	return msg
}

func body(old int64, proof tlog.TreeProof, cp []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "old %d\n", old)
	for _, h := range proof {
		b.WriteString(base64.StdEncoding.EncodeToString(h[:]) + "\n")
	}
	b.WriteString("\n")
	b.Write(cp)
	return b.Bytes()
}

func post(b []byte) (int, string, string) {
	resp, err := http.Post(*witnessURL+"/add-checkpoint", "text/plain", bytes.NewReader(b))
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(out)
}

var cosigner, pqCosigner *torchwood.CosignatureVerifier

func witnessPolicy() torchwood.Policy {
	ps := []torchwood.Policy{torchwood.OriginPolicy(*origin), torchwood.SingleVerifierPolicy(logVerifier), torchwood.SingleVerifierPolicy(cosigner)}
	if pqCosigner != nil {
		ps = append(ps, torchwood.SingleVerifierPolicy(pqCosigner))
	}
	return torchwood.ThresholdPolicy(len(ps), ps...)
}
var logVerifier note.Verifier

// expectCosigned checks the response verifies with torchwood under a
// policy of "log + this witness".
func expectCosigned(what string, cp []byte, code int, resp string) {
	if code != 200 {
		log.Fatalf("FAIL %s: status %d: %s", what, code, resp)
	}
	full := append(append([]byte{}, cp...), resp...)
	policy := witnessPolicy()
	c, _, err := torchwood.VerifyCheckpoint(full, policy)
	if err != nil {
		log.Fatalf("FAIL %s: torchwood rejects the cosigned checkpoint: %v", what, err)
	}
	fmt.Printf("ok: %s (size %d cosigned, verified by torchwood)\n", what, c.N)
}

func expect(what string, code, want int) {
	if code != want {
		log.Fatalf("FAIL %s: got %d, want %d", what, code, want)
	}
	fmt.Printf("ok: %s (%d)\n", what, code)
}

func main() {
	flag.Parse()
	seed, err := hex.DecodeString(*seedHex)
	if err != nil || len(seed) != 32 {
		log.Fatal("need -seed with 32 hex bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	skey, err := signerKey(*origin, priv)
	if err != nil {
		log.Fatal(err)
	}
	signer, err = note.NewSigner(skey)
	if err != nil {
		log.Fatal(err)
	}
	vkey, err := note.NewEd25519VerifierKey(*origin, priv.Public().(ed25519.PublicKey))
	if err != nil {
		log.Fatal(err)
	}
	if *printVkey {
		fmt.Println(vkey)
		return
	}
	logVerifier, _ = note.NewVerifier(vkey)
	cosigner, err = torchwood.NewCosignatureVerifier(*witnessVkey)
	if err != nil {
		log.Fatal(err)
	}
	if *witnessPQ != "" {
		pqCosigner, err = torchwood.NewCosignatureVerifier(*witnessPQ)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("requiring both Ed25519 and ML-DSA-44 cosignatures")
	}

	t := &tree{hashes: memHashes{}}
	// Learn the witness's size for us (fresh witness: 0).
	cp0 := signed(0, t.root(0))
	code, ct, resp := post(body(0, nil, cp0))
	cur := int64(0)
	switch code {
	case 200:
		expectCosigned("empty tree", cp0, code, resp)
	case 409:
		if !strings.HasPrefix(ct, "text/x.tlog.size") {
			log.Fatalf("FAIL 409 content type %q", ct)
		}
		cur, _ = strconv.ParseInt(strings.TrimSpace(resp), 10, 64)
		log.Fatalf("witness already knows this log at size %d; use a fresh witness or origin", cur)
	default:
		log.Fatalf("FAIL first request: %d %s", code, resp)
	}

	for i := 0; i < 1000; i++ {
		t.add([]byte(fmt.Sprintf("leaf %d", i)))
	}
	sizes := []int64{1, 2, 3, 7, 8, 9, 100, 511, 512, 513, 1000}
	for _, n := range sizes {
		cp := signed(n, t.root(n))
		code, _, resp := post(body(cur, t.proof(cur, n), cp))
		expectCosigned(fmt.Sprintf("grow %d -> %d", cur, n), cp, code, resp)
		cur = n
	}
	cp := signed(cur, t.root(cur))
	code, _, resp = post(body(cur, nil, cp))
	expectCosigned("same size again", cp, code, resp)

	// 409: stale old size, with the right body and content type.
	code, ct, resp = post(body(500, t.proof(500, cur), cp))
	if code != 409 || !strings.HasPrefix(ct, "text/x.tlog.size") || resp != fmt.Sprintf("%d\n", cur) {
		log.Fatalf("FAIL stale old size: %d %q %q", code, ct, resp)
	}
	fmt.Println("ok: stale old size -> 409 with our size")

	// 400: old > new.
	small := signed(10, t.root(10))
	code, _, _ = post(body(cur, nil, small))
	expect("old size beyond checkpoint", code, 400)

	// 422: a fork of the same length, and a rewritten history that is longer.
	f := &tree{hashes: memHashes{}}
	for i := 0; i < 1200; i++ {
		f.add([]byte(fmt.Sprintf("forked leaf %d", i)))
	}
	code, _, _ = post(body(cur, nil, signed(cur, f.root(cur))))
	expect("same size, different root", code, 422)
	code, _, _ = post(body(cur, f.proof(cur, 1200), signed(1200, f.root(1200))))
	expect("longer forked history", code, 422)
	// Honest growth with a corrupted proof.
	for i := 1000; i < 1100; i++ {
		t.add([]byte(fmt.Sprintf("leaf %d", i)))
	}
	bad := t.proof(cur, 1100)
	bad[0][0] ^= 1
	code, _, _ = post(body(cur, bad, signed(1100, t.root(1100))))
	expect("corrupted consistency proof", code, 422)

	// 403: a checkpoint signed by someone else under the log's name.
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	okey, _ := signerKey(*origin, other)
	osigner, _ := note.NewSigner(okey)
	text := torchwood.Checkpoint{Origin: *origin, Tree: tlog.Tree{N: 1100, Hash: t.root(1100)}}.String()
	forged, _ := note.Sign(&note.Note{Text: text}, osigner)
	code, _, _ = post(body(cur, t.proof(cur, 1100), forged))
	expect("signed by an unknown key", code, 403)

	// 404: unknown origin.
	other2 := torchwood.Checkpoint{Origin: "nobody.example/log", Tree: tlog.Tree{N: 0, Hash: t.root(0)}}.String()
	k2, _ := signerKey("nobody.example/log", other)
	s2, _ := note.NewSigner(k2)
	n2, _ := note.Sign(&note.Note{Text: other2}, s2)
	code, _, _ = post(body(0, nil, n2))
	expect("unknown origin", code, 404)

	// The honest extension still works after all that.
	cp = signed(1100, t.root(1100))
	code, _, resp = post(body(cur, t.proof(cur, 1100), cp))
	expectCosigned("honest growth after attacks", cp, code, resp)

	// Monitoring endpoint: GET <prefix>/<sha256(origin) hex>/checkpoint.
	h := sha256.Sum256([]byte(*origin))
	r, err := http.Get(*witnessURL + "/" + hex.EncodeToString(h[:]) + "/checkpoint")
	if err != nil {
		log.Fatal(err)
	}
	mb, _ := io.ReadAll(r.Body)
	policy := witnessPolicy()
	if c, _, err := torchwood.VerifyCheckpoint(mb, policy); err != nil || c.N != 1100 {
		log.Fatalf("FAIL monitoring endpoint: %v %s", err, mb)
	}
	fmt.Println("ok: monitoring endpoint serves the cosigned checkpoint")
	fmt.Println("PASS")
}
