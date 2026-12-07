// Copyright 2026 The Transparency Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package auditor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/incubator/vindex/internal/ingest"
	"github.com/transparency-dev/incubator/vindex/internal/kvstore"
	"github.com/transparency-dev/incubator/vindex/internal/mpt"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost/wasmhosttest"
	"github.com/transparency-dev/incubator/vindex/internal/wire"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api/layout"
	"golang.org/x/mod/sumdb/note"
)

type prunedTiledInputReader struct {
	origin       string
	signer       note.Signer
	leaves       [][]byte
	leafHashes   [][sha256.Size]byte
	tiles        map[string][]byte
	bundles      map[string][]byte
	rawCP        []byte
	minIdx       uint64
	corruptBundl int64 // if >= 0, flip a byte in this entry bundle

	tileReads   atomic.Int64
	bundleReads atomic.Int64
}

func foldPowerOfTwoHashes(hashes [][sha256.Size]byte) [sha256.Size]byte {
	layer := append([][sha256.Size]byte(nil), hashes...)
	for len(layer) > 1 {
		next := make([][sha256.Size]byte, len(layer)/2)
		for i := range next {
			h := rfc6962.DefaultHasher.HashChildren(layer[2*i][:], layer[2*i+1][:])
			copy(next[i][:], h)
		}
		layer = next
	}
	return layer[0]
}

func newPrunedTiledInputReader(t *testing.T, origin string, signer note.Signer, leaves [][]byte, minIdx uint64) *prunedTiledInputReader {
	t.Helper()
	treeSize := uint64(len(leaves))
	leafHashes := make([][sha256.Size]byte, len(leaves))
	for i, l := range leaves {
		leafHashes[i] = wire.LeafHash(l)
	}
	root := testBatchRoot(leaves)
	cp := log.Checkpoint{Origin: origin, Size: treeSize, Hash: root[:]}
	signed, err := note.Sign(&note.Note{Text: string(cp.Marshal())}, signer)
	if err != nil {
		t.Fatalf("sign input cp: %v", err)
	}

	tiles := make(map[string][]byte)
	bundles := make(map[string][]byte)
	numBundles := (treeSize + 255) / 256
	for b := range numBundles {
		start := b * 256
		end := min(start+256, treeSize)
		p := layout.PartialTileSize(0, b, treeSize)
		var rawB bytes.Buffer
		for _, entry := range leaves[start:end] {
			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(entry)))
			rawB.Write(lenBuf[:])
			rawB.Write(entry)
		}
		bundles[layout.EntriesPath(b, p)] = rawB.Bytes()

		t0 := make([]byte, 0, (end-start)*32)
		for i := start; i < end; i++ {
			t0 = append(t0, leafHashes[i][:]...)
		}
		tiles[layout.TilePath(0, b, p)] = t0
	}

	curHashes := make([][sha256.Size]byte, 0, treeSize/256)
	for b := range treeSize / 256 {
		curHashes = append(curHashes, foldPowerOfTwoHashes(leafHashes[b*256:(b+1)*256]))
	}
	for lvl := uint64(1); len(curHashes) > 0; lvl++ {
		nTiles := (uint64(len(curHashes)) + 255) / 256
		var nextHashes [][sha256.Size]byte
		for ti := range nTiles {
			start := ti * 256
			end := min(start+256, uint64(len(curHashes)))
			p := layout.PartialTileSize(lvl, ti, treeSize)
			buf := make([]byte, 0, (end-start)*32)
			for i := start; i < end; i++ {
				buf = append(buf, curHashes[i][:]...)
			}
			tiles[layout.TilePath(lvl, ti, p)] = buf
			if p == 0 {
				nextHashes = append(nextHashes, foldPowerOfTwoHashes(curHashes[start:end]))
			}
		}
		curHashes = nextHashes
	}

	return &prunedTiledInputReader{
		origin:       origin,
		signer:       signer,
		leaves:       leaves,
		leafHashes:   leafHashes,
		tiles:        tiles,
		bundles:      bundles,
		rawCP:        signed,
		minIdx:       minIdx,
		corruptBundl: -1,
	}
}

func (r *prunedTiledInputReader) ReadCheckpoint(_ context.Context) ([]byte, error) {
	return bytes.Clone(r.rawCP), nil
}

func (r *prunedTiledInputReader) ReadTile(_ context.Context, l, i uint64, p uint8) ([]byte, error) {
	r.tileReads.Add(1)
	endIdx := (i + 1) * (uint64(1) << ((l + 1) * 8))
	if p == 0 && r.minIdx > 0 && endIdx <= r.minIdx {
		return nil, fmt.Errorf("HTTP 410 Gone: tile (%d, %d) pruned below %d", l, i, r.minIdx)
	}
	data, ok := r.tiles[layout.TilePath(l, i, p)]
	if !ok {
		return nil, fmt.Errorf("tile not found: %s", layout.TilePath(l, i, p))
	}
	return bytes.Clone(data), nil
}

func (r *prunedTiledInputReader) ReadEntryBundle(_ context.Context, i uint64, p uint8) ([]byte, error) {
	r.bundleReads.Add(1)
	if p == 0 && r.minIdx > 0 && (i+1)*256 <= r.minIdx {
		return nil, fmt.Errorf("HTTP 410 Gone: bundle %d pruned below %d", i, r.minIdx)
	}
	data, ok := r.bundles[layout.EntriesPath(i, p)]
	if !ok {
		return nil, fmt.Errorf("bundle not found: %s", layout.EntriesPath(i, p))
	}
	out := bytes.Clone(data)
	if r.corruptBundl >= 0 && uint64(r.corruptBundl) == i && len(out) > 4 {
		out[len(out)-2] ^= 0x01
	}
	return out, nil
}

func makeTestKeysAndPolicies(t *testing.T, inOrigin, outOrigin string) (note.Signer, wire.Policy, note.Signer, wire.Policy) {
	t.Helper()
	inSKey, inVKey, err := note.GenerateKey(rand.Reader, inOrigin)
	if err != nil {
		t.Fatalf("GenerateKey(in): %v", err)
	}
	inSigner, _ := note.NewSigner(inSKey)
	inVerifier, _ := note.NewVerifier(inVKey)
	inPolicy, _ := wire.BuildPolicy(inOrigin, inVerifier, nil, 0)

	outSKey, outVKey, err := note.GenerateKey(rand.Reader, outOrigin)
	if err != nil {
		t.Fatalf("GenerateKey(out): %v", err)
	}
	outSigner, _ := note.NewSigner(outSKey)
	outVerifier, _ := note.NewVerifier(outVKey)
	outPolicy, _ := wire.BuildPolicy(outOrigin, outVerifier, nil, 0)
	return inSigner, inPolicy, outSigner, outPolicy
}

func TestInputCompactRangeMarshalRoundTrip(t *testing.T) {
	leaves := make([][]byte, 300)
	cr := &inputCompactRange{}
	for i := range leaves {
		leaves[i] = fmt.Appendf(nil, "entry-%d", i)
		cr.appendHash(wire.LeafHash(leaves[i]))
	}
	if got, want := cr.root(), testBatchRoot(leaves); got != want {
		t.Fatalf("root mismatch: got %x want %x", got, want)
	}
	raw := cr.marshal()
	decoded, err := unmarshalInputCompactRange(raw)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.size != cr.size || decoded.root() != cr.root() {
		t.Fatalf("round-trip mismatch: got size=%d root=%x, want size=%d root=%x", decoded.size, decoded.root(), cr.size, cr.root())
	}
}

func TestAuditorPrunedInputCompactRangeAndRestart(t *testing.T) {
	ctx := context.Background()
	const (
		totalInput = 600
		fromIdx    = 300
		inOrigin   = "test.example/in"
		outOrigin  = "test.example/out"
	)

	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, totalInput)
	for i := range totalInput {
		leaves[i] = fmt.Appendf(nil, "k%03d", i%50)
	}
	inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, fromIdx)
	inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
	inFetcher.SetAllowUnverifiedCheckpoints(true)

	// Compute genuine MPT roots at sizes 350, 400, 600 starting from fromIdx=300.
	refDB, err := kvstore.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("refDB: %v", err)
	}
	defer func() { _ = refDB.Close() }()
	refIdx := kvstore.NewKVIndexer(refDB)
	refMPT, err := mpt.Open(diskMPTDir(t))
	if err != nil {
		t.Fatalf("refMPT: %v", err)
	}
	defer func() { _ = refMPT.Close() }()

	outLog := &memoryLog{origin: outOrigin, signer: outSigner}
	prev := uint64(fromIdx)
	for _, target := range []uint64{350, 400, 600} {
		ki := make(map[string][]uint64)
		for i := prev; i < target; i++ {
			k := string(leaves[i])
			ki[k] = append(ki[k], i)
		}
		res, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{
			StartLeafIdx: prev,
			EndLeafIdx:   target,
			KeyIndices:   ki,
		}, nil, target)
		if err != nil {
			t.Fatalf("ref index %d: %v", target, err)
		}
		mptRoot, err := refMPT.CommitKeysWithVersion(res.ModifiedKeyValueRoots, int64(target))
		if err != nil {
			t.Fatalf("ref mpt %d: %v", target, err)
		}
		inRoot := testBatchRoot(leaves[:target])
		inCP := &log.Checkpoint{Origin: inOrigin, Size: target, Hash: inRoot[:]}
		outLog.Append(wire.FormatOutputLogLeafFull(mptRoot, fromIdx, inCP))
		prev = target
	}

	dbDir := t.TempDir()
	mptDir := diskMPTDir(t)
	fromVal := uint64(fromIdx)

	v, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		ExpectedFrom:    &fromVal,
		DBPath:          dbDir,
		MPTDir:          mptDir,
		CompactOnly:     true,
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := v.VerifyOnce(ctx); err != nil {
		t.Fatalf("VerifyOnce on pruned log failed: %v", err)
	}
	if st := v.Status(); st.VerifiedOutputSize != 3 || st.VerifiedInputSize != 600 {
		t.Fatalf("unexpected status: %+v", st)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Restart auditor and confirm persisted compact range reloads cleanly without re-seeding.
	tileReadsBeforeRestart := inReader.tileReads.Load()
	v2, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		ExpectedFrom:    &fromVal,
		DBPath:          dbDir,
		MPTDir:          mptDir,
		CompactOnly:     true,
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	})
	if err != nil {
		t.Fatalf("New (restart): %v", err)
	}
	defer func() { _ = v2.Close() }()
	if v2.inputCR == nil || v2.inputCR.size != 600 {
		t.Fatalf("expected persisted inputCR at size 600 after restart, got %+v", v2.inputCR)
	}
	if err := v2.VerifyOnce(ctx); err != nil {
		t.Fatalf("VerifyOnce after restart: %v", err)
	}
	if delta := inReader.tileReads.Load() - tileReadsBeforeRestart; delta != 0 {
		t.Fatalf("expected 0 tile reads on no-op restart, got %d", delta)
	}
}

func TestAuditorCompactRangeFaultAttribution(t *testing.T) {
	ctx := context.Background()
	const (
		totalInput = 300
		inOrigin   = "test.example/in"
		outOrigin  = "test.example/out"
	)

	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, totalInput)
	for i := range totalInput {
		leaves[i] = fmt.Appendf(nil, "k%03d", i)
	}

	refDB, _ := kvstore.Open(t.TempDir(), nil)
	defer func() { _ = refDB.Close() }()
	refIdx := kvstore.NewKVIndexer(refDB)
	refMPT, _ := mpt.Open(diskMPTDir(t))
	defer func() { _ = refMPT.Close() }()
	ki := make(map[string][]uint64)
	for i := range uint64(totalInput) {
		ki[string(leaves[i])] = []uint64{i}
	}
	res, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{StartLeafIdx: 0, EndLeafIdx: totalInput, KeyIndices: ki}, nil, totalInput)
	if err != nil {
		t.Fatalf("ref index: %v", err)
	}
	mptRoot, err := refMPT.CommitKeysWithVersion(res.ModifiedKeyValueRoots, totalInput)
	if err != nil {
		t.Fatalf("ref mpt: %v", err)
	}
	realInRoot := testBatchRoot(leaves)

	t.Run("corrupted_bundle_is_retryable", func(t *testing.T) {
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		inReader.corruptBundl = 1 // mutate bundle 1 in transit while outLeaf.InputRoot is authentic
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		inCP := &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: realInRoot[:]}
		outLog.Append(wire.FormatOutputLogLeafFull(mptRoot, 0, inCP))

		v, err := New(Config{
			InputLogOrigin:  inOrigin,
			InputLogPolicy:  inPol,
			OutputLogOrigin: outOrigin,
			OutputLogPolicy: outPol,
			WASMHost:        wasmhosttest.Host(),
			DBPath:          t.TempDir(),
			MPTDir:          diskMPTDir(t),
			CompactOnly:     true,
			inputFetcher:    inFetcher,
			outputFetcher:   outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		err = v.VerifyOnce(ctx)
		if err == nil {
			t.Fatal("expected error on corrupted entry bundle, got nil")
		}
		if st := v.Status(); st.IsHalted {
			t.Fatalf("corrupted input bundle in transit must remain retryable (not halt), got halt: %v", st.HaltError)
		}
	})

	t.Run("forged_input_root_halts", func(t *testing.T) {
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		forgedInRoot := realInRoot
		forgedInRoot[0] ^= 0xFF
		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		inCP := &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: forgedInRoot[:]}
		outLog.Append(wire.FormatOutputLogLeafFull(mptRoot, 0, inCP))

		v, err := New(Config{
			InputLogOrigin:  inOrigin,
			InputLogPolicy:  inPol,
			OutputLogOrigin: outOrigin,
			OutputLogPolicy: outPol,
			WASMHost:        wasmhosttest.Host(),
			DBPath:          t.TempDir(),
			MPTDir:          diskMPTDir(t),
			CompactOnly:     true,
			inputFetcher:    inFetcher,
			outputFetcher:   outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		err = v.VerifyOnce(ctx)
		if !errors.Is(err, errConsistencyFailed) {
			t.Fatalf("expected errConsistencyFailed on forged input-root, got: %v", err)
		}
		if st := v.Status(); !st.IsHalted {
			t.Fatal("forged input-root must trigger permanent forensic halt")
		}
	})
}
