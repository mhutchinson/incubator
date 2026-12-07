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

package kvstore

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"runtime"
	"slices"

	"github.com/cockroachdb/pebble"
	"golang.org/x/sync/errgroup"
)

const (
	prefixCompactRangeByte byte = 'r'
	compactRangeKeyLen          = 1 + sha256.Size // 'r' + 32-byte KeyHash
)

type compactEntry struct {
	hasLast bool
	lastIdx uint64
	cr      *compactRange
}

func (e compactEntry) clone() compactEntry {
	return compactEntry{
		hasLast: e.hasLast,
		lastIdx: e.lastIdx,
		cr:      e.cr.clone(),
	}
}

func encodeCompactRangeKey(keyHash [sha256.Size]byte) [compactRangeKeyLen]byte {
	var k [compactRangeKeyLen]byte
	k[0] = prefixCompactRangeByte
	copy(k[1:], keyHash[:])
	return k
}

func marshalCompactEntry(dst []byte, e compactEntry) []byte {
	need := 16 + len(e.cr.Hashes)*sha256.Size
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	binary.BigEndian.PutUint64(dst[0:8], e.lastIdx)
	binary.BigEndian.PutUint64(dst[8:16], e.cr.Preceding)
	off := 16
	for _, h := range e.cr.Hashes {
		copy(dst[off:off+sha256.Size], h[:])
		off += sha256.Size
	}
	return dst
}

func unmarshalCompactEntry(b []byte) (compactEntry, error) {
	if len(b) < 16 {
		return compactEntry{}, fmt.Errorf("compact range record too short: %d bytes", len(b))
	}
	lastIdx := binary.BigEndian.Uint64(b[0:8])
	preceding := binary.BigEndian.Uint64(b[8:16])
	wantHashes := bits.OnesCount64(preceding)
	wantLen := 16 + wantHashes*sha256.Size
	if len(b) != wantLen {
		return compactEntry{}, fmt.Errorf("compact range record length %d != expected %d for preceding=%d", len(b), wantLen, preceding)
	}
	hashes := make([][sha256.Size]byte, wantHashes)
	off := 16
	for i := range wantHashes {
		copy(hashes[i][:], b[off:off+sha256.Size])
		off += sha256.Size
	}
	return compactEntry{
		hasLast: preceding > 0,
		lastIdx: lastIdx,
		cr: &compactRange{
			Preceding: preceding,
			Hashes:    hashes,
		},
	}, nil
}

// CompactIndexer maintains only per-key RFC 6962 compact ranges ('r' + KeyHash) without
// storing historical entry-index chunks. It is designed for auditors that only need to
// recompute each key's value_root rather than serve /values pagination.
type CompactIndexer struct {
	db       *DB
	inMemory bool

	// Sharded in-memory store used when inMemory is true (zero Pebble chunk I/O).
	shards [256]map[[sha256.Size]byte]compactEntry

	// Two-generational cache used when backed by Pebble on disk.
	currentCache  map[[sha256.Size]byte]compactEntry
	previousCache map[[sha256.Size]byte]compactEntry
	maxCacheSize  int
	numWorkers    int
	hasUnsynced   bool
}

// NewCompactIndexer creates a compact-range-only indexer backed by db.
// When inMemory is true, compact range records are kept exclusively in sharded Go maps
// (while db still stores small watermark metadata).
func NewCompactIndexer(db *DB, inMemory bool) *CompactIndexer {
	ci := &CompactIndexer{
		db:           db,
		inMemory:     inMemory,
		maxCacheSize: defaultGenChunkCacheSize,
		numWorkers:   min(16, max(1, runtime.GOMAXPROCS(0)/2)),
	}
	if inMemory {
		for i := range ci.shards {
			ci.shards[i] = make(map[[sha256.Size]byte]compactEntry)
		}
	} else {
		ci.currentCache = make(map[[sha256.Size]byte]compactEntry, 1024)
	}
	return ci
}

// ClearCache evicts cached compact range entries (for disk-backed mode).
func (c *CompactIndexer) ClearCache() {
	if !c.inMemory {
		c.currentCache = make(map[[sha256.Size]byte]compactEntry, 1024)
		c.previousCache = nil
	}
}

func (c *CompactIndexer) lookupCache(keyHash [sha256.Size]byte) (compactEntry, bool) {
	if e, ok := c.currentCache[keyHash]; ok {
		return e, true
	}
	if c.previousCache != nil {
		if e, ok := c.previousCache[keyHash]; ok {
			return e, true
		}
	}
	return compactEntry{}, false
}

func (c *CompactIndexer) promoteCache(entries map[[sha256.Size]byte]compactEntry) {
	if c.inMemory || len(entries) == 0 {
		return
	}
	if len(c.currentCache)+len(entries) > c.maxCacheSize {
		c.previousCache = c.currentCache
		c.currentCache = make(map[[sha256.Size]byte]compactEntry, max(1024, len(entries)))
	}
	for kh, e := range entries {
		c.currentCache[kh] = e
	}
}

func (c *CompactIndexer) loadFromDB(pDB *pebble.DB, keyHash [sha256.Size]byte) (compactEntry, error) {
	k := encodeCompactRangeKey(keyHash)
	val, closer, err := pDB.Get(k[:])
	if err != nil {
		if errors.Is(err, pebble.ErrNotFound) {
			return compactEntry{cr: newCompactRange()}, nil
		}
		return compactEntry{}, err
	}
	defer func() { _ = closer.Close() }()
	return unmarshalCompactEntry(val)
}

type compactKeyTask struct {
	key     string
	keyHash [sha256.Size]byte
	indices []uint64
}

type compactWrite struct {
	key [compactRangeKeyLen]byte
	val []byte
}

func (c *CompactIndexer) processBatch(
	ctx context.Context,
	pBatch *pebble.Batch,
	persistedKVSize uint64,
	batch *MappedBatch,
	targetSize uint64,
	stageOnly bool,
) (map[string][sha256.Size]byte, map[[sha256.Size]byte]compactEntry, uint64, error) {
	if batch == nil || batch.EndLeafIdx <= batch.StartLeafIdx {
		return make(map[string][sha256.Size]byte), nil, persistedKVSize, nil
	}

	effectiveEnd := batch.EndLeafIdx
	if targetSize > 0 && effectiveEnd > targetSize {
		effectiveEnd = targetSize
	}
	newKVSize := max(persistedKVSize, effectiveEnd)

	if len(batch.KeyIndices) == 0 {
		return make(map[string][sha256.Size]byte), nil, newKVSize, nil
	}

	numWorkers := min(c.numWorkers, len(batch.KeyIndices))
	if numWorkers < 1 {
		numWorkers = 1
	}

	buckets := make([][]compactKeyTask, numWorkers)
	for k, idxs := range batch.KeyIndices {
		if len(idxs) == 0 {
			continue
		}
		kh := sha256.Sum256([]byte(k))
		w := int(kh[0]) * numWorkers / 256
		buckets[w] = append(buckets[w], compactKeyTask{
			key:     k,
			keyHash: kh,
			indices: idxs,
		})
	}

	workerRoots := make([]map[string][sha256.Size]byte, numWorkers)
	workerCache := make([]map[[sha256.Size]byte]compactEntry, numWorkers)
	workerWrites := make([][]compactWrite, numWorkers)

	var pDB *pebble.DB
	if !c.inMemory {
		c.db.closeMu.RLock()
		defer c.db.closeMu.RUnlock()
		if c.db.closed {
			return nil, nil, 0, ErrClosed
		}
		pDB = c.db.db
	}

	g, gCtx := errgroup.WithContext(ctx)
	for w := range numWorkers {
		tasks := buckets[w]
		if len(tasks) == 0 {
			continue
		}
		g.Go(func() error {
			roots := make(map[string][sha256.Size]byte, len(tasks))
			var cached map[[sha256.Size]byte]compactEntry
			var writes []compactWrite
			if !c.inMemory || stageOnly {
				cached = make(map[[sha256.Size]byte]compactEntry, len(tasks))
			}
			if !c.inMemory {
				writes = make([]compactWrite, 0, len(tasks))
			}
			var sortBuf []uint64

			for _, task := range tasks {
				if gCtx.Err() != nil {
					return gCtx.Err()
				}
				sortBuf = append(sortBuf[:0], task.indices...)
				if len(sortBuf) > 1 {
					slices.Sort(sortBuf)
					sortBuf = slices.Compact(sortBuf)
				}

				var entry compactEntry
				if c.inMemory {
					shard := c.shards[task.keyHash[0]]
					if existing, ok := shard[task.keyHash]; ok {
						if stageOnly {
							entry = existing.clone()
						} else {
							entry = existing
						}
					} else {
						entry = compactEntry{cr: newCompactRange()}
					}
				} else {
					if existing, ok := c.lookupCache(task.keyHash); ok {
						if stageOnly {
							entry = existing.clone()
						} else {
							entry = existing
						}
					} else {
						loaded, err := c.loadFromDB(pDB, task.keyHash)
						if err != nil {
							return err
						}
						entry = loaded
					}
				}

				modified := false
				for _, idx := range sortBuf {
					if targetSize > 0 && idx >= targetSize {
						continue
					}
					if entry.hasLast && idx <= entry.lastIdx {
						continue
					}
					entry.cr.appendIndex(idx)
					entry.hasLast = true
					entry.lastIdx = idx
					modified = true
				}

				if entry.cr.Preceding > 0 {
					roots[task.key] = entry.cr.root()
				}
				if modified {
					if c.inMemory {
						if stageOnly {
							cached[task.keyHash] = entry
						} else {
							c.shards[task.keyHash[0]][task.keyHash] = entry
						}
					} else {
						cached[task.keyHash] = entry
						val := marshalCompactEntry(nil, entry)
						writes = append(writes, compactWrite{
							key: encodeCompactRangeKey(task.keyHash),
							val: val,
						})
					}
				}
			}
			workerRoots[w] = roots
			workerCache[w] = cached
			workerWrites[w] = writes
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, nil, 0, err
	}

	allRoots := make(map[string][sha256.Size]byte, len(batch.KeyIndices))
	var allCache map[[sha256.Size]byte]compactEntry
	if !c.inMemory || stageOnly {
		allCache = make(map[[sha256.Size]byte]compactEntry, len(batch.KeyIndices))
	}
	for w := range numWorkers {
		for k, r := range workerRoots[w] {
			allRoots[k] = r
		}
		for kh, e := range workerCache[w] {
			allCache[kh] = e
		}
		if pBatch != nil {
			for _, wr := range workerWrites[w] {
				if err := pBatch.Set(wr.key[:], wr.val, nil); err != nil {
					return nil, nil, 0, err
				}
			}
		}
	}

	return allRoots, allCache, newKVSize, nil
}

// IndexMappedBatch updates compact ranges for batch and persists them to Pebble (or in-memory shards).
func (c *CompactIndexer) IndexMappedBatch(ctx context.Context, batch *MappedBatch, rawTargetCP []byte, targetSize uint64) (*IndexResult, error) {
	persistedKVSize, err := c.db.GetUint64(KeyMetaKVSize)
	if err != nil {
		return nil, fmt.Errorf("failed to read persisted kv_size: %w", err)
	}
	if batch == nil {
		return &IndexResult{
			NewKVSize:             persistedKVSize,
			ModifiedKeyValueRoots: make(map[string][sha256.Size]byte),
		}, nil
	}

	b := c.db.newBatch(false)
	if b.err != nil {
		return nil, b.err
	}
	defer func() { _ = b.Close() }()

	roots, newCache, newKVSize, err := c.processBatch(ctx, b.b, persistedKVSize, batch, targetSize, false)
	if err != nil {
		c.ClearCache()
		return nil, err
	}

	sync := targetSize == 0 || newKVSize >= targetSize
	if newKVSize > persistedKVSize {
		if err := b.SetUint64(KeyMetaKVSize, newKVSize); err != nil {
			return nil, err
		}
		if sync && len(rawTargetCP) > 0 {
			if err := b.Set(KeyMetaKVCheckpoint, rawTargetCP); err != nil {
				return nil, err
			}
		}
		if err := c.db.Apply(b, sync); err != nil {
			c.ClearCache()
			return nil, fmt.Errorf("failed to commit compact range batch: %w", err)
		}
		_ = b.Close()
		if sync && c.hasUnsynced {
			if err := c.db.Sync(); err != nil {
				return nil, err
			}
			c.hasUnsynced = false
		} else if !sync {
			c.hasUnsynced = true
		}
	}

	c.promoteCache(newCache)
	return &IndexResult{
		NewKVSize:             newKVSize,
		ModifiedKeyValueRoots: roots,
	}, nil
}

// StageMappedBatch stages compact range mutations into staged without mutating committed state until db.Apply(staged).
func (c *CompactIndexer) StageMappedBatch(ctx context.Context, staged *Batch, persistedKVSize uint64, batch *MappedBatch, targetSize uint64) (*IndexResult, error) {
	if staged == nil || staged.b == nil {
		return nil, errors.New("kvstore: StageMappedBatch requires non-nil Batch")
	}
	roots, stagedEntries, newKVSize, err := c.processBatch(ctx, staged.b, persistedKVSize, batch, targetSize, true)
	if err != nil {
		return nil, err
	}
	if len(stagedEntries) > 0 {
		staged.onApply = append(staged.onApply, func() {
			if c.inMemory {
				for kh, e := range stagedEntries {
					c.shards[kh[0]][kh] = e
				}
			} else {
				c.promoteCache(stagedEntries)
			}
		})
	}
	return &IndexResult{
		NewKVSize:             newKVSize,
		ModifiedKeyValueRoots: roots,
	}, nil
}

// GetKeyValueRoots returns the current value_root for each key in keys.
func (c *CompactIndexer) GetKeyValueRoots(ctx context.Context, keys []string, _ uint64) (map[string][sha256.Size]byte, error) {
	roots := make(map[string][sha256.Size]byte, len(keys))
	var pDB *pebble.DB
	if !c.inMemory {
		c.db.closeMu.RLock()
		defer c.db.closeMu.RUnlock()
		if c.db.closed {
			return nil, ErrClosed
		}
		pDB = c.db.db
	}
	for _, k := range keys {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		kh := sha256.Sum256([]byte(k))
		var entry compactEntry
		if c.inMemory {
			if e, ok := c.shards[kh[0]][kh]; ok {
				entry = e
			}
		} else if e, ok := c.lookupCache(kh); ok {
			entry = e
		} else {
			loaded, err := c.loadFromDB(pDB, kh)
			if err != nil {
				return nil, err
			}
			entry = loaded
		}
		if entry.cr != nil && entry.cr.Preceding > 0 {
			roots[k] = entry.cr.root()
		}
	}
	return roots, nil
}
