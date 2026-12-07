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
	"testing"
)

func TestCompactIndexerMatchesKVIndexer(t *testing.T) {
	ctx := context.Background()

	batches := []*MappedBatch{
		{
			StartLeafIdx: 0,
			EndLeafIdx:   100,
			KeyIndices: map[string][]uint64{
				"alpha": {0, 5, 5, 42},
				"beta":  {1, 99},
			},
		},
		{
			StartLeafIdx: 100,
			EndLeafIdx:   70000, // crosses 65,536 window boundary
			KeyIndices: map[string][]uint64{
				"alpha": {42, 65535, 65536, 69999}, // includes duplicate 42 from prior batch
				"gamma": {65536, 65537},
			},
		},
	}

	fullDB, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("Open fullDB: %v", err)
	}
	defer func() { _ = fullDB.Close() }()
	fullIdx := NewKVIndexer(fullDB)

	for _, inMem := range []bool{false, true} {
		name := "disk"
		dir := t.TempDir()
		if inMem {
			name = "memory"
			dir = ""
		}
		t.Run(name, func(t *testing.T) {
			cmpDB, err := Open(dir, &Options{CacheSizeMB: 16, MemTableSizeMB: 4})
			if err != nil {
				t.Fatalf("Open cmpDB: %v", err)
			}
			defer func() { _ = cmpDB.Close() }()
			cmpIdx := NewCompactIndexer(cmpDB, inMem)

			// Re-open fresh fullDB per subtest so persistedKVSize starts at 0.
			refDB, err := Open(t.TempDir(), nil)
			if err != nil {
				t.Fatalf("Open refDB: %v", err)
			}
			defer func() { _ = refDB.Close() }()
			refIdx := NewKVIndexer(refDB)
			_ = fullIdx

			for i, b := range batches {
				refRes, err := refIdx.IndexMappedBatch(ctx, b, nil, b.EndLeafIdx)
				if err != nil {
					t.Fatalf("batch %d ref IndexMappedBatch: %v", i, err)
				}
				cmpRes, err := cmpIdx.IndexMappedBatch(ctx, b, nil, b.EndLeafIdx)
				if err != nil {
					t.Fatalf("batch %d cmp IndexMappedBatch: %v", i, err)
				}
				if refRes.NewKVSize != cmpRes.NewKVSize {
					t.Fatalf("batch %d NewKVSize mismatch: got %d want %d", i, cmpRes.NewKVSize, refRes.NewKVSize)
				}
				for k, wantRoot := range refRes.ModifiedKeyValueRoots {
					if gotRoot := cmpRes.ModifiedKeyValueRoots[k]; gotRoot != wantRoot {
						t.Fatalf("batch %d key %q root mismatch: got %x want %x", i, k, gotRoot, wantRoot)
					}
				}
			}

			// Verify StageMappedBatch uncommitted rollback does not mutate state.
			uncommitted := cmpDB.NewIndexedBatch()
			stagedBatch := &MappedBatch{
				StartLeafIdx: 70000,
				EndLeafIdx:   70010,
				KeyIndices:   map[string][]uint64{"alpha": {70005}},
			}
			if _, err := cmpIdx.StageMappedBatch(ctx, uncommitted, 70000, stagedBatch, 70010); err != nil {
				t.Fatalf("StageMappedBatch: %v", err)
			}
			_ = uncommitted.Close()

			// Clear cache and verify GetKeyValueRoots still matches refIdx at 70000.
			cmpIdx.ClearCache()
			gotRoots, err := cmpIdx.GetKeyValueRoots(ctx, []string{"alpha", "beta", "gamma"}, 70000)
			if err != nil {
				t.Fatalf("GetKeyValueRoots: %v", err)
			}
			wantRoots, err := refIdx.GetKeyValueRoots(ctx, []string{"alpha", "beta", "gamma"}, 70000)
			if err != nil {
				t.Fatalf("ref GetKeyValueRoots: %v", err)
			}
			for k, want := range wantRoots {
				if got := gotRoots[k]; got != want {
					t.Fatalf("after rollback key %q root mismatch: got %x want %x", k, got, want)
				}
			}
		})
	}
}
