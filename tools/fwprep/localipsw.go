// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
)

type localMemberSpec struct {
	name   string
	size   uint64
	stored bool
}

func membersForFirmware(fw firmwareMembers) []localMemberSpec {
	return []localMemberSpec{
		{deviceTreeDir + fw.deviceTree, fw.deviceTreeSize, false},
		{fw.cryptex, fw.cryptexSize, true},
		{fw.system, fw.systemSize, true},
	}
}

// Default iPhone14,7 member table kept addressable for unit tests.
var localMembers = membersForFirmware(knownFirmwares[0])

type localIPSW struct {
	source   io.ReaderAt
	size     int64
	fw       firmwareMembers
	treeName string
	members  map[string]*zip.File
}

func openLocalIPSW(f *os.File) (*localIPSW, error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("local IPSW must be seekable: %w", err)
	}
	for _, fw := range knownFirmwares {
		if size == fw.ipswSize {
			return parseLocalIPSWFor(f, size, fw, membersForFirmware(fw))
		}
	}
	return nil, fmt.Errorf("wrong IPSW size: %d (expected %d for iPhone 14 or %d for iPad mini 6)",
		size, knownFirmwares[0].ipswSize, knownFirmwares[1].ipswSize)
}

func parseLocalIPSW(source io.ReaderAt, size int64) (*localIPSW, error) {
	// Try localMembers first (used by unit tests), then any other known firmware variant.
	firstErr := error(nil)
	if a, err := parseLocalIPSWFor(source, size, knownFirmwares[0], localMembers); err == nil {
		return a, nil
	} else {
		firstErr = err
	}
	for i := 1; i < len(knownFirmwares); i++ {
		fw := knownFirmwares[i]
		if a, err := parseLocalIPSWFor(source, size, fw, membersForFirmware(fw)); err == nil {
			return a, nil
		}
	}
	return nil, firstErr
}

func parseLocalIPSWFor(source io.ReaderAt, size int64, fw firmwareMembers, specs []localMemberSpec) (*localIPSW, error) {
	z, err := zip.NewReader(source, size)
	if err != nil {
		return nil, err
	}
	a := &localIPSW{
		source:   source,
		size:     size,
		fw:       fw,
		treeName: specs[0].name,
		members:  map[string]*zip.File{},
	}
	for _, m := range specs {
		for _, f := range z.File {
			if f.Name != m.name {
				continue
			}
			if a.members[m.name] != nil {
				return nil, fmt.Errorf("duplicate member %s", m.name)
			}
			a.members[m.name] = f
		}
		f := a.members[m.name]
		if f == nil || f.UncompressedSize64 != m.size {
			return nil, fmt.Errorf("missing or wrong-sized member %s", m.name)
		}
		if m.stored && (f.Method != zip.Store || f.CompressedSize64 != m.size) {
			return nil, fmt.Errorf("%s is compressed; direct reading requires ZIP Store", m.name)
		}
	}
	return a, nil
}

func (a *localIPSW) section(name string) (io.ReaderAt, int64, error) {
	f := a.members[name]
	if f == nil || f.Method != zip.Store {
		return nil, 0, fmt.Errorf("not a stored member: %s", name)
	}
	off, err := f.DataOffset()
	n := int64(f.UncompressedSize64)
	if err != nil || off < 0 || n < 0 || off > a.size || n > a.size-off {
		return nil, 0, fmt.Errorf("invalid member range: %s", name)
	}
	return io.NewSectionReader(a.source, off, n), n, nil
}

func (a *localIPSW) tree() ([]byte, error) {
	f := a.members[a.treeName]
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, int64(f.UncompressedSize64)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(b)) != f.UncompressedSize64 {
		return nil, fmt.Errorf("device tree size mismatch")
	}
	return b, nil
}
