// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func assertHIDServices(t *testing.T, root *regNode) {
	t.Helper()
	want := map[string]struct {
		page  uint64
		usage uint64
	}{
		"touchscreen":   {0x0D, 0x04},
		"stylus":        {0x0D, 0x20},
		"buttons":       {0x0C, 0x01},
		"accel":         {0xFF00, 0x03},
		"gyro":          {0xFF00, 0x09},
		"compass":       {0xFF00, 0x0A},
		"devicemotion":  {0xFF0C, 0x05},
		"orientation":   {0x20, 0x8A},
	}
	var platform *regNode
	for _, c := range root.children {
		if c.class == "AppleARMPE" {
			platform = c
			break
		}
	}
	if platform == nil {
		t.Fatal("missing AppleARMPE platform node")
	}
	for name, spec := range want {
		var found *regNode
		for _, c := range platform.children {
			if c.name == name {
				found = c
				break
			}
		}
		if found == nil {
			t.Fatalf("missing HID node %q under AppleARMPE", name)
		}
		if p, i := found.props.get("PrimaryUsagePage"); i < 0 || p != vNum(spec.page) {
			t.Fatalf("%s PrimaryUsagePage = %#v, want %#x", name, p, spec.page)
		}
		if u, i := found.props.get("PrimaryUsage"); i < 0 || u != vNum(spec.usage) {
			t.Fatalf("%s PrimaryUsage = %#v, want %#x", name, u, spec.usage)
		}
	}
}

func TestHIDServicesBuiltAndUpgradedInPlace(t *testing.T) {
	for _, tc := range []struct {
		model   string
		subType string
	}{
		{"iPhone14,7", "D27AP"},
		{"iPad14,1", "J310AP"},
		{"iPad14,5", "J620AP"},
	} {
		dt := &dtNode{
			props: []dtProp{
				{name: "name", value: []byte("device-tree\x00")},
				{name: "model", value: []byte(tc.model + "\x00")},
				{name: "target-sub-type", value: []byte(tc.subType + "\x00")},
			},
			children: []*dtNode{
				{props: []dtProp{{name: "name", value: []byte("disp0\x00")}}},
				{props: []dtProp{{name: "name", value: []byte("bluetooth\x00")}}},
			},
		}
		reg := buildRegistry(dt, false)
		assertUniqueRegNodeIDs(t, reg)
		assertHIDServices(t, reg)
		if findRegNode(reg, "bluetooth") != nil {
			t.Fatalf("%s: unemulated bluetooth DT node was not dropped", tc.model)
		}

		// Simulate an existing pre-upgrade registry.bin that only had touchscreen + buttons.
		for _, drop := range []string{"stylus", "accel", "gyro", "orientation"} {
			dropRegNode(reg, drop)
		}
		regPath := filepath.Join(t.TempDir(), "registry.bin")
		if err := os.WriteFile(regPath, serializeRegistry(reg), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := sanitizeRegistryFile(regPath); err != nil {
			t.Fatalf("%s sanitizeRegistryFile: %v", tc.model, err)
		}
		b, err := os.ReadFile(regPath)
		if err != nil {
			t.Fatal(err)
		}
		repaired, err := deserializeRegistry(b)
		if err != nil {
			t.Fatalf("%s deserializeRegistry: %v", tc.model, err)
		}
		assertUniqueRegNodeIDs(t, repaired)
		assertHIDServices(t, repaired)
		for _, sensor := range []string{"accel", "gyro", "orientation"} {
			n := findRegNode(repaired, sensor)
			if n == nil {
				t.Fatalf("%s: missing %s after sanitizeRegistryFile", tc.model, sensor)
			}
			if v, i := n.props.get("SensorPropertyReportingState"); i < 0 || v != vNum(1) {
				t.Fatalf("%s %s: SensorPropertyReportingState = %#v, want 1", tc.model, sensor, v)
			}
		}
	}
}
