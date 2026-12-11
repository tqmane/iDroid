// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/blacktop/lzfse-cgo"
)

// The IOKit registry ikernel serves (System/Library/Caches/idroid/registry.bin): the
// device's own DeviceTree, as iBoot hands it to XNU with placeholders filled in, in the
// IODeviceTree plane, and the IOService plane's services the system looks up (AMFI,
// IOResources, power, storage, input, the display). ikernel reads it (kernel/iokit.cpp).
//
// Output: OSSerializeBinary of a node tree; each node is a dictionary
//   {"name", "class", "chain" (classes, most derived first), "id",
//    "planes" (1 IOService, 2 IODeviceTree), "props", "children"}

// ---- values: what OSSerializeBinary has, in an order that is kept ----

type kv struct {
	k string
	v value
}

type value interface{}

type (
	vStr   string
	vData  []byte
	vNum   uint64 // 64-bit
	vU32   uint64 // 32-bit
	vBool  bool
	vArray []value
	vDict  []kv
)

func (d vDict) get(k string) (value, int) {
	for i, e := range d {
		if e.k == k {
			return e.v, i
		}
	}
	return nil, -1
}

// set replaces a key where it is (as a Python dict does) or appends it.
func (d *vDict) set(k string, v value) {
	if _, i := d.get(k); i >= 0 {
		(*d)[i].v = v
		return
	}
	*d = append(*d, kv{k, v})
}

func (d *vDict) del(k string) {
	if _, i := d.get(k); i >= 0 {
		*d = append((*d)[:i], (*d)[i+1:]...)
	}
}

// ---- the DeviceTree (flattened, as in XNU's pexpert/DeviceTree) ----

type dtProp struct {
	name        string
	value       []byte
	placeholder bool
}

type dtNode struct {
	props    []dtProp
	children []*dtNode
}

func (n *dtNode) prop(name string) ([]byte, bool) {
	for _, p := range n.props {
		if p.name == name {
			return p.value, true
		}
	}
	return nil, false
}

func parseDT(b []byte) (*dtNode, error) {
	var node func(off int) (*dtNode, int, error)
	node = func(off int) (*dtNode, int, error) {
		if off+8 > len(b) {
			return nil, 0, fmt.Errorf("short device tree")
		}
		nprops, nchildren := int(le.Uint32(b[off:])), int(le.Uint32(b[off+4:]))
		off += 8
		n := &dtNode{}
		for i := 0; i < nprops; i++ {
			if off+36 > len(b) {
				return nil, 0, fmt.Errorf("short device tree")
			}
			name := string(bytes.SplitN(b[off:off+32], []byte{0}, 2)[0])
			length := le.Uint32(b[off+32:])
			placeholder := length&0x80000000 != 0
			length &= 0x7FFFFFFF
			if off+36+int(length) > len(b) {
				return nil, 0, fmt.Errorf("short device tree")
			}
			n.props = append(n.props, dtProp{name, b[off+36 : off+36+int(length)], placeholder})
			off += 36 + int((length+3)&^3)
		}
		for i := 0; i < nchildren; i++ {
			c, next, err := node(off)
			if err != nil {
				return nil, 0, err
			}
			n.children = append(n.children, c)
			off = next
		}
		return n, off, nil
	}
	n, _, err := node(0)
	return n, err
}

// im4pPayload is the payload of an IM4P (DER), LZFSE-decompressed where it is compressed.
func im4pPayload(b []byte) ([]byte, error) {
	// SEQUENCE { IA5String "IM4P", IA5String type, IA5String description, OCTET STRING
	// payload, [SEQUENCE { INTEGER algorithm, INTEGER size }] }
	header := func(p int) (tag byte, start, end int, err error) {
		if p+2 > len(b) {
			return 0, 0, 0, fmt.Errorf("short IM4P")
		}
		tag = b[p]
		l := int(b[p+1])
		start = p + 2
		if l&0x80 != 0 {
			n := l & 0x7F
			if n > 4 || start+n > len(b) {
				return 0, 0, 0, fmt.Errorf("bad IM4P length")
			}
			l = 0
			for i := 0; i < n; i++ {
				l = l<<8 | int(b[start+i])
			}
			start += n
		}
		if start+l > len(b) {
			return 0, 0, 0, fmt.Errorf("short IM4P")
		}
		return tag, start, start + l, nil
	}
	tag, p, end, err := header(0)
	if err != nil || tag != 0x30 {
		return nil, fmt.Errorf("not an IM4P")
	}
	var fields [][]byte
	var tags []byte
	for p < end {
		t, s, e, err := header(p)
		if err != nil {
			return nil, err
		}
		fields, tags = append(fields, b[s:e]), append(tags, t)
		p = e
	}
	if len(fields) < 4 || string(fields[0]) != "IM4P" || tags[3] != 0x04 {
		return nil, fmt.Errorf("not an IM4P")
	}
	payload := fields[3]
	if bytes.HasPrefix(payload, []byte("bvx")) {
		out := lzfse.DecodeBuffer(payload)
		if len(out) == 0 {
			return nil, fmt.Errorf("cannot decompress the IM4P payload")
		}
		return out, nil
	}
	return payload, nil
}

// ---- the registry ----

type regNode struct {
	name, class string
	chain       []string
	planes      uint64
	props       vDict
	id          uint64
	children    []*regNode
}

type deviceProfile struct {
	model        string
	subType      string
	compatible   []byte
	serial       string
	mlb          string
	modelNum     string
	regModelNum  string
	boardID      uint32
	displayScale uint32
}

func profileForDT(dt *dtNode) deviceProfile {
	model := "iPhone14,7"
	if v, ok := dt.prop("model"); ok && cstr(v) != "" {
		model = cstr(v)
	}
	subType := "D27AP"
	if v, ok := dt.prop("target-sub-type"); ok && cstr(v) != "" {
		subType = cstr(v)
	}
	compat := []byte(subType + "\x00" + model + "\x00AppleARM\x00")
	if v, ok := dt.prop("compatible"); ok && len(v) > 0 {
		compat = v
	}
	if strings.HasPrefix(model, "iPad") {
		return deviceProfile{
			model:        model,
			subType:      subType,
			compatible:   compat,
			serial:       "F2LXJ0NNJ310",
			mlb:          "C07J31000000000AB",
			modelNum:     "MK7M3",
			regModelNum:  "A2567",
			boardID:      0x04,
			displayScale: 2,
		}
	}
	return deviceProfile{
		model:        model,
		subType:      subType,
		compatible:   compat,
		serial:       "F2LXJ0NN0D27",
		mlb:          "C07D27000000000AB",
		modelNum:     "MPUX3",
		regModelNum:  "A2649",
		boardID:      0x0E,
		displayScale: 3,
	}
}

func fillsForProfile(prof deviceProfile) map[string][]byte {
	return map[string][]byte{
		"serial-number":           []byte(prof.serial + "\x00"),
		"mlb-serial-number":       []byte(prof.mlb + "\x00"),
		"region-info":             []byte("CH/A\x00"),
		"model-number":            []byte(prof.modelNum + "\x00"),
		"regulatory-model-number": []byte(prof.regModelNum + "\x00"),
		"config-number":           make([]byte, 16),
		"unique-chip-id":          u64(0x001A2B3C4D5E6F70),
		"chip-id":                 u32(0x8110),
		"board-id":                u32(prof.boardID),
		"mac-address-wifi0":       {0x02, 0xd2, 0x7a, 0x00, 0x00, 0x01},
		"mac-address-bluetooth0":  {0x02, 0xd2, 0x7a, 0x00, 0x00, 0x02},
		"mac-address-ethernet0":   {0x02, 0xd2, 0x7a, 0x00, 0x00, 0x03},
		"local-mac-address":       {0x02, 0xd2, 0x7a, 0x00, 0x00, 0x01},
	}
}

func addedForProfile(prof deviceProfile) map[string][]kv {
	return map[string][]kv{
		"sep": {{"sepfw-loaded", vData(u32(1))}},
		"chosen": {
			{"display-scale", vData(u32(prof.displayScale))},
			{"certificate-production-status", vData(u32(1))},
			{"certificate-security-mode", vData(u32(1))},
			{"effective-production-status-ap", vData(u32(0))},
			{"effective-production-status-sep", vData(u32(1))},
			{"effective-security-mode-ap", vData(u32(1))},
			{"effective-security-mode-sep", vData(u32(1))},
		},
	}
}

// Nodes left out: hardware whose absence the system handles (xART: no gigalocker, no SEP
// object storage).
var removed = map[string]bool{"xART": true}

// Unemulated DeviceTree subtrees removed after conversion:
//   - wlan / baseband: no Wi-Fi chip or cellular modem is emulated; leaving them makes launchd
//     and telephony wait on drivers that never answer.
//   - dispext0 / dcpext / dcpext-expert / dart-dcpext / dart-dispext0 / dp-audio1: iPad trees
//     declare an external DisplayPort display pipe with no IOMobileFramebufferShim attached.
//   - spmi-backlight: LCD iPads declare an SPMI hardware backlight driver (AppleARMBacklight)
//     that is not emulated; dropping it and normalizing backlight + core-brightness routes
//     CoreBrightness through CABrightnessControl / IOMobileFramebufferShim as on iPhone.
var droppedDTNodes = []string{
	"wlan",
	"bluetooth",
	"baseband",
	"dispext0",
	"dcpext",
	"dcpext-expert",
	"dart-dcpext",
	"dart-dispext0",
	"dp-audio1",
	"spmi-backlight",
}

func u32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
func u64(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

func cstr(b []byte) string { return string(bytes.SplitN(b, []byte{0}, 2)[0]) }

var base = []string{"IOService", "IORegistryEntry", "OSObject"}

func cat(a []string, b ...string) []string { return append(append([]string{}, b...), a...) }

type ids struct{ next uint64 }

func (i *ids) take() uint64 { i.next++; return i.next - 1 }

func maxRegNodeID(n *regNode) uint64 {
	m := n.id
	for _, c := range n.children {
		if cm := maxRegNodeID(c); cm > m {
			m = cm
		}
	}
	return m
}

func dtToNodes(n *dtNode, id *ids, fills map[string][]byte, added map[string][]kv) *regNode {
	var props vDict
	for _, p := range n.props {
		if p.placeholder {
			if f, ok := fills[p.name]; ok {
				props.set(p.name, vData(f))
			}
			continue
		}
		props.set(p.name, vData(p.value))
	}
	name := "device-tree"
	if v, ok := n.prop("name"); ok && cstr(v) != "" {
		name = cstr(v)
	}
	for _, e := range added[name] {
		props.set(e.k, e.v)
	}
	r := &regNode{name: name, class: "IOService", chain: []string{"IOService", "IORegistryEntry", "OSObject"},
		planes: 2, props: props, id: id.take()}
	for _, c := range n.children {
		v, _ := c.prop("name")
		if removed[cstr(v)] {
			continue
		}
		r.children = append(r.children, dtToNodes(c, id, fills, added))
	}
	return r
}

func service(name, cls string, chain []string, props vDict, id *ids) *regNode {
	p := vDict{{"IOClass", vStr(cls)}, {"IOProviderClass", vStr("IOResources")},
		{"IOMatchCategory", vStr(cls)}, {"IOUserClientClass", vStr(cls + "UserClient")}}
	for _, e := range props {
		p.set(e.k, e.v)
	}
	return &regNode{name: name, class: cls, chain: cat(chain, cls), planes: 1, props: p, id: id.take()}
}

func strs(s ...string) vArray {
	var a vArray
	for _, x := range s {
		a = append(a, vStr(x))
	}
	return a
}

// volumeUUID stands for a volume's UUID: made from the BSD name, the same every time.
func volumeUUID(bsd string) string {
	h := fnv.New32a()
	h.Write([]byte(bsd))
	return fmt.Sprintf("D27A%08X-0000-4000-8000-000000000001", h.Sum32()%0xFFFFFFFF)
}

func cameraServices(id *ids) []*regNode {
	return []*regNode{
		service("iDroidPreviewScaler", "AppleM2ScalerCSCDriver", base, vDict{
			{"IOSurfaceAcceleratorCapabilitiesDict", vDict{
				{"IOSurfaceAcceleratorFilterHorizontalTapsCount", vNum(2)},
				{"IOSurfaceAcceleratorFilterVerticalTapsCount", vNum(2)},
				{"IOSurfaceAcceleratorFilterHorizontalPhasesCount", vNum(256)},
				{"IOSurfaceAcceleratorFilterVerticalPhasesCount", vNum(256)},
				{"IOSurfaceAcceleratorFilterCoefficientsPrePointBits", vNum(2)},
				{"IOSurfaceAcceleratorFilterCoefficientsPostPointBits", vNum(8)},
				{"IOSurfaceAcceleratorCapabilitiesSymmetricScaling", vBool(false)},
				{"IOSurfaceAcceleratorCapabilitiesMaxHUpscale", vNum(4)},
				{"IOSurfaceAcceleratorCapabilitiesMaxVUpscale", vNum(4)},
				{"IOSurfaceAcceleratorCapabilitiesMaxHDownscale", vNum(4)},
				{"IOSurfaceAcceleratorCapabilitiesMaxVDownscale", vNum(4)},
				{"IOSurfaceAcceleratorCapabilitiesMinSourceWidth", vNum(2)},
				{"IOSurfaceAcceleratorCapabilitiesMinSourceHeight", vNum(2)},
				{"IOSurfaceAcceleratorCapabilitiesMinDestWidth", vNum(2)},
				{"IOSurfaceAcceleratorCapabilitiesMinDestHeight", vNum(2)},
			}},
		}, id),
		service("iDroidCamera", "AppleCamera", base, vDict{{"FirmwareLoaded", vBool(true)}}, id),
	}
}

func findRegNode(n *regNode, name string) *regNode {
	if n.name == name {
		return n
	}
	for _, c := range n.children {
		if r := findRegNode(c, name); r != nil {
			return r
		}
	}
	return nil
}

func findRegNodeByClass(n *regNode, cls string) *regNode {
	if n.class == cls {
		return n
	}
	for _, c := range n.children {
		if r := findRegNodeByClass(c, cls); r != nil {
			return r
		}
	}
	return nil
}

func dropRegNode(n *regNode, name string) {
	kept := n.children[:0]
	for _, c := range n.children {
		if c.name != name {
			kept = append(kept, c)
		}
	}
	n.children = kept
	for _, c := range n.children {
		dropRegNode(c, name)
	}
}

// ensureIOMFBProps attaches IOMobileFramebufferShim to disp0 (when not yet present) and sets
// the display capabilities QuartzCore's IOMFBDisplay::update_display_limits() queries so
// backboardd allocates linear single-plane 'BGRA' (MTLPixelFormatBGRA8Unorm = 80) scanout
// IOSurfaces rather than 16x16 AGX tile-compressed 2-plane XR10 ('&b38' / 'b3a8').
func ensureIOMFBProps(root, tree *regNode, id *ids) {
	var iomfb *regNode
	if root != nil {
		iomfb = findRegNodeByClass(root, "IOMobileFramebufferShim")
	}
	if iomfb == nil && tree != nil {
		iomfb = findRegNodeByClass(tree, "IOMobileFramebufferShim")
	}
	if iomfb == nil && tree != nil && id != nil {
		if disp0 := findRegNode(tree, "disp0"); disp0 != nil {
			iomfb = &regNode{
				name:   "disp0",
				class:  "IOMobileFramebufferShim",
				chain:  append([]string{"IOMobileFramebufferShim", "IOMobileFramebuffer"}, base...),
				planes: 1,
				id:     id.take(),
				props: vDict{
					{"IOClass", vStr("IOMobileFramebufferShim")},
					{"IOProviderClass", vStr("AppleARMIODevice")},
					{"IOUserClientClass", vStr("IOMobileFramebufferUserClient")},
				},
			}
			disp0.children = append(disp0.children, iomfb)
		}
	}
	if iomfb == nil {
		return
	}
	iomfb.props.set("IOMFBDisplayExternal", vBool(false))
	// When IOMFBSupportsICC is omitted, IOMFBDisplay defaults supports_icc (+0x7608) to true
	// and CA::WindowServer::Display::surface_format() forces 2-plane 'b3a8' whenever
	// MobileGestalt reports universal-buffer-compression.
	iomfb.props.set("IOMFBSupportsICC", vBool(false))
	// IOMFBDisplay enables framebuffer compression (+0x77c8 bit 12 = 0x1000) unless
	// IOMFBMaxSrcPixels["IOMFBCompressionSupport"] is explicitly 0/false. Note: leave
	// IOMFBRGBMultiPlaneSupportKey untouched (default true) so deep-color paths never rewrite
	// 'b3a8' into unsupported single-plane 'w40a' (MTLPixelFormatBGRA10_XR = 552).
	var maxSrc vDict
	if cur, idx := iomfb.props.get("IOMFBMaxSrcPixels"); idx >= 0 {
		if d, ok := cur.(vDict); ok {
			maxSrc = d
		}
	}
	maxSrc.set("IOMFBCompressionSupport", vNum(0))
	iomfb.props.set("IOMFBMaxSrcPixels", maxSrc)
}

// sanitizeDeviceTree normalizes the IODeviceTree subtree for single-Data-volume, single-display
// execution under ikernel across both iPhone (d27ap) and iPad (j310ap) device trees.
func sanitizeDeviceTree(tree *regNode, id *ids) {
	// One Data volume holds everything here: without the separate User volume (and the
	// sessions restore binds to it) the tree must not announce the split layout, or
	// usermanagerd refuses to boot with no user sessions.
	if fs := findRegNode(tree, "filesystems"); fs != nil {
		fs.props.del("e-apfs")
	}
	// iPad DeviceTree sets multiuser-sessions=1 on product (Shared iPad), which routes
	// usermanagerd / SpringBoard down multi-user session setup instead of single-user boot.
	// LCD iPad trees also omit oled-display on product, causing CoreBrightness + BLSHost to
	// wait for an unemulated AppleARMBacklight service instead of CABrightnessControl / IOMFB.
	if prod := findRegNode(tree, "product"); prod != nil {
		prod.props.del("multiuser-sessions")
		prod.props.set("oled-display", vData(u32(1)))
	}
	// Route CoreBrightness through CABrightnessControl -> IOMobileFramebufferShim (use-syncdbv=1,
	// backlight-update-policy=4, syncdbv-supported=1) instead of SPMI/Trinity AppleARMBacklight,
	// which otherwise leaves _displayControlModule nil and triggers the BLS CB_DM watchdog abort
	// in SpringBoard on ActiveOn transition.
	if bl := findRegNode(tree, "backlight"); bl != nil {
		bl.props.del("spmi-backlight")
		bl.props.del("use-trinity")
		bl.props.del("sync-backlight-off")
		bl.props.set("use-syncdbv", vData(u32(1)))
		bl.props.set("backlight-update-policy", vData(u32(4)))
	}
	if cb := findRegNode(tree, "core-brightness"); cb != nil {
		cb.props.set("syncdbv-supported", vData(u32(1)))
	} else if id != nil {
		tree.children = append(tree.children, &regNode{
			name:   "core-brightness",
			class:  "IOService",
			chain:  []string{"IOService", "IORegistryEntry", "OSObject"},
			planes: 2,
			id:     id.take(),
			props: vDict{
				{"name", vData([]byte("core-brightness\x00"))},
				{"syncdbv-supported", vData(u32(1))},
			},
		})
	}
	// Keep chosen's non-placeholder chip-id / board-id / unique-chip-id zeroed as in the raw
	// DeviceTree (fills apply only to root placeholders).
	if chosen := findRegNode(tree, "chosen"); chosen != nil {
		if _, i := chosen.props.get("chip-id"); i >= 0 {
			chosen.props.set("chip-id", vData(make([]byte, 4)))
		}
		if _, i := chosen.props.get("board-id"); i >= 0 {
			chosen.props.set("board-id", vData(make([]byte, 4)))
		}
		if _, i := chosen.props.get("unique-chip-id"); i >= 0 {
			chosen.props.set("unique-chip-id", vData(make([]byte, 8)))
		}
	}
	// iPad DeviceTree carries a 1024x600 placeholder display-timing-info on disp0 (absent on
	// iPhone) that conflicts with IOMobileFramebufferShim's panel dimensions.
	if disp0 := findRegNode(tree, "disp0"); disp0 != nil {
		disp0.props.del("display-timing-info")
	}
	for _, name := range droppedDTNodes {
		dropRegNode(tree, name)
	}
}

func buildRegistry(dt *dtNode, camera bool) *regNode {
	prof := profileForDT(dt)
	id := &ids{0x100000100}
	tree := dtToNodes(dt, id, fillsForProfile(prof), addedForProfile(prof))
	// Only services the kernel implements (or that are harmless when present) are published:
	// a published service sends its clients down the hardware path.
	services := []*regNode{
		service("IOResources", "IOResources", base, vDict{{"IOKit", vBool(true)}, {"IOBSD", vBool(true)},
			{"IOConsoleUsers", vBool(true)}}, id),
		service("AppleMobileFileIntegrity", "AppleMobileFileIntegrity", base, nil, id),
		service("IOPMrootDomain", "IOPMrootDomain", base,
			vDict{{"SleepSupported", vBool(false)}, {"System Capabilities", vNum(0x1f)}}, id),
		service("IOCoreSurfaceRoot", "IOSurfaceRoot", base, nil, id), // IOSurface matches it by this name
		service("AppleSEPManager", "AppleSEPManager", base, nil, id),
		service("AppleKeyStore", "AppleKeyStore", base, nil, id),
	}
	if camera {
		services = append(services, cameraServices(id)...)
	}
	services = append(services,
		service("IOKitDiagnostics", "IOKitDiagnostics", base, nil, id),
		service("IOUserServer", "IOUserServer", base, nil, id),
	)
	// Storage: the NVMe-backed APFS container and its volumes, as the boot sees them.
	media := []string{"IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject"}
	const apfsContent = "41504653-0000-11AA-AA11-00306543ECAC"
	roleValues := map[string]uint64{"System": 0x1, "User": 0x2, "Recovery": 0x4, "VM": 0x8, "Preboot": 0x10,
		"Installer": 0x20, "Data": 0x40, "Baseband": 0x80, "Update": 0xC0, "xART": 0x100, "Hardware": 0x140}
	volume := func(bsd, role, name string, writable, sealed bool, snapshot string) *regNode {
		parts := strings.Split(bsd, "s")
		minor, _ := strconv.Atoi(parts[len(parts)-1])
		sealedStr := "No"
		if sealed {
			sealedStr = "Yes"
		}
		props := vDict{{"BSD Name", vStr(bsd)}, {"RoleValue", vNum(roleValues[role])}, {"BSD Major", vNum(1)},
			{"BSD Minor", vNum(uint64(minor + 3))}, {"Role", strs(role)}, {"FullName", vStr(name)},
			{"UUID", vStr(volumeUUID(bsd))}, {"Content", vStr(apfsContent)}, {"Writable", vBool(writable)},
			{"Sealed", vStr(sealedStr)}, {"Whole", vBool(false)}, {"Leaf", vBool(true)}, {"Removable", vBool(false)},
			{"Ejectable", vBool(false)}, {"Encrypted", vBool(!sealed)}, {"Size", vNum(4 << 30)},
			{"Preferred Block Size", vNum(4096)}, {"Open", vBool(true)}, {"Status", vStr("Online")}}
		var kids []*regNode
		if snapshot != "" {
			kids = append(kids, &regNode{name: snapshot, class: "AppleAPFSSnapshot", chain: cat(media, "AppleAPFSSnapshot"),
				planes: 1, id: id.take(), props: vDict{{"BSD Name", vStr(bsd + "s1")}, {"Role", strs(role)},
					{"Content", vStr(apfsContent)}, {"Writable", vBool(false)}}})
		}
		return &regNode{name: name, class: "AppleAPFSVolume", chain: cat(media, "AppleAPFSVolume"), planes: 1,
			id: id.take(), props: props, children: kids}
	}
	container := &regNode{name: "AppleAPFSContainer", class: "AppleAPFSContainer",
		chain:  []string{"AppleAPFSContainer", "IOStorage", "IOService", "IORegistryEntry", "OSObject"},
		planes: 1, id: id.take(),
		props: vDict{{"BSD Name", vStr("disk0s1")}, {"Content", vStr("EF57347C-0000-11AA-AA11-00306543ECAC")},
			{"UUID", vStr("D27A0000-0000-4000-8000-0000000000C0")}}}
	container.children = []*regNode{
		volume("disk0s1s1", "System", "System", false, true, "com.apple.os.update-0000000000000000"),
		volume("disk0s1s2", "Data", "Data", true, false, ""),
		volume("disk0s1s3", "Preboot", "Preboot", true, false, ""),
		volume("disk0s1s4", "VM", "VM", true, false, ""),
		volume("disk0s1s5", "Update", "Update", true, false, ""),
		volume("disk0s1s6", "xART", "xART", true, false, ""),
		volume("disk0s1s7", "Hardware", "Hardware", true, false, ""),
	}
	physical := &regNode{name: "APPLE SSD", class: "IOMedia", chain: media, planes: 1, id: id.take(),
		props: vDict{{"BSD Name", vStr("disk0")}, {"Whole", vBool(true)}, {"Size", vNum(128 << 30)},
			{"BSD Major", vNum(1)}, {"BSD Minor", vNum(0)}, {"Preferred Block Size", vNum(4096)},
			{"Content", vStr("GUID_partition_scheme")}}}
	physical.children = []*regNode{{name: "Container", class: "IOMedia", chain: media, planes: 1, id: id.take(),
		props: vDict{{"BSD Name", vStr("disk0s1")}, {"Content", vStr(strings.Replace(apfsContent, "41504653", "7C3457EF", 1))},
			{"BSD Major", vNum(1)}, {"BSD Minor", vNum(1)}, {"Preferred Block Size", vNum(4096)},
			{"Whole", vBool(false)}, {"Size", vNum(128 << 30)}},
		children: []*regNode{container}}}
	services = append(services, physical)

	// Input. Touch: the panel's sensor as a generic HID digitizer (an IOHIDEventService the
	// HID event system in backboardd opens through IOHIDEventServicePlugin). On the phone
	// the sensor is AppleMultitouchSPI, whose frames a user-space plug-in turns into events
	// with firmware and calibration that are not here; a touch screen that reports
	// finished digitizer events is what the host's touches amount to. Buttons: the side
	// and volume buttons, keys of the consumer page.
	services = append(services, defaultHIDServices(id)...)

	sanitizeDeviceTree(tree, id)

	services = append(services, batteryService(id))

	// Display: the framebuffer service sits on the DeviceTree's display pipe (disp0), where
	// IOMobileFramebuffer.framework looks for device_type and the panel properties.
	ensureIOMFBProps(nil, tree, id)

	platform := &regNode{name: prof.subType, class: "AppleARMPE",
		chain: []string{"AppleARMPE", "IOPlatformExpert", "IOService", "IORegistryEntry", "OSObject"}, planes: 1, id: id.take(),
		props: vDict{{"IOPlatformSerialNumber", vStr(prof.serial)},
			{"IOPlatformUUID", vStr("6B0E3C9A-1D27-4F2A-9C11-D27A00000001")},
			{"model", vData(prof.model + "\x00")}, {"compatible", vData(prof.compatible)},
			{"IOPolledInterface", vStr("")}},
		children: services}
	return &regNode{name: "Root", class: "IORegistryEntry", chain: []string{"IORegistryEntry", "OSObject"}, planes: 3,
		id: 0x100000100 - 1, props: vDict{{"IOKitBuildVersion", vStr("Darwin Kernel Version 27.2.0")},
			{"OSKernelCPUType", vU32(0x0100000C)}, {"OSKernelCPUSubtype", vU32(2)},
			{"IORegistryPlanes", vDict{{"IOService", vStr("IOService")}, {"IODeviceTree", vStr("IODeviceTree")}}}},
		children: []*regNode{platform, tree}}
}

// powerd matches this IOPMPowerSource. The kernel overlays one host reading per
// request. Capacities are in mAh, except CurrentCapacity and MaxCapacity (percent).
func batteryService(id *ids) *regNode {
	return service("AppleSmartBattery", "AppleSmartBattery", cat(base, "IOPMPowerSource"),
		vDict{{"IOUserClientClass", vStr("AppleSmartBatteryManagerUserClient")},
			{"BatteryInstalled", vBool(false)}, {"ExternalConnected", vBool(false)},
			{"AppleRawExternalConnected", vBool(false)}, {"ExternalChargeCapable", vBool(false)},
			{"IsCharging", vBool(false)}, {"FullyCharged", vBool(false)}, {"AtCriticalLevel", vBool(false)},
			{"CurrentCapacity", vNum(0)}, {"MaxCapacity", vNum(100)},
			{"AppleRawCurrentCapacity", vNum(0)}, {"AppleRawMaxCapacity", vNum(3279)},
			{"NominalChargeCapacity", vNum(3279)}, {"DesignCapacity", vNum(3279)},
			{"Voltage", vNum(0)}, {"Amperage", vNum(0)}, {"InstantAmperage", vNum(0)},
			{"Temperature", vNum(0)}, {"CycleCount", vNum(0)},
			{"BatteryData", vDict{{"DesignCapacity", vNum(3279)}, {"NominalChargeCapacity", vNum(3279)},
				{"FullAvailableCapacity", vNum(3279)}, {"AppleRawMaxCapacity", vNum(3279)},
				{"AppleRawCurrentCapacity", vNum(0)}, {"StateOfCharge", vNum(0)},
				{"Voltage", vNum(0)}, {"CycleCount", vNum(0)}}},
			// Stable synthetic serial: Android's gauge does not report a battery serial.
			{"Serial", vStr("IDROIDBATTERY001")}}, id)
}

// ---- OSSerializeBinary ----

const (
	sDict, sArray, sNumber, sSymbol, sString, sData, sBool = 0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x09000000, 0x0A000000, 0x0B000000
	sEnd                                                   = 0x80000000
)

type ser struct{ out []byte }

func (s *ser) word(w uint32) { s.out = le.AppendUint32(s.out, w) }
func (s *ser) bytes(b []byte) {
	s.out = append(s.out, b...)
	for len(s.out)%4 != 0 {
		s.out = append(s.out, 0)
	}
}

func (s *ser) value(v value, last bool) {
	e := uint32(0)
	if last {
		e = sEnd
	}
	switch x := v.(type) {
	case vStr: // OSString: length without the NUL
		s.word(sString | e | uint32(len(x)))
		s.bytes([]byte(x))
	case vData:
		s.word(sData | e | uint32(len(x)))
		s.bytes(x)
	case vNum:
		s.word(sNumber | e | 64)
		s.out = le.AppendUint64(s.out, uint64(x))
	case vU32:
		s.word(sNumber | e | 32)
		s.out = le.AppendUint64(s.out, uint64(x))
	case vBool:
		b := uint32(0)
		if x {
			b = 1
		}
		s.word(sBool | e | b)
	case vDict:
		s.word(sDict | e | uint32(len(x)))
		for i, item := range x {
			kb := append([]byte(item.k), 0)
			s.word(sSymbol | uint32(len(kb)))
			s.bytes(kb)
			s.value(item.v, i == len(x)-1)
		}
	case vArray:
		s.word(sArray | e | uint32(len(x)))
		for i, item := range x {
			s.value(item, i == len(x)-1)
		}
	case *regNode:
		s.value(nodeValue(x), last)
	default:
		panic(fmt.Sprintf("registry: no serialization for %T", v))
	}
}

func deserializeValue(b []byte, off int) (value, int, error) {
	if off+4 > len(b) {
		return nil, 0, fmt.Errorf("short OSSerializeBinary")
	}
	w := le.Uint32(b[off:])
	off += 4
	kind := w & 0x7F000000
	n := int(w & 0x00FFFFFF)
	switch kind {
	case sString:
		pad := (n + 3) &^ 3
		if off+pad > len(b) {
			return nil, 0, fmt.Errorf("short OSString")
		}
		s := vStr(string(b[off : off+n]))
		return s, off + pad, nil
	case sData:
		pad := (n + 3) &^ 3
		if off+pad > len(b) {
			return nil, 0, fmt.Errorf("short OSData")
		}
		cp := make([]byte, n)
		copy(cp, b[off:off+n])
		return vData(cp), off + pad, nil
	case sNumber:
		if off+8 > len(b) {
			return nil, 0, fmt.Errorf("short OSNumber")
		}
		v := le.Uint64(b[off:])
		off += 8
		if n == 32 {
			return vU32(v), off, nil
		}
		return vNum(v), off, nil
	case sBool:
		return vBool(n != 0), off, nil
	case sArray:
		arr := make(vArray, 0, n)
		for i := 0; i < n; i++ {
			elem, next, err := deserializeValue(b, off)
			if err != nil {
				return nil, 0, err
			}
			arr = append(arr, elem)
			off = next
		}
		return arr, off, nil
	case sDict:
		dict := make(vDict, 0, n)
		for i := 0; i < n; i++ {
			if off+4 > len(b) {
				return nil, 0, fmt.Errorf("short OSDictionary key")
			}
			kw := le.Uint32(b[off:])
			off += 4
			if kw&0x7F000000 != sSymbol {
				return nil, 0, fmt.Errorf("expected OSSymbol key, got %#x", kw)
			}
			kn := int(kw & 0x00FFFFFF)
			kpad := (kn + 3) &^ 3
			if off+kpad > len(b) {
				return nil, 0, fmt.Errorf("short OSSymbol")
			}
			key := cstr(b[off : off+kn])
			off += kpad
			val, next, err := deserializeValue(b, off)
			if err != nil {
				return nil, 0, err
			}
			dict = append(dict, kv{key, val})
			off = next
		}
		return dict, off, nil
	default:
		return nil, 0, fmt.Errorf("unsupported OSSerializeBinary tag %#x", w)
	}
}

func valueToRegNode(v value) (*regNode, error) {
	d, ok := v.(vDict)
	if !ok {
		return nil, fmt.Errorf("registry node is %T, want vDict", v)
	}
	strField := func(k string) (string, error) {
		raw, idx := d.get(k)
		if idx < 0 {
			return "", fmt.Errorf("missing %s", k)
		}
		s, ok := raw.(vStr)
		if !ok {
			return "", fmt.Errorf("%s is %T", k, raw)
		}
		return string(s), nil
	}
	numField := func(k string) (uint64, error) {
		raw, idx := d.get(k)
		if idx < 0 {
			return 0, fmt.Errorf("missing %s", k)
		}
		n, ok := raw.(vNum)
		if !ok {
			return 0, fmt.Errorf("%s is %T", k, raw)
		}
		return uint64(n), nil
	}
	name, err := strField("name")
	if err != nil {
		return nil, err
	}
	cls, err := strField("class")
	if err != nil {
		return nil, err
	}
	id, err := numField("id")
	if err != nil {
		return nil, err
	}
	planes, err := numField("planes")
	if err != nil {
		return nil, err
	}
	var chain []string
	if rawChain, idx := d.get("chain"); idx >= 0 {
		if arr, ok := rawChain.(vArray); ok {
			for _, item := range arr {
				if s, ok := item.(vStr); ok {
					chain = append(chain, string(s))
				}
			}
		}
	}
	var props vDict
	if rawProps, idx := d.get("props"); idx >= 0 {
		if pd, ok := rawProps.(vDict); ok {
			props = pd
		}
	}
	var children []*regNode
	if rawKids, idx := d.get("children"); idx >= 0 {
		if arr, ok := rawKids.(vArray); ok {
			for _, item := range arr {
				c, err := valueToRegNode(item)
				if err != nil {
					return nil, err
				}
				children = append(children, c)
			}
		}
	}
	return &regNode{name: name, class: cls, chain: chain, id: id, planes: planes, props: props, children: children}, nil
}

func deserializeRegistry(b []byte) (*regNode, error) {
	if len(b) < 8 || !bytes.Equal(b[:4], []byte{0xd3, 0, 0, 0}) {
		return nil, fmt.Errorf("not an OSSerializeBinary registry")
	}
	val, _, err := deserializeValue(b, 4)
	if err != nil {
		return nil, err
	}
	return valueToRegNode(val)
}

// sanitizeRegistryFile upgrades an existing registry.bin in place when the original
// DeviceTree.*.im4p is no longer on disk.
func sanitizeRegistryFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	root, err := deserializeRegistry(b)
	if err != nil {
		return err
	}
	nextID := &ids{maxRegNodeID(root) + 1}
	tree := findRegNode(root, "device-tree")
	if tree != nil {
		sanitizeDeviceTree(tree, nextID)
	}
	ensureIOMFBProps(root, tree, nextID)
	ensureBatteryService(root, nextID)
	ensureHIDServices(root, nextID)
	return writeRegistryFile(path, serializeRegistry(nodeValue(root)))
}

func nodeValue(n *regNode) value {
	var children vArray
	for _, c := range n.children {
		children = append(children, nodeValue(c))
	}
	if children == nil {
		children = vArray{}
	}
	return vDict{{"name", vStr(n.name)}, {"class", vStr(n.class)}, {"chain", strs(n.chain...)},
		{"id", vNum(n.id)}, {"planes", vNum(n.planes)}, {"props", n.props}, {"children", children}}
}

func serializeRegistry(root value) []byte {
	s := &ser{out: []byte{0xd3, 0, 0, 0}}
	s.value(root, true)
	return s.out
}

func readDeviceTree(path string) (*dtNode, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	b := raw
	if len(b) > 0 && b[0] == 0x30 {
		if b, err = im4pPayload(b); err != nil {
			return nil, nil, err
		}
	}
	dt, err := parseDT(b)
	return dt, raw, err
}

// makeRegistry turns the phone's DeviceTree (an IM4P, or its payload) into registry.bin.
func makeRegistry(devicetree, out string, camera bool) error {
	dt, _, err := readDeviceTree(devicetree)
	if err != nil {
		return err
	}
	return writeRegistryFile(out, serializeRegistry(nodeValue(buildRegistry(dt, camera))))
}

// Bump whenever what buildRegistry makes changes: a root made before is made again at its
// next boot (refreshRegistry).
const registryVersion = "7\n"

// Where a root keeps its registry, the stamp of the version that made it, and the device
// tree it was made from.
const (
	registryDir   = "System/Library/Caches/idroid"
	registryFile  = "registry.bin"
	registryStamp = "registry.version"
	registryTree  = "DeviceTree"
)

// refreshRegistry makes the root's registry again when an older fwprep made it: from the
// kept device tree, from a downloaded tree, or by upgrading the existing registry.bin in place.
func refreshRegistry(root, tree string) (bool, error) {
	dir := filepath.Join(root, registryDir)
	stamp, err := os.ReadFile(filepath.Join(dir, registryStamp))
	if err == nil && string(stamp) == registryVersion {
		fmt.Printf("registry: up to date (version %q)\n", string(stamp))
		return false, nil
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	fmt.Printf("registry: upgrading from stamp=%q to %q (tree=%q)\n", string(stamp), registryVersion, tree)
	dt, _, keptErr := readDeviceTree(filepath.Join(dir, registryTree))
	if keptErr == nil {
		fmt.Println("registry: rebuilding from retained DeviceTree")
		return true, writeRegistry(dir, dt, nil)
	}
	if tree != "" {
		fmt.Printf("registry: rebuilding from %s\n", tree)
		return true, installRegistry(root, tree)
	}
	if !os.IsNotExist(keptErr) {
		return false, fmt.Errorf("read retained device tree: %w", keptErr)
	}
	regPath := filepath.Join(dir, registryFile)
	if _, statErr := os.Stat(regPath); statErr == nil {
		fmt.Println("registry: sanitizing and upgrading registry.bin in place")
		if err := sanitizeRegistryFile(regPath); err == nil {
			return true, writeRegistryFile(filepath.Join(dir, registryStamp), []byte(registryVersion))
		} else {
			fmt.Printf("registry: binary sanitize failed (%v), trying legacy migration\n", err)
		}
	}
	switch string(stamp) {
	case "", "1\n", "2\n", "3\n":
		return true, migrateBatteryRegistry(dir)
	default:
		return false, fmt.Errorf("cannot migrate registry version %q without its device tree", stamp)
	}
}

// installRegistry makes the root's registry from the device tree, and keeps the tree and
// the version beside it.
func installRegistry(root, tree string) error {
	dt, raw, err := readDeviceTree(tree)
	if err != nil {
		return err
	}
	dir := filepath.Join(root, registryDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return writeRegistry(dir, dt, raw)
}

func writeRegistry(dir string, dt *dtNode, keepTree []byte) error {
	if keepTree != nil {
		if err := writeRegistryFile(filepath.Join(dir, registryTree), keepTree); err != nil {
			return err
		}
	}
	return writeRegistryAndStamp(dir, nodeValue(buildRegistry(dt, false)))
}

func writeRegistryAndStamp(dir string, v value) error {
	if err := writeRegistryFile(filepath.Join(dir, registryFile), serializeRegistry(v)); err != nil {
		return err
	}
	return writeRegistryFile(filepath.Join(dir, registryStamp), []byte(registryVersion))
}

func writeRegistryFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

func registryCmd(args []string) error {
	fl := flag.NewFlagSet("registry", flag.ExitOnError)
	root := fl.String("root", "", "the root whose registry to make again if an older fwprep made it")
	camera := fl.Bool("camera", false, "include the experimental D27 camera and preview scaler in an output registry")
	fl.Parse(args)
	if *root != "" {
		if *camera || fl.NArg() > 1 {
			usage()
		}
		made, err := refreshRegistry(*root, fl.Arg(0))
		if made {
			fmt.Println("registry: made again")
		}
		return err
	}
	if fl.NArg() != 2 {
		usage()
	}
	return makeRegistry(fl.Arg(0), fl.Arg(1), *camera)
}

func makeHIDNode(name, product string, page, usage uint64, extra vDict, id *ids) *regNode {
	hidChain := []string{"IOHIDEventDriver", "IOHIDEventService", "IOService", "IORegistryEntry", "OSObject"}
	props := vDict{{"IOClass", vStr("IOHIDEventDriver")}, {"IOProviderClass", vStr("IOHIDInterface")},
		{"IOUserClientClass", vStr("IOHIDEventServiceUserClient")},
		{"HIDServiceSupport", vBool(true)}, {"Built-In", vBool(true)},
		{"Transport", vStr("SPI")}, {"Product", vStr(product)}, {"Manufacturer", vStr("Apple Inc.")},
		{"VendorID", vNum(0x05AC)}, {"ProductID", vNum(0)}, {"LocationID", vNum(0)},
		{"PrimaryUsagePage", vNum(page)}, {"PrimaryUsage", vNum(usage)},
		{"DeviceUsagePairs", vArray{vDict{{"DeviceUsagePage", vNum(page)}, {"DeviceUsage", vNum(usage)}}}},
		{"ReportInterval", vNum(8333)}}
	for _, e := range extra {
		props.set(e.k, e.v)
	}
	return &regNode{name: name, class: "IOHIDEventDriver", chain: hidChain, planes: 1, id: id.take(), props: props}
}

func defaultHIDServices(id *ids) []*regNode {
	return []*regNode{
		makeHIDNode("touchscreen", "Touchscreen", 0x0D, 0x04, vDict{
			{"DisplayIntegrated", vBool(true)},
			{"LocationID", vNum(0x101)},
		}, id),
		makeHIDNode("stylus", "Apple Pencil", 0x0D, 0x20, vDict{
			{"DisplayIntegrated", vBool(true)},
			{"Authenticated", vBool(true)},
			{"LocationID", vNum(0x102)},
			{"DeviceUsagePairs", vArray{
				vDict{{"DeviceUsagePage", vNum(0x0D)}, {"DeviceUsage", vNum(0x20)}},
				vDict{{"DeviceUsagePage", vNum(0x0D)}, {"DeviceUsage", vNum(0x02)}},
			}},
		}, id),
		makeHIDNode("buttons", "Buttons", 0x0C, 0x01, vDict{
			{"LocationID", vNum(0x103)},
		}, id),
		makeHIDNode("accelerometer", "Accelerometer", 0xFF00, 0x03, vDict{
			{"LocationID", vNum(0x104)},
			{"ReportInterval", vNum(10000)},
			{"SensorPropertyReportingState", vNum(1)},
			{"SensorPropertyPowerState", vNum(1)},
			{"BatchInterval", vNum(0)},
			{"MinReportInterval", vNum(1000)},
			{"MaxReportInterval", vNum(1000000)},
		}, id),
		makeHIDNode("motion", "Motion", 0xFF00, 0x09, vDict{
			{"LocationID", vNum(0x105)},
			{"ReportInterval", vNum(10000)},
			{"SensorPropertyReportingState", vNum(1)},
			{"SensorPropertyPowerState", vNum(1)},
			{"BatchInterval", vNum(0)},
			{"MinReportInterval", vNum(1000)},
			{"MaxReportInterval", vNum(1000000)},
			{"DeviceUsagePairs", vArray{
				vDict{{"DeviceUsagePage", vNum(0xFF00)}, {"DeviceUsage", vNum(0x09)}},
				vDict{{"DeviceUsagePage", vNum(0x20)}, {"DeviceUsage", vNum(0x8A)}},
			}},
		}, id),
		makeHIDNode("orientation", "Device Orientation", 0x20, 0x8A, vDict{
			{"LocationID", vNum(0x106)},
			{"ReportInterval", vNum(10000)},
			{"SensorPropertyReportingState", vNum(1)},
			{"SensorPropertyPowerState", vNum(1)},
			{"BatchInterval", vNum(0)},
			{"MinReportInterval", vNum(1000)},
			{"MaxReportInterval", vNum(1000000)},
		}, id),
	}
}

func ensureHIDServices(root *regNode, id *ids) {
	if root == nil {
		return
	}
	var platform *regNode
	for _, c := range root.children {
		if c.class == "AppleARMPE" {
			platform = c
			break
		}
	}
	if platform == nil {
		return
	}
	existingIdx := map[string]int{}
	for i, c := range platform.children {
		existingIdx[c.name] = i
	}
	for _, h := range defaultHIDServices(id) {
		if idx, ok := existingIdx[h.name]; ok {
			h.id = platform.children[idx].id
			platform.children[idx] = h
		} else {
			platform.children = append(platform.children, h)
		}
	}
}

func ensureBatteryService(root *regNode, id *ids) {
	if root == nil {
		return
	}
	var platform *regNode
	for _, c := range root.children {
		if c.class == "AppleARMPE" {
			platform = c
			break
		}
	}
	if platform == nil {
		return
	}
	bat := batteryService(id)
	replaced := false
	var kept []*regNode
	for _, c := range platform.children {
		if c.class == "AppleSmartBattery" {
			if !replaced {
				bat.id = c.id
				kept = append(kept, bat)
				replaced = true
			}
			continue
		}
		kept = append(kept, c)
	}
	if !replaced {
		kept = append(kept, bat)
	}
	platform.children = kept
}
