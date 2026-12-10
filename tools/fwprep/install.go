package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/blacktop/go-plist"
)

type firmwareMembers struct {
	system     string
	cryptex    string
	deviceTree string
}

// The IPSW's members the app downloads (FirmwareDownload.java), for the iPhone (iPhone14,7)
// and iPad (iPad14,1) builds on 27.2.1 (24B156).
var knownFirmwares = []firmwareMembers{
	{
		system:     "141-10327-223.dmg.aea",
		cryptex:    "141-09773-235.dmg.aea",
		deviceTree: "DeviceTree.d27ap.im4p",
	},
	{
		system:     "141-10472-224.dmg.aea",
		cryptex:    "141-09336-234.dmg.aea",
		deviceTree: "DeviceTree.j310ap.im4p",
	},
}

func resolveFirmwareMembers(dir string) (firmwareMembers, error) {
	for _, m := range knownFirmwares {
		if _, err := os.Stat(filepath.Join(dir, m.deviceTree)); err == nil {
			return m, nil
		}
	}
	return knownFirmwares[0], fmt.Errorf("no known DeviceTree.*.im4p in %s", dir)
}

// install makes a root ikernel boots out of the downloaded members, in `root`, which must
// not exist yet or be what an interrupted install left (it is started over).
func install(args []string) error {
	fl := flag.NewFlagSet("install", flag.ExitOnError)
	firmware := fl.String("firmware", "", "directory of the downloaded members")
	root := fl.String("root", "", "the root to make")
	ikernel := fl.String("ikernel", "", "ikernel, which runs the firmware's newfs_apfs for the disk")
	keep := fl.Bool("keep", false, "keep the images afterwards")
	fl.Parse(args)
	if *firmware == "" || *root == "" || *ikernel == "" {
		usage()
	}
	members, err := resolveFirmwareMembers(*firmware)
	if err != nil {
		return err
	}
	img := func(name string) string { return filepath.Join(*firmware, name) }
	if err := os.RemoveAll(*root); err != nil {
		return err
	}

	// The System volume, with what restore leaves of the Data volume under private/var.
	step("system")
	im, err := openImage(img(members.system))
	if err != nil {
		return err
	}
	// The volume's root has a .file (a placeholder of the APFS driver's) no root has.
	err = extract(im, "", *root, func(rel string) bool { return rel == ".file" }, progressBytes)
	im.Close()
	if err != nil {
		return fmt.Errorf("system volume: %w", err)
	}

	// The OS cryptex, where the System volume's System/Cryptexes/OS points.
	step("cryptex")
	im, err = openImage(img(members.cryptex))
	if err != nil {
		return err
	}
	err = extract(im, "", filepath.Join(*root, "private/preboot/Cryptexes/OS"), nil, progressBytes)
	im.Close()
	if err != nil {
		return fmt.Errorf("OS cryptex: %w", err)
	}

	step("cache")
	if err := prepareCache(filepath.Join(*root, "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"),
		func(done, total int) { fmt.Printf("progress %d %d\n", done, total) }); err != nil {
		return fmt.Errorf("shared cache: %w", err)
	}

	step("registry")
	reg := filepath.Join(*root, "System/Library/Caches/idroid/registry.bin")
	if err := os.MkdirAll(filepath.Dir(reg), 0o755); err != nil {
		return err
	}
	if err := makeRegistry(img(members.deviceTree), reg); err != nil {
		return fmt.Errorf("registry: %w", err)
	}

	step("data")
	if err := prepareData(*root, *ikernel, false); err != nil {
		return fmt.Errorf("data volume: %w", err)
	}

	// What scripts/demo.sh marks a root it installed with.
	for _, f := range []string{".system-volume", "private/var/.data-volume"} {
		if err := os.WriteFile(filepath.Join(*root, f), nil, 0o644); err != nil {
			return err
		}
	}
	if !*keep {
		for _, name := range []string{members.system, members.cryptex} {
			os.Remove(img(name))
			os.Remove(img(name) + ".key")
		}
	}
	step("done")
	return nil
}

// cleanIconServicesCaches removes any IconServices store / cache directories that an earlier
// boot may have zero-filled via vm_copy over MAP_SHARED, so iconservicesagent regenerates
// clean .index / .storedata files on next launch.
func cleanIconServicesCaches(root string) {
	patterns := []string{
		"Library/Caches/com.apple.iconservices.store",
		"private/var/root/Library/Caches/com.apple.iconservices.store",
		"private/var/mobile/Library/Caches/com.apple.iconservices.store",
		"private/var/mobile/Library/Caches/com.apple.IconsCache",
		"private/var/containers/Shared/SystemGroup/*/Library/Caches/com.apple.iconservices.store",
		"private/var/containers/Data/System/*/Library/Caches/com.apple.iconservices.store",
	}
	for _, pat := range patterns {
		matches, err := filepath.Glob(filepath.Join(root, pat))
		if err != nil {
			continue
		}
		for _, m := range matches {
			os.RemoveAll(m)
		}
	}
}

// refreshRoot repairs an already-unpacked root in place after an APK upgrade: regenerates
// registry.bin from DeviceTree.*.im4p (or sanitizes the existing registry.bin if firmware/
// was removed), removes any legacy /Applications/irisin.app symlink, clears any previously
// corrupted IconServices caches, re-prunes launchd.plist from launchd.plist.orig, updates
// iDroid/Irisin launchd jobs, and refreshes disabled.plist.
func refreshRoot(root, firmware string) error {
	reg := filepath.Join(root, "System/Library/Caches/idroid/registry.bin")
	rebuilt := false
	if firmware != "" {
		if members, err := resolveFirmwareMembers(firmware); err == nil {
			if err := os.MkdirAll(filepath.Dir(reg), 0o755); err != nil {
				return err
			}
			if err := makeRegistry(filepath.Join(firmware, members.deviceTree), reg); err != nil {
				return fmt.Errorf("registry: %w", err)
			}
			rebuilt = true
		}
	}
	if !rebuilt {
		if _, err := os.Stat(reg); err == nil {
			if err := sanitizeRegistryFile(reg); err != nil {
				return fmt.Errorf("sanitize registry: %w", err)
			}
		}
	}
	irisinLink := filepath.Join(root, "Applications/irisin.app")
	if fi, err := os.Lstat(irisinLink); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		os.Remove(irisinLink)
	}
	cleanIconServicesCaches(root)
	if err := pruneLaunchdCache(root); err != nil {
		return err
	}
	if err := ensureOwnJobs(root); err != nil {
		return err
	}
	return disableDaemons(filepath.Join(root, "private/var/db/com.apple.xpc.launchd"))
}

func refreshCmd(args []string) error {
	fl := flag.NewFlagSet("refresh", flag.ExitOnError)
	root := fl.String("root", "", "the root")
	firmware := fl.String("firmware", "", "optional directory of the downloaded members")
	fl.Parse(args)
	if *root == "" || fl.NArg() != 0 {
		usage()
	}
	return refreshRoot(*root, *firmware)
}

func step(name string) { fmt.Println("step", name) }

func progressBytes(files, bytes int64) { fmt.Printf("progress %d %d\n", bytes, files) }

func writePlist(path string, v any) error {
	b, err := plist.Marshal(v, plist.BinaryFormat)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func lastLines(b []byte, n int) string {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return string(bytes.Join(lines, []byte("\n")))
}
