# Running iDroid in Docker (`arm64` Linux)

Runs unmodified iOS (or watchOS) natively inside a standard `arm64` Linux Docker container — including macOS Apple Silicon hosts via OrbStack, Docker Desktop, or Colima.

## Requirements

- **`arm64` Linux host** (Linux ≥ 5.13, or hypervisor with PAuth disabled such as Apple Virtualization.framework / OrbStack)
- **≥ 8 GB RAM** allocated to Docker
- **~40 GB free disk** (for the persistent `idroid-data` volume)
- `--security-opt seccomp=unconfined` (required for `ikernel`'s `seccomp` trap filter and `process_vm_readv`)

## Quick start

```sh
docker compose up --build
```

On first start, the container automatically downloads the required iOS 27.2.1 (`iPhone14,7`) IPSW members (~10.8 GB) from Apple's CDN via HTTP Range requests, unpacks and prepares the rootfs with `fwprep install`, and boots `/sbin/launchd`.

Once running (bound to host `127.0.0.1` by default — set `IDROID_BIND_HOST=0.0.0.0` to opt in to remote access):
- **Interactive web viewer:** open http://127.0.0.1:8080 (click/drag for touch, buttons for Home swipe / Wake / Volume / Control Center)
- **Raw panel link (`tools/panel.py`):** TCP port `27042`
- **Raw audio link (48 kHz stereo PCM):** TCP port `27043` (requires mounting `iDroidAudio.driver`, see below)

## Optional guest components (DNS, audio, IPA installer)

Guest binaries built with the iOS SDK on macOS (`scripts/build-dns.sh`, `scripts/build-audio.sh`, `scripts/build-installer.sh`) are not bundled in the Linux image, but the entrypoint stages any that you mount under `/opt/idroid/guest/`:

- **DNS (`idroid-dns`):** enables `Network.framework` DNS lookups (Safari, apps) through `ikernel`'s `/etc/resolv.conf` resolver:
  ```sh
  -v ./build/guest-dns/idroid-dns:/opt/idroid/guest/idroid-dns:ro
  ```
- **Audio (`iDroidAudio.driver`):** required for iOS's audio server to open `/dev/idroid-audio` and start serving PCM on port `27043`:
  ```sh
  -v ./build/guest-audio/iDroidAudio.driver:/opt/idroid/guest/iDroidAudio.driver:ro
  ```
- **IPA installer (`idroid-installd`):** enables installing unencrypted `.ipa` bundles:
  ```sh
  -v ./build/guest-installer/idroid-installd:/opt/idroid/guest/idroid-installd:ro
  ```
