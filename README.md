# grub2boot

`grub2boot.py` demonstrates preboot code execution through
[CVE-2026-92728](https://www.cve.org/CVERecord?id=CVE-2026-92728) against
`grub-efi-amd64-signed` 1.202.5+2.12-1ubuntu7.3. The target polls HTTP for
operator commands and returns their output in session-bound EtherType `0x88b6`
frames. The demo ends by booting a signed Linux kernel under Secure Boot.

## Quick start

On Ubuntu 24.04 with QEMU 8.2.2 (tested package
`1:8.2.2+ds-0ubuntu1.18`):

```sh
sudo apt update
sudo apt install python3 qemu-system-x86 iproute2 iptables tcpdump
./grub2boot.py prepare
sudo ./grub2boot.py demo
```

`prepare` downloads pinned Ubuntu GRUB, shim, OVMF, kernel, and BusyBox
packages and verifies their hashes. Run it without `sudo`; `demo` needs `sudo`
for its TAP and packet capture. `demo` starts a fresh matched control, an
interactive GRUB shell with Linux handoff, and a succeeding control. QEMU runs
on a local TAP using `192.0.2.1/24` and `192.0.2.2/24`.

The run directory contains
`demo-result.json`, the active packet capture at `active/epoch.pcap`, network output at
`active/reconstructed.txt`, and target serial output at `active/serial.log`.

Non-interactive run:

```sh
sudo ./grub2boot.py demo \
  --command 'echo G2B_DEMO' \
  --command 'g2b_missing_command' \
  --command 'echo G2B_RECOVERED'
```

Use `--assets DIR` to select a prepared asset directory and `--output DIR` to
name a new run directory.

## VNC view

```sh
sudo ./grub2boot.py demo --vnc 5901
```

Connect a VNC viewer when
`VNC ready` appears.
VNC listens on localhost; a remote viewer can use
`ssh -L 5901:127.0.0.1:5901 USER@QEMU_HOST`.


The VM boots signed GRUB from a local ESP, then GRUB fetches the trigger and
commands over the TAP network.

## Profiles and commands

```text
x86-b457801e-ubuntu-ovmf-tcg       QEMU 8.2.2   TCG   256 MiB   E1000
x86-b457801e-ubuntu-ovmf-tcg-512m  QEMU 8.2.2   TCG   512 MiB   E1000
x86-b457801e-pve-edk2-kvm          QEMU 10.1.2  KVM   256 MiB   E1000
```

The quick-start `demo` uses the Ubuntu 256 MiB profile. `prepare --profile
x86-b457801e-ubuntu-ovmf-tcg-512m --assets DIR` prepares the same pinned
assets for the 512 MiB profile. 

Run `./grub2boot.py profiles` for profile hashes and `./grub2boot.py verify
--profile PROFILE --assets DIR` to check an asset set. `shell` runs an
individual interactive or batch session; `control` runs the matched control.
See each command's `--help` for its options.
