"""Stand-ins that let loader.asm be assembled and booted with no GPU, model
or NVIDIA firmware, to test kernel/wgnet in the image that leaves UEFI boot
services.

usage: loader_standins.py <include dir> <volume dir>

Writes <include dir>/build/manifest.inc and ga102_blobs.inc (found before
the real ones when the directory is on nasm's include path and build/ holds
none), and MODEL.DAT and GSP.DAT for the boot volume. The loader is built
with -DFAST_DEV, which skips loading the manifest's first entry: GSP.DAT is
put first and need only exist, and MODEL.DAT is an empty model whose header
passes check_model. Nothing here can drive a GPU.
"""
import pathlib
import struct
import sys
import zlib

inc = pathlib.Path(sys.argv[1]) / "build"
vol = pathlib.Path(sys.argv[2])
inc.mkdir(parents=True, exist_ok=True)
vol.mkdir(parents=True, exist_ok=True)

model = bytearray(4096)
model[0:4] = b"ASML"
struct.pack_into("<I", model, 4, 2)       # version
struct.pack_into("<I", model, 16, 1)      # layers
model[60] = 4
struct.pack_into("<6Q", model, 64, 128, 192, 256, 64, 320, len(model))
gsp = b"\x7fELF" + bytes(4092)

manifest = []
for name, data in (("GSP.DAT", gsp), ("MODEL.DAT", bytes(model))):
    (vol / name).write_bytes(data)
    manifest.append(f"    dd 0x{int.from_bytes(data[:4], 'little'):08x}, 0x{zlib.crc32(data):08x}\n"
                    f"    dq {len(data)}\n    dw __utf16__(`{name}`),0\n    align 8, db 0")
(inc / "manifest.inc").write_text("\n".join(manifest) + "\n")

names = """BOOTER_LOAD_SIZE BOOTER_LOAD_CODE_OFF BOOTER_LOAD_IMEM_SIZE BOOTER_LOAD_DATA_OFF
BOOTER_LOAD_DMEM_SIZE BOOTER_LOAD_PATCH_LOC BOOTER_LOAD_SIG_DMEM BOOTER_LOAD_ENG_MASK
BOOTER_LOAD_UCODE_ID BOOTER_LOAD_NUM_SIGS BOOTER_LOAD_SIG_SIZE GSPRM_BOOT_SIZE GSPRM_BOOT_APP_VER
GSPRM_BOOT_MANIFEST_OFF GSPRM_BOOT_DATA_OFF GSPRM_BOOT_CODE_OFF""".split()
text = "; stand-in for the NVIDIA blobs: this image meets no GPU\n"
text += "".join(f"{n} equ 256\n" for n in names)
for label in ("ga102_booter_load_img", "ga102_booter_load_sigs", "ga102_gsp_rm_boot_img"):
    text += f"align 4096, db 0\n{label}:\n    times 4096 db 0\n"
(inc / "ga102_blobs.inc").write_text(text)
