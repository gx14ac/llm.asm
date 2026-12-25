; kernel/wgnet: initialised data. wgnet.bin is the blob from
; kernel/wgnet/build.sh, found on the assembler's include path. The tunnel's
; configuration is not part of the image: it is read from the boot volume.
k_wg_up: db 'WireGuard up: tunnel address ',0
k_wg_port: db ', UDP port ',0
k_wg_no_conf: db 'WireGuard: no \EFI\NET\WG.CONF on the boot volume; tunnel off.',13,10,0
k_wg_bad_blob: db 'WireGuard: the blob is not valid; tunnel off.',13,10,0
k_wg_no_mem: db 'WireGuard: no memory for the blob; tunnel off.',13,10,0
k_wg_refused: db 'WireGuard: did not start; tunnel off.',13,10,0
align 8, db 0
wg_conf_path: dw __utf16__('\EFI\NET\WG.CONF'),0
align 8, db 0
wg_loaded_image_guid:
    dd 0x5b1b31a1
    dw 0x9562,0x11d2
    db 0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b
wg_sfs_guid:                            ; EFI_SIMPLE_FILE_SYSTEM_PROTOCOL
    dd 0x964e5b22
    dw 0x6459,0x11d2
    db 0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b
align 16, db 0
wg_blob: incbin "wgnet.bin"
wg_blob_end:
