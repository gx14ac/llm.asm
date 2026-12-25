; kernel/wgnet: initialised data. wgnet.bin is the blob from
; kernel/wgnet/build.sh and wg.conf the tunnel's configuration (see wgnet.c);
; both are found on the assembler's include path. The configuration holds the
; private key, so the image built from it is as secret as the key.
k_wg_up: db 'WireGuard up: tunnel address ',0
k_wg_port: db ', UDP port ',0
k_wg_bad_blob: db 'WireGuard: the blob is not valid; tunnel off.',13,10,0
k_wg_no_mem: db 'WireGuard: no memory for the blob; tunnel off.',13,10,0
k_wg_refused: db 'WireGuard: did not start; tunnel off.',13,10,0
align 16, db 0
wg_blob: incbin "wgnet.bin"
wg_blob_end:
wg_conf: incbin "wg.conf"
wg_conf_end:
