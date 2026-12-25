; kernel/wgnet: uninitialised state.
reserve_align 16
wg_base:        resq 1                  ; where the blob was loaded
wg_fn:          resq WG_FN_COUNT        ; the blob's entry points
wg_env:         resb WGE_SIZE
wg_efi_time:    resb 16
wg_tmp:         resq 1
wg_conf_len:    resd 1
wg_ip:          resd 1                  ; tunnel address, network order; 0 = off
wg_mask:        resd 1
wg_port equ wg_env+WGE_PORT             ; the blob sets it; 0 = no WireGuard UDP
wg_up:          resb 1
wg_in_poll:     resb 1
reserve_align 16
wg_rx_buf:      resb 2048
wg_conf_buf:    resb WG_CONF_CAP        ; cleared once the blob has read it
