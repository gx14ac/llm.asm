; kernel/wgnet: uninitialised state.
reserve_align 16
wg_base:        resq 1                  ; the blob, C's stack, the heap
wg_blob_span:   resq 1                  ; the blob's part, whole pages
wg_stack_top:   resq 1
wg_depth:       resd 1                  ; calls into the blob now running
wg_prep:        resb 1                  ; WG_PREP_*
wg_have_time:   resb 1
reserve_align 8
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
