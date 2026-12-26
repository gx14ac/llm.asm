; ============================================================================
; kernel/wgnet/wgnet.inc - WireGuard interface for the bare-metal stack
;
; WireGuard is noisetun, in C, built with no operating system and no C
; library (kernel/wgnet/build.sh) into a position-independent blob. This file
; loads the blob, gives it the few things it needs from the host, and carries
; packets between it and net/ (the hooks are kernel/wgnet/wgnet_hooks.inc).
;
; The including image defines NET_WG and provides: efi_call, boot_call, say,
; puts, nl, print_dec, bs, and the net/ stack; its image handle and system
; table are WG_IMAGE_HANDLE and WG_SYS_TABLE (default image_handle and
; sys_table).
;
;   wg_prepare  everything that needs firmware: read the configuration from
;               \EFI\NET\WG.CONF on the boot volume, read the wall clock,
;               take the memory. The image calls it once, in UEFI boot
;               services, before net_stack_init.
;   wg_launch   load the blob into that memory and start it; [wg_up] = 1 on
;               success. Called by net_stack_init once the stack has its
;               address, whoever calls that and whether or not boot
;               services are still there; does nothing a second time.
;   wg_poll   run WireGuard and hand what it decrypted to the stack. Called
;             from net_poll_rx_only, so the tunnel moves only as often as
;             the stack polls for frames.
;   wg_stop   close the device (the blob's memory is not returned).
;
; The blob's code follows the System V ABI and uses SSE. It is entered
; through wg_ccall, on a stack of its own, with the caller's SSE state saved;
; what it calls back (the clock, the console, net_udp_send) goes through
; thunks that keep the registers C expects kept. Nothing here may run from
; an interrupt handler.
; ============================================================================

%define WG_BS_ALLOCATE_PAGES 40
%define WG_BS_HANDLE_PROTOCOL 152
%define WG_RT_GET_TIME       24
%define WG_LOADED_IMAGE_DEVICE 24       ; EFI_LOADED_IMAGE_PROTOCOL.DeviceHandle
%define WG_SFS_OPEN_VOLUME   8
%define WG_FILE_OPEN         8          ; EFI_FILE_PROTOCOL
%define WG_FILE_CLOSE        16
%define WG_FILE_READ         32
%define WG_FILE_MODE_READ    1
%define WG_CONF_CAP          4096       ; the file must be smaller
%define WG_EFI_LOADER_CODE   1
%define WG_ST_RUNTIME_SERVICES 88
%ifndef WG_IMAGE_HANDLE
%define WG_IMAGE_HANDLE image_handle
%endif
%ifndef WG_SYS_TABLE
%define WG_SYS_TABLE sys_table
%endif
%define WG_STACK_BYTES (256 << 10)      ; the stack C runs on, outside fibers
; wg_prep: what wg_prepare found
%define WG_PREP_NONE    0               ; it did not run
%define WG_PREP_READY   1
%define WG_PREP_NO_CONF 2
%define WG_PREP_NO_MEM  3
%define WG_PREP_BAD_BLOB 4
%define WG_PREP_DONE    5               ; wg_launch has run
%ifndef WG_HEAP_BYTES
%define WG_HEAP_BYTES (64 << 20)        ; noisetun's heap; its pools are capped
%endif

; Blob header (wgnet.c)
%define WGB_FILE_END   8
%define WGB_MEM_END    16
%define WGB_RELA_START 24
%define WGB_RELA_END   32
%define WGB_ENTRIES    40
%define WG_FN_INIT     0
%define WG_FN_POLL     8
%define WG_FN_UDP_IN   16
%define WG_FN_IP_OUT   24
%define WG_FN_IP_IN    32
%define WG_FN_STOP     40
%define WG_FN_COUNT    6

; struct wgnet_env (wgnet.c)
%define WGE_HEAP      0
%define WGE_HEAP_LEN  8
%define WGE_NOW_MS    16
%define WGE_PUTS      24
%define WGE_UDP_SEND  32
%define WGE_CONF      40
%define WGE_CONF_LEN  48
%define WGE_EFI_TIME  56
%define WGE_IP        64
%define WGE_MASK      68
%define WGE_PORT      72
%define WGE_SIZE      80

%define WG_R_X86_64_RELATIVE 8

; wg_ccall: call the C function at rax. The arguments are already in the
; System V registers. Caller-saved general registers are not preserved; the
; x87 and SSE state is, since the callers are assembly that may hold values
; there. The outermost call moves to the blob's own stack: the including
; image's may be small. (A call made while C is already running - the stack
; handing WireGuard a packet from inside net_udp_send - stays where it is.)
wg_ccall:
    push rbp
    mov rbp,rsp
    cmp dword [wg_depth],0
    jne .on_stack
    mov rsp,[wg_stack_top]
.on_stack:
    inc dword [wg_depth]
    and rsp,-16
    sub rsp,512
    fxsave64 [rsp]
    cld
    call rax
    fxrstor64 [rsp]
    dec dword [wg_depth]
    leave
    ret

; What the blob calls back, as System V functions: rbx, rbp and r12-r15 kept.
%macro wg_host_thunk 2
%1:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    cld
    call %2
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro
wg_host_thunk wg_h_now_ms, net_now_ms
wg_host_thunk wg_h_puts, puts
wg_host_thunk wg_h_udp_send, net_udp_send

%macro wg_save 0
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
%endmacro
%macro wg_restore 0
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
%endmacro

; ----------------------------------------------------------------------------
; wg_prepare(): [wg_prep] = what it found. Prints nothing; wg_launch reports.
; ----------------------------------------------------------------------------
wg_prepare:
    push rbx
    push r12
    mov byte [wg_up],0
    mov byte [wg_prep],WG_PREP_NO_CONF
    call wg_read_conf
    test eax,eax
    jz .ret
    mov byte [wg_prep],WG_PREP_BAD_BLOB
    lea rbx,[wg_blob]
    mov rax,'WGNETBLB'
    cmp [rbx],rax
    jne .ret
    mov r12,[rbx+WGB_MEM_END]           ; bytes the blob occupies once loaded
    add r12,4095
    and r12,-4096
    mov [wg_blob_span],r12

    ; One allocation: the blob, C's stack, noisetun's heap. Loader code,
    ; because firmware may map loader data as not executable; either kind
    ; stays this image's after ExitBootServices.
    mov byte [wg_prep],WG_PREP_NO_MEM
%ifdef QWEN35_ENGINE
    mov ebx,8
.alloc:
%endif
    lea rdx,[r12+WG_STACK_BYTES+WG_HEAP_BYTES]
    shr rdx,12
    xor edi,edi                         ; AllocateAnyPages
    mov esi,WG_EFI_LOADER_CODE
    lea rcx,[wg_base]
    boot_call WG_BS_ALLOCATE_PAGES
    test rax,rax
    jnz .ret
%ifdef QWEN35_ENGINE
    ; The engine's arena is mapped over these addresses, so memory that lies
    ; there cannot be reached at its own address. Firmware rarely hands out
    ; memory this low; if it does, keep it (so it is not offered again) and
    ; take other memory.
    mov rax,[wg_base]
    cmp rax,Q35_ARENA_END
    jae .placed
    lea rax,[rax+r12+WG_STACK_BYTES+WG_HEAP_BYTES]
    cmp rax,0x400000
    jbe .placed
    dec ebx
    jnz .alloc
    jmp .ret
.placed:
%endif

    ; The wall clock, read once: WireGuard handshakes carry it, and a peer
    ; refuses one that is not later than the last it took from this key.
    mov rax,[WG_SYS_TABLE]
    mov rax,[rax+WG_ST_RUNTIME_SERVICES]
    mov rax,[rax+WG_RT_GET_TIME]
    lea rdi,[wg_efi_time]
    xor esi,esi
    call efi_call
    test rax,rax
    setz [wg_have_time]
    mov byte [wg_prep],WG_PREP_READY
.ret:
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; wg_launch() -> eax = 1 started / 0 not
; ----------------------------------------------------------------------------
wg_launch:
    movzx eax,byte [wg_up]
    cmp byte [wg_prep],WG_PREP_NONE     ; nothing prepared: not this image's
    je .quiet
    cmp byte [wg_prep],WG_PREP_DONE     ; the stack was started again
    jne .go
.quiet:
    ret
.go:
    push rbx
    push r12
    push r13
    mov al,[wg_prep]
    mov byte [wg_prep],WG_PREP_DONE
    cmp al,WG_PREP_NO_CONF
    je .no_conf
    cmp al,WG_PREP_NO_MEM
    je .no_mem
    cmp al,WG_PREP_READY
    jne .bad_blob
    lea rbx,[wg_blob]
    mov r12,[wg_blob_span]
    mov r13,[wg_base]

    mov rdi,r13                         ; clear it all (.bss), then the file's part
    mov rcx,r12
    xor eax,eax
    rep stosb
    mov rdi,r13
    mov rsi,rbx
    mov ecx,wg_blob_end-wg_blob
    rep movsb

    mov rsi,[rbx+WGB_RELA_START]        ; Elf64_Rela: offset, info, addend
    mov rdx,[rbx+WGB_RELA_END]
    add rsi,r13
    add rdx,r13
.rela:
    cmp rsi,rdx
    jae .relocated
    cmp qword [rsi+8],WG_R_X86_64_RELATIVE
    jne .bad_blob
    mov rdi,[rsi]
    cmp rdi,[rbx+WGB_MEM_END]
    jae .bad_blob
    mov rax,[rsi+16]
    add rax,r13
    mov [r13+rdi],rax
    add rsi,24
    jmp .rela
.relocated:
    xor ecx,ecx
.entry:
    mov rax,[rbx+WGB_ENTRIES+rcx*8]
    add rax,r13
    lea rdx,[wg_fn]
    mov [rdx+rcx*8],rax
    inc ecx
    cmp ecx,WG_FN_COUNT
    jb .entry

    lea rax,[r13+r12+WG_STACK_BYTES]    ; the stack grows down to the blob
    mov [wg_stack_top],rax
    lea rdi,[wg_env]
    mov [rdi+WGE_HEAP],rax
    mov qword [rdi+WGE_HEAP_LEN],WG_HEAP_BYTES
    xor ecx,ecx
    cmp byte [wg_have_time],0
    je .no_time
    lea rcx,[wg_efi_time]
.no_time:
    mov [rdi+WGE_EFI_TIME],rcx
    lea rax,[wg_h_now_ms]
    mov [rdi+WGE_NOW_MS],rax
    lea rax,[wg_h_puts]
    mov [rdi+WGE_PUTS],rax
    lea rax,[wg_h_udp_send]
    mov [rdi+WGE_UDP_SEND],rax
    lea rax,[wg_conf_buf]
    mov [rdi+WGE_CONF],rax
    mov eax,[wg_conf_len]
    mov [rdi+WGE_CONF_LEN],rax
    mov rax,[wg_fn+WG_FN_INIT]
    call wg_ccall
    push rax
    call wg_wipe_conf                   ; it held the private key
    pop rax
    test eax,eax
    jnz .refused

    mov eax,[wg_env+WGE_IP]
    mov [wg_ip],eax
    mov eax,[wg_env+WGE_MASK]
    mov [wg_mask],eax
    mov byte [wg_up],1
    say k_wg_up
    lea rdi,[net_fmt_buf]
    mov esi,[wg_ip]
    call net_fmt_ip
    lea rdi,[net_fmt_buf]
    call puts
    say k_wg_port
    mov eax,[wg_port]
    call print_dec
    call nl
    mov eax,1
    jmp .ret
.no_conf:
    say k_wg_no_conf
    jmp .fail
.bad_blob:
    say k_wg_bad_blob
    jmp .fail
.no_mem:
    say k_wg_no_mem
    jmp .fail
.refused:
    say k_wg_refused
.fail:
    call wg_wipe_conf
    xor eax,eax
.ret:
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; wg_read_conf() -> eax = bytes read into wg_conf_buf, 0 if there is no usable
; file. Reads \EFI\NET\WG.CONF from the volume this image was started from,
; through firmware's file system driver.
; ----------------------------------------------------------------------------
wg_read_conf:
    push rbx
    push r12
    mov dword [wg_conf_len],0
    mov rdi,[WG_IMAGE_HANDLE]
    lea rsi,[wg_loaded_image_guid]
    lea rdx,[wg_tmp]
    boot_call WG_BS_HANDLE_PROTOCOL
    test rax,rax
    jnz .none
    mov rax,[wg_tmp]
    mov rdi,[rax+WG_LOADED_IMAGE_DEVICE]
    lea rsi,[wg_sfs_guid]
    lea rdx,[wg_tmp]
    boot_call WG_BS_HANDLE_PROTOCOL
    test rax,rax
    jnz .none
    mov rdi,[wg_tmp]
    lea rsi,[wg_tmp]
    mov rax,[rdi+WG_SFS_OPEN_VOLUME]
    call efi_call
    test rax,rax
    jnz .none
    mov rbx,[wg_tmp]                    ; the volume's root directory
    mov rdi,rbx
    lea rsi,[wg_tmp]
    lea rdx,[wg_conf_path]
    mov ecx,WG_FILE_MODE_READ
    xor r8d,r8d
    mov rax,[rbx+WG_FILE_OPEN]
    call efi_call
    mov r12,rax
    mov rdi,rbx
    mov rax,[rbx+WG_FILE_CLOSE]
    mov rbx,[wg_tmp]                    ; the file, if it opened
    call efi_call
    test r12,r12
    jnz .none
    mov qword [wg_tmp],WG_CONF_CAP
    mov rdi,rbx
    lea rsi,[wg_tmp]
    lea rdx,[wg_conf_buf]
    mov rax,[rbx+WG_FILE_READ]
    call efi_call
    mov r12,rax
    mov rdi,rbx
    mov rax,[rbx+WG_FILE_CLOSE]
    call efi_call
    test r12,r12
    jnz .none
    mov rax,[wg_tmp]
    cmp rax,WG_CONF_CAP                 ; a full buffer may be a cut file
    jae .none
    mov [wg_conf_len],eax
    jmp .ret
.none:
    xor eax,eax
.ret:
    pop r12
    pop rbx
    ret

; wg_wipe_conf(): clear the configuration text. Keeps rax.
wg_wipe_conf:
    push rax
    push rcx
    push rdi
    lea rdi,[wg_conf_buf]
    mov ecx,WG_CONF_CAP
    xor eax,eax
    rep stosb
    mov dword [wg_conf_len],0
    pop rdi
    pop rcx
    pop rax
    ret

; ----------------------------------------------------------------------------
; wg_poll(): let WireGuard run, feed what it decrypted to the IPv4 layer, and
; let it run again so that the replies leave in the same tick. Keeps every
; general register and the flags: it runs at the end of net_poll_rx_only,
; whose callers are assembly and may count on what that routine leaves alone.
; ----------------------------------------------------------------------------
wg_poll:
    cmp byte [wg_up],0
    je .ret
    cmp byte [wg_in_poll],0             ; never from inside itself
    jne .ret
    mov byte [wg_in_poll],1
    pushfq
    push rax
    push rbx
    wg_save
    mov rax,[wg_fn+WG_FN_POLL]
    call wg_ccall
    mov ebx,64
.drain:
    lea rdi,[wg_rx_buf]
    mov esi,2048
    mov rax,[wg_fn+WG_FN_IP_IN]
    call wg_ccall
    test eax,eax
    jz .flush
    xor edi,edi                         ; no Ethernet header: out of the tunnel
    lea rsi,[wg_rx_buf]
    mov edx,eax
    call net_ipv4_rx
    dec ebx
    jnz .drain
.flush:
    mov rax,[wg_fn+WG_FN_POLL]
    call wg_ccall
    wg_restore
    pop rbx
    pop rax
    popfq
    mov byte [wg_in_poll],0
.ret:
    ret

; ----------------------------------------------------------------------------
; wg_stop()
; ----------------------------------------------------------------------------
wg_stop:
    cmp byte [wg_up],0
    je .ret
    mov byte [wg_up],0
    mov dword [wg_port],0
    mov rax,[wg_fn+WG_FN_STOP]
    call wg_ccall
.ret:
    ret

; ----------------------------------------------------------------------------
; wg_udp_in: from net_udp_rx (NET_WG_UDP) with edi = source address, r8d =
; source port, rdx = UDP header, eax = UDP length. Queues the payload for
; WireGuard; it is processed at the next wg_poll.
; ----------------------------------------------------------------------------
wg_udp_in:
    wg_save
    mov esi,r8d
    lea rcx,[rax-8]
    add rdx,8
    mov ecx,ecx
    mov rax,[wg_fn+WG_FN_UDP_IN]
    call wg_ccall
    wg_restore
    ret

; ----------------------------------------------------------------------------
; wg_ip_out(rdi = IPv4 packet, esi = length) -> eax = 1 queued / 0 dropped
; From net_ipv4_send (NET_WG_OUTPUT). Encrypted and sent at the next wg_poll.
; ----------------------------------------------------------------------------
wg_ip_out:
    wg_save
    mov rax,[wg_fn+WG_FN_IP_OUT]
    call wg_ccall
    movzx eax,al
    wg_restore
    ret
