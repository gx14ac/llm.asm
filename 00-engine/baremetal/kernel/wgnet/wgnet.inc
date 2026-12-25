; ============================================================================
; kernel/wgnet/wgnet.inc - WireGuard interface for the bare-metal stack
;
; WireGuard is noisetun, in C, built with no operating system and no C
; library (kernel/wgnet/build.sh) into a position-independent blob. This file
; loads the blob, gives it the few things it needs from the host, and carries
; packets between it and net/ (the hooks are kernel/wgnet/wgnet_hooks.inc).
;
; The including image defines NET_WG and provides: efi_call, boot_call, say,
; puts, bs, sys_table, ST_RUNTIME_SERVICES, and the net/ stack. It must still
; be in UEFI boot services when wg_start runs (AllocatePages, GetTime).
;
;   wg_start  load and start; [wg_up] = 1 on success. After net_stack_init.
;   wg_poll   run WireGuard and hand what it decrypted to the stack. Called
;             from net_poll_rx_only, so the tunnel moves only as often as
;             the stack polls for frames.
;   wg_stop   close the device (the blob's memory is not returned).
;
; The blob's code follows the System V ABI and uses SSE; it is entered with
; a 16-byte aligned stack through wg_ccall. Nothing here may run from an
; interrupt handler.
; ============================================================================

%define WG_BS_ALLOCATE_PAGES 40
%define WG_RT_GET_TIME       24
%define WG_EFI_LOADER_CODE   1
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

; wg_ccall: call the C function at rax with the stack aligned for it. The
; arguments are already in the System V registers. Caller-saved registers
; are not preserved.
wg_ccall:
    push rbp
    mov rbp,rsp
    and rsp,-16
    cld
    call rax
    leave
    ret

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
; wg_start() -> eax = 1 started / 0 not
; ----------------------------------------------------------------------------
wg_start:
    push rbx
    push r12
    push r13
    mov byte [wg_up],0
    lea rbx,[wg_blob]
    mov rax,'WGNETBLB'
    cmp [rbx],rax
    jne .bad_blob
    mov r12,[rbx+WGB_MEM_END]           ; bytes the blob occupies once loaded

    ; One allocation: the blob, then noisetun's heap. Loader code, because
    ; firmware may map loader data as not executable.
    lea rdx,[r12+WG_HEAP_BYTES+4095]
    shr rdx,12
    xor edi,edi                         ; AllocateAnyPages
    mov esi,WG_EFI_LOADER_CODE
    lea rcx,[wg_base]
    boot_call WG_BS_ALLOCATE_PAGES
    test rax,rax
    jnz .no_mem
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
    cmp rdi,r12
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

    ; The wall clock, read once: WireGuard handshakes carry it, and a peer
    ; refuses one that is not later than the last it took from this key.
    mov rax,[sys_table]
    mov rax,[rax+ST_RUNTIME_SERVICES]
    mov rax,[rax+WG_RT_GET_TIME]
    lea rdi,[wg_efi_time]
    xor esi,esi
    call efi_call
    lea rcx,[wg_efi_time]
    test rax,rax
    jz .have_time
    xor ecx,ecx
.have_time:
    lea rdi,[wg_env]
    mov [rdi+WGE_EFI_TIME],rcx
    lea rax,[r13+r12]
    mov [rdi+WGE_HEAP],rax
    mov qword [rdi+WGE_HEAP_LEN],WG_HEAP_BYTES
    lea rax,[net_now_ms]
    mov [rdi+WGE_NOW_MS],rax
    lea rax,[puts]
    mov [rdi+WGE_PUTS],rax
    lea rax,[net_udp_send]
    mov [rdi+WGE_UDP_SEND],rax
    lea rax,[wg_conf]
    mov [rdi+WGE_CONF],rax
    mov qword [rdi+WGE_CONF_LEN],wg_conf_end-wg_conf
    mov rax,[wg_fn+WG_FN_INIT]
    call wg_ccall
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
.bad_blob:
    say k_wg_bad_blob
    jmp .fail
.no_mem:
    say k_wg_no_mem
    jmp .fail
.refused:
    say k_wg_refused
.fail:
    xor eax,eax
.ret:
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; wg_poll(): let WireGuard run, feed what it decrypted to the IPv4 layer, and
; let it run again so that the replies leave in the same tick. Caller-saved
; registers are not preserved.
; ----------------------------------------------------------------------------
wg_poll:
    cmp byte [wg_up],0
    je .ret
    cmp byte [wg_in_poll],0             ; never from inside itself
    jne .ret
    mov byte [wg_in_poll],1
    push rbx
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
    pop rbx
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
