; ============================================================================
; kernel/wgnet/wgnet_hooks.inc - where the WireGuard interface meets net/
;
; Included before net/*.inc by an image built with NET_WG. Each macro is used
; at one place in the stack, under %ifdef NET_WG, so an image without NET_WG
; assembles exactly as before. The code they call is kernel/wgnet/wgnet.inc.
;
; The tunnel is a second interface under the IPv4 layer:
;   - it has its own address, [wg_ip], and the subnet [wg_ip]/[wg_mask] is
;     routed into it instead of to Ethernet;
;   - a packet for [wg_ip] is taken only when it came out of the tunnel, and
;     a packet on the wire that claims a tunnel source is dropped;
;   - WireGuard itself is UDP on [wg_port] over the Ethernet interface.
; ============================================================================

; NET_WG_LOCAL_IP reg32, peer: reg32 = our address towards peer (network
; order): [wg_ip] for a tunnel peer, [net_ip] otherwise. reg32 must not be
; the register that holds peer.
%macro NET_WG_LOCAL_IP 2
    mov %1,%2
    xor %1,[wg_ip]
    test %1,[wg_mask]
    mov %1,[net_ip]                     ; mov keeps the flags
    jnz %%lan
    cmp byte [wg_up],0
    je %%lan
    mov %1,[wg_ip]
%%lan:
%endmacro

; net_ipv4_send, after its arguments are in r12d..r15d and 16 bytes are
; reserved at rsp: [rsp+8] = 1 and straight to .build_hdr for a tunnel
; destination (no MAC to resolve), else [rsp+8] = 0.
%macro NET_WG_ROUTE 0
    mov byte [rsp+8],0
    cmp byte [wg_up],0
    je %%eth
    mov eax,r12d
    xor eax,[wg_ip]
    test eax,[wg_mask]
    jnz %%eth
    mov byte [rsp+8],1
    jmp .build_hdr
%%eth:
%endmacro

; net_ipv4_send, with the finished packet at rbx and its payload length in
; r15d: a tunnel packet goes to WireGuard and the function returns.
%macro NET_WG_OUTPUT 0
    cmp byte [rsp+8],0
    je %%eth
    mov rdi,rbx
    lea esi,[r15d+20]
    call wg_ip_out
    jmp .out
%%eth:
%endmacro

; net_ipv4_rx, once the header is validated: r12 = Ethernet header or 0 for a
; packet out of the tunnel, r13 = packet, ebx = destination, r8d = 0.
%macro NET_WG_RX 0
    cmp byte [wg_up],0
    je %%pass
    test r12,r12
    jnz %%wire
    cmp ebx,[wg_ip]                     ; out of the tunnel: for the tunnel address only
    jne .done
    mov r8d,1
    jmp .dispatch                       ; no Ethernet header to learn a MAC from
%%wire:
    mov eax,[r13+12]
    xor eax,[wg_ip]
    test eax,[wg_mask]
    jz .done                            ; a tunnel source on the wire is forged
%%pass:
%endmacro

; net_ipv4_rx at .do_tcp, only with NET_WG_ONLY: once the tunnel is up, TCP
; (the HTTP API) is answered through the tunnel and nowhere else.
%macro NET_WG_TCP_GATE 0
    cmp byte [wg_up],0
    je %%pass
    test r12,r12
    jnz .done
%%pass:
%endmacro

; net_udp_rx, with edi = source address, r8d = source port, r9d = destination
; port, rdx = UDP header, eax = UDP length.
; [wg_port] is non-zero from the moment the blob has read its configuration,
; which is before the tunnel is up.
%macro NET_WG_UDP 0
    cmp dword [wg_port],0
    je %%pass
    cmp r9d,[wg_port]
    je wg_udp_in
%%pass:
%endmacro
