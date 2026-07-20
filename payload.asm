; payload.asm - Enhanced payload for libkrun
BITS 64
ORG 0x1000000

start:
    ; Print first message
    mov rsi, msg1
    call print

    ; Print second message
    mov rsi, msg2
    call print

    ; Print third message
    mov rsi, msg3
    call print

    ; Main loop: halt and wait
.halt:
    hlt
    jmp .halt

; Print function: writes null-terminated string to COM1
print:
    lodsb
    test al, al
    jz .done
    mov dx, 0x3F8
    out dx, al
    jmp print
.done:
    ret

; Messages
msg1 db 'Hello from libkrun on Windows!', 0x0D, 0x0A, 0
msg2 db 'Welcome to the microVM sandbox.', 0x0D, 0x0A, 0
msg3 db 'Guest payload is running successfully.', 0x0D, 0x0A, 0
