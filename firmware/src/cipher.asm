; The two halves of AES-GCM that take the time, for gcm.c: one block of each. An inform is 220 blocks, a config up to 1000.
;
; What they work on lies at the top of the internal memory, as in field.asm; between two calls nothing has to stay there.
; Common code, with the S-box, because gcm.c is called from both banks.
	.module cipher
	.globl _aes_xor, _hash_add, _sbox, _restart
	.globl _gcm_counter, _gcm_keys, _gcm_hash, _gcm_multiples
	.area CSEG (CODE)

T = 0xC0	; AES: what comes out of a round before its key
S = 0xD0	; and with it
H = 0xC0	; GHASH: the 16 bytes to multiply
Z = 0xD0	; and the product, 32 bytes

; The stack must not reach what is here; see block.asm
	.macro	room
	mov	a,sp
	add	a,#0x100 - (T - 2)
	jnc	.+5
	ljmp	_restart
	.endm

; 16 bytes from dptr to r0
load:	mov	r3,#16
1$:	movx	a,@dptr
	mov	@r0,a
	inc	dptr
	inc	r0
	djnz	r3,1$
	ret

; --- AES ---

; S = T + the next round key
key:	mov	r0,#S
	mov	r1,#T
	.rept	16
	movx	a,@dptr
	xrl	a,@r1
	mov	@r0,a
	inc	dptr
	inc	r0
	inc	r1
	.endm
	ret

; r = the S-box at what is in S there
	.macro	substitute r, at
	mov	r0,#S + at
	mov	a,@r0
	movc	a,@a+dptr
	mov	r,a
	.endm

; The next byte of a mixed column: p + the sum of all four + twice (p + q)
	.macro	mix p, q, ?low
	mov	a,p
	xrl	a,q
	add	a,acc
	jnc	low
	xrl	a,#0x1B
low:	xrl	a,r3
	xrl	a,p
	mov	@r1,a
	inc	r1
	.endm

	.macro	column a0, a1, a2, a3
	substitute r4, a0
	substitute r5, a1
	substitute r6, a2
	substitute r7, a3
	xrl	a,r4
	xrl	a,r5
	xrl	a,r6
	mov	r3,a
	mix	r4, r5
	mix	r5, r6
	mix	r6, r7
	mix	r7, r4
	.endm

	.macro	last at
	mov	r0,#S + at
	mov	a,@r0
	movc	a,@a+dptr
	mov	@r1,a
	inc	r1
	.endm

; void aes_xor(__xdata uint8_t *data): 16 bytes of data + the encrypted counter
_aes_xor:
	room
	push	dpl
	push	dph
	mov	dptr,#_gcm_counter
	mov	r0,#T
	lcall	load
	mov	dptr,#_gcm_keys
	lcall	key
	mov	r2,#9
round:	push	dpl
	push	dph
	mov	dptr,#_sbox
	mov	r1,#T
	column	0, 5, 10, 15
	column	4, 9, 14, 3
	column	8, 13, 2, 7
	column	12, 1, 6, 11
	pop	dph
	pop	dpl
	lcall	key
	dec	r2
	mov	a,r2
	jz	1$
	ljmp	round
1$:	push	dpl
	push	dph
	mov	dptr,#_sbox
	mov	r1,#T
	.irp	at, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11
	last	at
	.endm
	pop	dph
	pop	dpl
	lcall	key
	pop	dph
	pop	dpl
	mov	r0,#S
	mov	r3,#16
2$:	movx	a,@dptr
	xrl	a,@r0
	movx	@dptr,a
	inc	dptr
	inc	r0
	djnz	r3,2$
	ret

; --- GHASH ---

; The product grows by the hash key times each half byte that r5 leaves of H. One for all the low halves, then the
; product is moved by half a byte, then one for the high ones: so it has to be moved only once.
halves:	mov	r1,#H
	mov	r2,#Z
1$:	mov	a,@r1
	anl	a,r5
	cjne	r5,#0x0F,2$
	swap	a			; a multiple has 16 bytes
2$:	add	a,#<_gcm_multiples
	mov	dpl,a
	clr	a
	addc	a,#>_gcm_multiples
	mov	dph,a
	mov	a,r2
	mov	r0,a
	.rept	16
	movx	a,@dptr
	xrl	a,@r0
	mov	@r0,a
	inc	dptr
	inc	r0
	.endm
	inc	r2
	inc	r1
	cjne	r1,#H + 16,1$
	ret

; void hash_add(const __xdata uint8_t *data): 16 bytes more
_hash_add:
	room
	mov	r0,#H
	lcall	load
	mov	dptr,#_gcm_hash
	mov	r0,#H
	mov	r3,#16
1$:	movx	a,@dptr
	xrl	a,@r0
	mov	@r0,a
	inc	dptr
	inc	r0
	djnz	r3,1$
	mov	r0,#Z
	mov	r3,#32
	clr	a
2$:	mov	@r0,a
	inc	r0
	djnz	r3,2$

	mov	r5,#0x0F
	lcall	halves
	mov	r0,#Z			; times x^4: the first bit is the highest one of the first byte
	mov	r3,#32
	mov	r2,#0
3$:	mov	a,@r0
	swap	a
	mov	r4,a
	anl	a,#0x0F
	orl	a,r2
	mov	@r0,a
	mov	a,r4
	anl	a,#0xF0
	mov	r2,a
	inc	r0
	djnz	r3,3$
	mov	r5,#0xF0
	lcall	halves

	mov	r1,#Z + 31		; x^128 is 1 + x + x^2 + x^7, from the end
	mov	r0,#Z + 15
4$:	mov	a,@r1
	mov	r4,a
	clr	c
	rrc	a
	mov	r3,a
	clr	c
	rrc	a
	xrl	a,r3
	xrl	a,r4
	xrl	a,@r0
	mov	@r0,a
	mov	a,r4
	rl	a
	anl	a,#1
	xrl	a,@r0
	mov	@r0,a
	inc	r0
	mov	a,r4
	rr	a
	mov	r3,a
	anl	a,#0x80
	xrl	a,@r0
	mov	@r0,a
	mov	a,r3
	rr	a
	anl	a,#0xC0
	xrl	a,@r0
	mov	@r0,a
	mov	a,r4
	add	a,acc
	xrl	a,@r0
	mov	@r0,a
	dec	r0
	dec	r0
	dec	r1
	cjne	r1,#Z + 15,4$

	mov	dptr,#_gcm_hash
	mov	r0,#Z
	mov	r3,#16
5$:	mov	a,@r0
	movx	@dptr,a
	inc	dptr
	inc	r0
	djnz	r3,5$
	ret
