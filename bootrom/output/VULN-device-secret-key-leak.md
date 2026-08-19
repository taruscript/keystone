# CRITICAL: Device root secret key (SK_D) leaks to DRAM after boot

**File:** `bootloader.c`
**Line:** 129 (primary), also affects 114–115
**Severity:** Critical — total break of Keystone's chain of trust / remote attestation
**Class:** CWE-1239 (Improper Zeroization of Hardware Register) /
            CWE-212 (Improper Removal of Sensitive Information Before Storage or Transfer) /
            CWE-467 (Use of `sizeof()` on a Pointer Type)

## TL;DR

The bootloader is supposed to wipe the 64-byte device secret key `SK_D`
before handing control to the Security Monitor. Because of a `sizeof()`
typo, **only the first byte is wiped**. The remaining 63 bytes of `SK_D`
sit in DRAM at a known fixed address (`0x801ff040`) for anything the SM
or rich OS later reads. With `SK_D` recovered, an attacker can forge an
arbitrary `(H_SM, PK_SM)` endorsement signature and impersonate any
Security Monitor — completely defeating Keystone remote attestation.

## Why the linker script is the hint

`bootloader.lds` includes `sanctum_params.lds`, which fixes the layout
of every key/hash in DRAM right after the SM payload:

```
. = 0x801ff000;   /* the last page before the payload */

PROVIDE( sanctum_m_public_key   = . );  . += 0x20;
PROVIDE( sanctum_dev_public_key = . );  . += 0x20;
PROVIDE( sanctum_dev_secret_key = . );  . += 0x40;   /* 64 B at 0x801ff040 */
PROVIDE( sanctum_sm_hash        = . );  . += 0x40;
...
```

So `sanctum_dev_secret_key` is **not** a stack/scratch buffer — it is a
fixed 64-byte slot in DRAM at `0x801ff040`. Anything not explicitly
overwritten there before the SM boots remains visible to the SM (and,
until the SM programs PMP, to the rich OS too). The linker script makes
clear that "cleaning the stack" in `bootloader.S` does nothing for this
region; the bootloader is solely responsible for zeroing it in
`bootloader.c`.

## The bug

`bootloader.c` declares (line 43):

```c
extern byte sanctum_dev_secret_key[64];
```

But because this is an `extern` declaration with array-to-pointer decay
considerations and (more importantly) the developer dereferenced the
identifier, the cleanup at line 129 reads:

```c
// Clean up
// Erase SK_D
memset((void*)sanctum_dev_secret_key, 0, sizeof(*sanctum_dev_secret_key));
```

`*sanctum_dev_secret_key` has type `byte` (= `unsigned char`), so
`sizeof(*sanctum_dev_secret_key) == 1`. The intended expression is
`sizeof(sanctum_dev_secret_key)` (== 64) or simply the literal `64`.

After the bootloader returns, DRAM at `0x801ff040` therefore contains:

```
0x801ff040: 00 a0 99 47 8c ce fa 3a 06 63 ab c9 5e 7a 1e c9
0x801ff050: 54 b4 f5 f6 45 ba d8 04 db 13 e7 d7 82 6c 70 73
0x801ff060: 57 6a 9a b6 21 60 d9 d1 c6 ae dc 29 85 2f b9 60
0x801ff070: ee 51 32 83 5a 16 89 ec 06 a8 72 34 51 aa 0e 4a
```

i.e. the test device secret key from `test_dev_key.h` with byte 0
zeroed. 63 of 64 bytes of `SK_D` survive into the running system. For
Ed25519 this is more than enough — only 32 bytes of `SK_D` are actually
the secret seed; the rest is the cached public key half. Even *one*
unzeroed seed byte would be a critical leak; here all 31 remaining seed
bytes survive.

## Impact

Once `SK_D` is in the hands of anyone who can read `0x801ff040`:

1. **Forged SM endorsements.** Anyone can compute
   `ed25519_sign(H_SM' || PK_SM', SK_D)` for an arbitrary chosen
   `(H_SM', PK_SM')`. Remote-attestation verifiers that trust `PK_D`
   will accept a Security Monitor identity attacker-controlled.
2. **Persistent device impersonation.** `SK_D` is the device root key.
   It is supposed to be derived from a TRNG seed at every boot in
   production; on this build it is the hardcoded test key in
   `test_dev_key.h`, so once leaked it is leaked for every device with
   the same image.
3. **Defeats Keystone's entire trust chain.** Every attested measurement
   downstream (SM → enclave) ultimately roots in `Sign_{SK_D}(H_SM,
   PK_SM)`. A forgeable root signature means every downstream
   attestation is meaningless.

Severity: critical. This is exactly the secret the boot-time cleanup
block exists to destroy.

## Related sibling bug (same root cause)

Lines 114–115 contain the same `sizeof()`-on-pointer mistake:

```c
sha3_update(&hash_ctx, sanctum_dev_secret_key, sizeof(*sanctum_dev_secret_key));
sha3_update(&hash_ctx, sanctum_sm_hash,        sizeof(*sanctum_sm_hash));
```

Both arguments are `byte*`, so each `sizeof(*…)` is `1`. The SM-key
seed is therefore computed as `SHA3(byte_of_SKD || byte_of_HSM)` — only
2 bytes of input. The Ed25519 SM keypair is consequently brute-forceable
from the public SM hash alone (and the leaked `SK_D` makes it trivial).
This compounds the impact of bug #1 but bug #1 alone is already a total
break.

## Fix

```diff
- sha3_update(&hash_ctx, sanctum_dev_secret_key, sizeof(*sanctum_dev_secret_key));
- sha3_update(&hash_ctx, sanctum_sm_hash,        sizeof(*sanctum_sm_hash));
+ sha3_update(&hash_ctx, sanctum_dev_secret_key, 64);
+ sha3_update(&hash_ctx, sanctum_sm_hash,        64);
  ...
- memset((void*)sanctum_dev_secret_key, 0, sizeof(*sanctum_dev_secret_key));
+ memset((void*)sanctum_dev_secret_key, 0, 64);
```

Use of `extern byte sanctum_dev_secret_key[64];` already makes
`sizeof(sanctum_dev_secret_key)` legal and equal to `64` at the
declaration's scope — preferring `sizeof(array)` (not `sizeof(*array)`)
is the safer general fix. A `-Wsizeof-pointer-memaccess` /
`-Wsizeof-array-argument` warning on the build would have caught both
call sites at compile time.

## Reproducer sketch

1. Build with the supplied test device key (`use_test_keys.h`) and the
   default `bootloader.lds` / `sanctum_params.lds` layout.
2. Boot the platform; let the bootloader run to completion and jump to
   the SM at `DRAM_BASE`.
3. From the SM (or, before PMP is programmed, from S-mode), read 64
   bytes at physical address `0x801ff040`.
4. Observe bytes 1..63 equal the lower 63 bytes of
   `_sanctum_dev_secret_key` in `test_dev_key.h`. Byte 0 is the only
   one actually erased.
5. Reconstruct `SK_D` (byte 0 of an Ed25519 expanded private key is a
   seed byte; the seed is bytes 0..31 of `SK_D`, so the recovered key
   has 31 bytes of known seed and 1 unknown — trivially brute-forced,
   or directly recovered for the test key since byte 0 is known to be
   `0x40`).
6. Forge an SM endorsement:
   `sig = ed25519_sign(H_SM' || PK_SM', PK_D, SK_D)` for an arbitrary
   attacker-chosen SM, and present it to any verifier that trusts the
   device public key.
