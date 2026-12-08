# Experimental Composite Signatures (`ML-DSA-87 + ECDSA P-384`)

> **WARNING — EXPERIMENTAL FEATURE (`composite-sig`, disabled by default)**
>
> This feature is experimental and has not been audited or validated on physical
> Nitrokey 3 hardware. Official Nitrokey firmware signatures and bootloader
> signature enforcement remain intact; unsigned custom firmware cannot be loaded
> onto production locked devices without an unlocked development bootloader or
> signing key.

## Specifications & Wire Format Pinned

- **FIPS 204** (`ML-DSA-87`): parameter set 87 (`pk = 2592 B`, `sig = 4627 B`),
  seed storage (`32 B` private seed `xi`).
- **RFC 10073** (`id-MLDSA87-ECDSA-P384-SHA512`, OID `1.3.6.1.5.5.7.6.49`):
  - Domain separator prefix: `"CompositeAlgorithmSignatures2025"` (32 bytes)
  - Label: `"COMPSIG-MLDSA87-ECDSA-P384-SHA512"` (33 bytes)
  - Pre-hash message construction:
    `M' = Prefix || Label || len(ctx) [1B] || ctx || SHA-512(M) [64B]`
  - ML-DSA-87 component signs `M'` in pure FIPS 204 mode with `ctx = Label`
    (not `SHA-512(ctx)`).
  - ECDSA P-384 component signs `SHA-384(M')` (producing 96-byte raw `r || s`,
    encoded as two SSH `mpint` values for `ssh-mldsa87-p384`).
- **SSH Composite Signatures** (`draft-ietf-sshm-composite-sigs-01`):
  - Algorithm identifier: `ssh-mldsa87-p384`
  - Empty context (`ctx = ""`) enforced on SSH keys (`SSH_EMPTY_CTX_ONLY` flag).
  - Reference OpenSSH portable implementation tested at commit
    `3faca290fadf9c97955f0ee9db693e9cc9f4e5f81ab94` (completing `fc6f265302adcbf88c5b4273e9cc9f4e5f81ab94`
    by adding `ssh-mldsa-ecdsa.c` and the OpenSSL `ENABLE_ML_DSA` Makefile guard).

Note the boundary between device and host: `composite-mldsa-p384`,
`trussed-composite`, and `composite-app` are completely SSH-agnostic. The device
accepts raw messages and an explicit context string `ctx`, enforces policy flags,
computes `M'`, and returns raw composite public keys (`2689 B = pk_mldsa[2592] || Q_sec1[97]`)
and raw signatures (`4723 B = sig_mldsa[4627] || r[48] || s[48]`). Host tooling
(`host/nk3-compsig-agent`) formats `ssh-mldsa87-p384` public keys and SSH signatures.

## Architecture & Security Boundaries

1. **Key Components and Storage**:
   - **ML-DSA-87**: 32-byte random seed `xi` stored in LittleFS internal flash
     (`/compsig/dat/comp_seed_<slot>`, encrypted on variants with PRINCE / LittleFS
     filesystem encryption when enabled). **Not hardware-protected by SE050**:
     expanded and signed on the host MCU (Cortex-M4/M33) using `mldsa-native` (`v2.1.0`)
     in reduced-RAM pure C90 configuration (`MLD_CONFIG_NO_ASM`, `MLD_CONFIG_REDUCE_RAM`).
   - **ECDSA P-384**:
     - On `nk3am` / `nk3xn` (`se050` enabled): generated, retained, and signed inside
       the NXP SE050 secure element under isolated namespace `Client4` (`compsig`),
       using `Mechanism::P384` / `Mechanism::P384Prehashed`. No fallback to software
       P-384 occurs if SE050 is missing (fail closed).
     - On `nkpk` / `usbip` (`composite-sig-sw-p384`): stored and computed via
       Trussed Core software P-384 (`p384` crate).
   - **Slot Metadata**: `/compsig/dat/comp_meta_<slot>` (56 bytes: version, alg ID,
     16-byte P-384 `KeyId`, P-384 backend kind, flags, monotonic `sign_counter`,
     and `SHA-256(mldsa_pk || Q_sec1)` integrity binding).
2. **Authorization & Concurrency**:
   - Up to 4 slots (`0..3`).
   - Policy flags: `0x01 = REQUIRE_TOUCH` (via Trussed `confirm_user_present`),
     `0x02 = REQUIRE_PIN` (via `trussed-auth`, `6..64 B`, 8 retries),
     `0x04 = SSH_EMPTY_CTX_ONLY`.
   - Single active signing session and single output buffer (`4723 B`) across CTAPHID
     and CCID/APDU to avoid duplicating large buffers in MCU SRAM.
   - Output buffer derives `ZeroizeOnDrop` and is cleared immediately when read to
     completion, on abort, or on error.
3. **Host Transports (Protocol v1)**:
   - **CTAPHID Vendor Command**: `0x73` (request `[0x01, opcode, ...]`, response
     `[status, ...]`, max chunk `2048 B` inside `3072 B` CTAPHID buffer).
   - **ISO 7816-4 APDU**: AID `A0 00 00 08 47 02 00 00 01` (`SELECT` returns `GET_INFO`;
     `CLA = 0x00/0x80`, `P1 = 0x01`, `P2 = 0x00`, `INS = opcode`; `deselect()` clears
     PIN verification state and aborts any active signing session).
   - **NFC Power Exclusion**: Like `opcard`, `secrets-app`, and `piv-authenticator`,
     `composite-app` is disabled when `runner.is_nfc_powered()` is true because
     passive NFC energy harvesting cannot safely sustain heavy MCU flash writes
     and ML-DSA-87 lattice signing.

## Factory Reset & Deletion

- Individual key deletion (`DELETE_KEY` `0x09`) requires PIN (if configured) and
  user touch, wipes and removes `comp_seed_<slot>`, removes `comp_meta_<slot>`, and
  deletes the P-384 key handle.
- Full application reset (`RESET_ALL` `0x0F`) requires user touch (even if PIN is
  blocked) and wipes all slots, seeds, metadata, P-384 handles, and app PINs.
- Existing `Config` serialization in `components/apps` is unchanged; no LittleFS
  format migration is triggered by enabling `composite-sig`.
