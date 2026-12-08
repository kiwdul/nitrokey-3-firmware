# Vendored `mldsa-native` Provenance

- **Upstream repository**: https://github.com/pq-code-package/mldsa-native
- **Tag**: `v2.1.0`
- **Commit**: `c9999d77599a9f0f0281ad745ad59a83f177b22c`
- **License**: `Apache-2.0 OR ISC OR MIT` (see `vendor/LICENSE`)
- **Included files**: Portable C90 implementation from `mldsa/` (38 files: `mldsa_native.c`, `mldsa_native.h`, `mldsa_native_config.h`, `src/*.{c,h,inc}`, `src/fips202/*.{c,h}`). Architecture-specific assembly (`mldsa_native_asm.S` and `src/native/`) is excluded (`MLD_CONFIG_NO_ASM`).
- **Configuration**: `csrc/nk3_mldsa87_config.h` sets `MLD_CONFIG_PARAMETER_SET=87`, `MLD_CONFIG_REDUCE_RAM`, `MLD_CONFIG_NO_ASM`, `MLD_CONFIG_NO_RANDOMIZED_API`, `MLD_CONFIG_CUSTOM_ZEROIZE`, `MLD_CONFIG_CUSTOM_MEMCPY`, `MLD_CONFIG_CUSTOM_MEMSET`, and `MLD_CONFIG_NO_VERIFY_API` unless Cargo feature `verify` is enabled.
