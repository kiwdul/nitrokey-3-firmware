#ifndef NK3_MLDSA87_CONFIG_H
#define NK3_MLDSA87_CONFIG_H

#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX nk3_mldsa87
#define MLD_CONFIG_NO_ASM
#define MLD_CONFIG_REDUCE_RAM
#define MLD_CONFIG_NO_RANDOMIZED_API

#if !defined(NK3_MLDSA87_ENABLE_VERIFY)
#define MLD_CONFIG_NO_VERIFY_API
#endif

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>

#define MLD_CONFIG_CUSTOM_ZEROIZE
static inline void mld_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
    __asm__ volatile("" ::: "memory");
}

#define MLD_CONFIG_CUSTOM_MEMCPY
static inline void *mld_memcpy(void *dest, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dest;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) {
        *d++ = *s++;
    }
    return dest;
}

#define MLD_CONFIG_CUSTOM_MEMSET
static inline void *mld_memset(void *s, int c, size_t n) {
    uint8_t *p = (uint8_t *)s;
    uint8_t v = (uint8_t)c;
    while (n--) {
        *p++ = v;
    }
    return s;
}
#endif

#endif /* NK3_MLDSA87_CONFIG_H */
