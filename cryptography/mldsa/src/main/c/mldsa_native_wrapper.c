/* SPDX-License-Identifier: Apache-2.0 */

/* mldsa-native build setup. */

#include <stdint.h>
#include <stdlib.h>

/* Export APIs from the shared library */
#if defined(_WIN64) || defined(_WIN32)
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER __declspec(dllexport)
#else
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER __attribute__((visibility("default")))
#endif

/*
 Include the actual library directly, including the .c file, per the mldsa-native instructions.
 (note that the asm .S file must be added on the gcc command line manually.)
*/
#include <mldsa_native.c>
#include <mldsa_native.h>

/*
Implement randombytes() using a native OS secure random numbers generator.

Java SecureRandom can only populate an on-heap byte[], while an upcall from native
would need to populate an off-heap buffer. If we wanted to use
the Java SecureRandom, then we'd pay for the upcall and then for the on-heap memory
allocation/GC. Additionally, native functions that upcall into Java
cannot be linked as critical, and therefore, we'd also pay for extra array
copies when calling mldsa-native functions from Java.
All of this would make the performance less than optimal.

For this reason, we use the native OS secure random generators instead.
The `int randombytes(uint8_t *buf, size_t n)` returns zero on success.
*/
#if defined(_WIN64) || defined(_WIN32)
#include <bcrypt.h>
int randombytes(uint8_t *buf, size_t n)
{
    NTSTATUS ret = BCryptGenRandom(NULL, buf, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return BCRYPT_SUCCESS(ret) ? 0 : -1;
}
#elif defined(__APPLE__)
#include <stdlib.h>
int randombytes(uint8_t *buf, size_t n)
{
    arc4random_buf(buf, n);
    return 0;
}
#elif defined(__linux__)
#include <sys/random.h>
#include <errno.h>
#include <stddef.h>
int randombytes(uint8_t *buf, size_t n)
{
    unsigned char *p = (unsigned char *) buf;
    while (n > 0) {
        ssize_t ret = getrandom(p, n, 0);
        if (ret < 0) {
            if (errno == EINTR) {
                /* Interrupted by signal, retry. */
                continue;
            }
            /* Actual error. */
            return -1;
        }
        p += ret;
        n -= ret;
    }
    return 0;
}
#else
#error "Unsupported platform. Only Linux, Mac OS, and Windows are supported."
#endif
