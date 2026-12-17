// SPDX-License-Identifier: Apache-2.0
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

// The libnosys default grows without a limit. Keep PSA allocations inside
// the heap reserved by the Nordic linker script, away from the stack.
extern uint8_t __HeapBase[], __HeapLimit[];

void *_sbrk(ptrdiff_t increment) {
    static uintptr_t current = (uintptr_t)__HeapBase;
    uintptr_t next = current + increment;
    if (next < (uintptr_t)__HeapBase || next > (uintptr_t)__HeapLimit) {
        errno = ENOMEM;
        return (void *)-1;
    }
    void *previous = (void *)current;
    current = next;
    return previous;
}
