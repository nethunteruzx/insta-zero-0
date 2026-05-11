# Security Audit Report
## Stack-Based Buffer Overflow — Deep Dive Analysis

**Date:** 2025  
**Researcher:** Senior Security Research Analysis  
**Classification:** CONFIDENTIAL — Research & Educational Use Only  
**Severity:** CRITICAL

---

## Executive Summary

The audited C++ code contains a classic but critical **Stack-Based Buffer Overflow** vulnerability
originating from the unsafe use of `strcpy()` with an unbounded user-controlled input.
This vulnerability can theoretically lead to **Remote Code Execution (RCE)** or
**Local Privilege Escalation**, depending on the deployment context.

---

## Vulnerability #1 — Stack-Based Buffer Overflow

### Classification

| Field        | Value                               |
|-------------|--------------------------------------|
| CWE          | CWE-121: Stack-based Buffer Overflow |
| CVSSv3 Score | 9.8 (Critical)                       |
| Attack Vector| Local / Network (context-dependent)  |
| Privileges   | None required                        |
| Impact       | Confidentiality, Integrity, Availability — ALL HIGH |

---

### Root Cause Analysis

```cpp
void process_user_data(char* input_data) {
    char buffer[128];           // [1] Fixed 128-byte stack allocation
    strcpy(buffer, input_data); // [2] ROOT CAUSE — no bounds checking
    std::cout << "Data processed: " << buffer << std::endl;
}
```

`strcpy()` copies bytes from `input_data` into `buffer` until a null terminator (`\0`) is found.
It does **not** verify that the source string fits within the destination buffer.
If `strlen(input_data) >= 128`, the function writes beyond the allocated stack region.

---

### Stack Memory Layout

```
Stack Frame — process_user_data() on x86-64 Linux:

High Address
┌─────────────────────────────────┐
│        main() stack frame       │
│        argc, argv               │
├─────────────────────────────────┤
│  Saved Return Address (8 bytes) │ ← OVERWRITE TARGET (RIP control)
├─────────────────────────────────┤
│  Saved RBP (8 bytes)            │ ← OVERWRITE TARGET (frame pointer)
├─────────────────────────────────┤
│  buffer[128 bytes]              │ ← strcpy writes here
│  [0x41 0x41 0x41 ...]          │   and beyond →
│                                 │
└─────────────────────────────────┘
Low Address (RSP)

strcpy() direction: Low → High address (overflows upward into RBP → RIP)
```

---

### Theoretical Exploitation Chain

> ⚠️ This section is strictly theoretical and academic. No weaponized code is provided.

**Step 1 — Trigger the overflow:**
```
Input: [128 bytes padding] + [8 bytes RBP overwrite] + [8 bytes Return Address]
```

**Step 2 — Hijack control flow:**
When `process_user_data()` executes `ret`, the CPU pops the overwritten
Return Address from the stack and jumps to it.

**Step 3 — Bypass modern mitigations (theoretical):**

| Mitigation         | Bypass Technique (Theoretical)                     |
|--------------------|----------------------------------------------------|
| ASLR               | Requires information leak primitive (e.g., format string) |
| NX/DEP             | Return-Oriented Programming (ROP chain)            |
| Stack Canary       | Requires canary leak or brute-force (32-bit only)  |
| PIE                | Requires base address leak                         |

**Step 4 — Execution primitive:**
```
[128 junk] + [canary if needed] + [saved RBP] + [ROP gadget chain] 
→ pop rdi; ret → /bin/sh addr → system() plt
```

---

### Impact Assessment

| Deployment Scenario        | Maximum Impact              | Likelihood |
|----------------------------|-----------------------------|------------|
| SUID binary                | Local Privilege Escalation  | HIGH       |
| Network-facing daemon      | Remote Code Execution       | HIGH       |
| ASLR enabled, no leak      | Crash / DoS                 | HIGH       |
| ASLR + Canary + PIE        | Exploitation much harder    | LOW–Medium |

---

## Vulnerability #2 — Unvalidated External Input (argv)

```cpp
int main(int argc, char* argv[]) {
    if (argc > 1) {
        process_user_data(argv[1]); // argv[1] size not validated
    }
}
```

`argv[1]` is fully attacker-controlled. No length check is performed before
passing it to the vulnerable function. This expands the attack surface to:

- **Fuzzing entry point** — trivially discoverable via automated tools
- **SUID escalation vector** — if binary runs with elevated privileges
- **Environment variable poisoning** — in some execution contexts

---

## Hardening Recommendations

### Fix 1 — Replace `strcpy` with bounds-safe alternative

```cpp
// Option A: strncpy (minimum fix — not ideal)
strncpy(buffer, input_data, sizeof(buffer) - 1);
buffer[sizeof(buffer) - 1] = '\0';

// Option B: strlcpy (preferred in C)
strlcpy(buffer, input_data, sizeof(buffer));

// Option C: std::string (recommended for C++)
std::string safe_buffer(input_data);
if (safe_buffer.size() > 127) {
    throw std::invalid_argument("Input too large");
}
```

### Fix 2 — Modern C++ rewrite (recommended)

```cpp
#include <string>
#include <stdexcept>

void process_user_data(const std::string& input) {
    if (input.size() > 127) {
        throw std::invalid_argument("Input exceeds maximum size");
    }
    std::cout << "Data processed: " << input << std::endl;
}
```

### Fix 3 — Compiler hardening flags

```bash
g++ -fstack-protector-all     # Stack canary on all functions
    -z noexecstack             # Non-executable stack (NX bit)
    -fPIE -pie                 # Position Independent Executable (ASLR support)
    -D_FORTIFY_SOURCE=2        # Runtime bounds checking on string ops
    -O2                        # Required for FORTIFY_SOURCE
    -Wall -Wformat-security    # Compile-time warnings
    -o program program.cpp
```

### Fix 4 — Runtime detection during development

```bash
# AddressSanitizer — detects overflow at runtime
g++ -fsanitize=address,undefined -g -o program_asan program.cpp
./program_asan "$(python3 -c "print('A'*200)")"
# Output: ERROR: AddressSanitizer: stack-buffer-overflow

# Valgrind — memory error detection
valgrind --tool=memcheck ./program "$(python3 -c "print('A'*200)")"
```

---

## Dangerous Functions Reference

The following C functions are inherently unsafe and should be avoided:

| Dangerous Function | Reason                        | Safe Replacement     |
|--------------------|-------------------------------|----------------------|
| `strcpy()`         | No bounds checking            | `strncpy`, `strlcpy`, `std::string` |
| `strcat()`         | No bounds checking            | `strncat`, `std::string::append`    |
| `sprintf()`        | No bounds checking            | `snprintf()`         |
| `gets()`           | No bounds checking (removed in C11) | `fgets()`      |
| `scanf("%s")`      | No bounds checking            | `scanf("%127s")`     |

---

## Summary

```
Vulnerability:  Stack-Based Buffer Overflow
CWE:            CWE-121
CVSSv3:         9.8 (CRITICAL)
Root Cause:     strcpy() + unbounded argv[1] input
Max Impact:     Remote Code Execution / Privilege Escalation
Fix:            Use std::string + input validation
                + compiler mitigations (Canary, NX, PIE, ASLR)
Status:         REMEDIATED in secure.cpp
```

---

*This report is produced for academic, educational, and defensive security research purposes only.*
*Unauthorized exploitation of vulnerabilities in production systems is illegal and unethical.*
