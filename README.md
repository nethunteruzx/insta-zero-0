# Stack Buffer Overflow — Security Research Lab

> ⚠️ **DISCLAIMER:** This repository is for **educational and defensive 
> security research ONLY**. Do not use against systems you don't own.

## Purpose
Demonstrates CWE-121 Stack Buffer Overflow — vulnerable vs secure C++ code.

## Files
| File | Description |
|------|-------------|
| `vulnerable.cpp` | Intentionally vulnerable (strcpy) |
| `secure.cpp` | Patched & hardened version |
| `AUDIT_REPORT.md` | Full technical audit report |
| `build_and_test.sh` | Build + ASAN test script |

## Quick Start
```bash
chmod +x build_and_test.sh
./build_and_test.sh
```

## Topics
`security` `buffer-overflow` `cwe-121` `exploit-research` `asan` `cpp`
