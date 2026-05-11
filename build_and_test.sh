#!/bin/bash
# Security Audit — Build & Test Script
# Tests both vulnerable and secure versions

echo "========================================"
echo "  Security Audit — Build & Test Script  "
echo "========================================"

# ── 1. Compile vulnerable version ──────────────────────────────────────────
echo ""
echo "[1/4] Compiling vulnerable version (no protections)..."
g++ -fno-stack-protector \
    -z execstack \
    -no-pie \
    -O0 \
    -o vulnerable vulnerable.cpp 2>&1

if [ $? -eq 0 ]; then
    echo "  [OK] vulnerable binary created"
else
    echo "  [FAIL] Compilation failed"
fi

# ── 2. Compile secure version ───────────────────────────────────────────────
echo ""
echo "[2/4] Compiling secure version (full hardening)..."
g++ -fstack-protector-all \
    -z noexecstack \
    -fPIE -pie \
    -D_FORTIFY_SOURCE=2 \
    -O2 \
    -Wall -Wformat-security \
    -o secure secure.cpp 2>&1

if [ $? -eq 0 ]; then
    echo "  [OK] secure binary created"
else
    echo "  [FAIL] Compilation failed"
fi

# ── 3. Compile ASAN version for testing ────────────────────────────────────
echo ""
echo "[3/4] Compiling with AddressSanitizer..."
g++ -fsanitize=address,undefined \
    -g \
    -o vulnerable_asan vulnerable.cpp 2>&1

if [ $? -eq 0 ]; then
    echo "  [OK] ASAN binary created"
else
    echo "  [FAIL] ASAN compilation failed"
fi

# ── 4. Run tests ───────────────────────────────────────────────────────────
echo ""
echo "[4/4] Running tests..."
echo ""

echo "  [TEST A] Normal input (16 bytes) on VULNERABLE binary:"
./vulnerable "Hello_Security!" 2>&1
echo ""

echo "  [TEST B] Normal input (16 bytes) on SECURE binary:"
./secure "Hello_Security!" 2>&1
echo ""

echo "  [TEST C] Oversized input (200 'A' bytes) on SECURE binary:"
./secure "$(python3 -c "print('A'*200)")" 2>&1
echo ""

echo "  [TEST D] Oversized input (200 'A' bytes) on ASAN binary:"
echo "  (Expect: AddressSanitizer: stack-buffer-overflow)"
./vulnerable_asan "$(python3 -c "print('A'*200)")" 2>&1 | head -20
echo ""

echo "========================================"
echo "  Build complete. Check binaries above. "
echo "========================================"
