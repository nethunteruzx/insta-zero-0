#include <iostream>
#include <string>
#include <stdexcept>
#include <algorithm>

// SECURE VERSION - Patched against CWE-121 Stack Buffer Overflow
// Hardening applied: input validation, std::string, exception handling

void process_user_data(const std::string& input) {
    const size_t MAX_INPUT_SIZE = 127;

    // Input length validation
    if (input.empty()) {
        throw std::invalid_argument("[ERROR] Input is empty.");
    }
    if (input.size() > MAX_INPUT_SIZE) {
        throw std::invalid_argument(
            "[ERROR] Input too large. Maximum allowed: " +
            std::to_string(MAX_INPUT_SIZE) + " bytes."
        );
    }

    // Safe: std::string manages memory automatically (heap-based, bounds-safe)
    std::string safe_buffer = input;

    std::cout << "[OK] Data processed safely: " << safe_buffer << std::endl;
}

int main(int argc, char* argv[]) {
    if (argc > 1) {
        try {
            process_user_data(std::string(argv[1]));
        } catch (const std::invalid_argument& e) {
            std::cerr << e.what() << std::endl;
            return 1;
        }
    } else {
        std::cout << "Usage: <program> <input_string>" << std::endl;
    }
    return 0;
}

/*
COMPILATION WITH FULL HARDENING:
---------------------------------
g++ -fstack-protector-all \
    -z noexecstack \
    -fPIE -pie \
    -D_FORTIFY_SOURCE=2 \
    -O2 \
    -Wall -Wformat-security \
    -o secure_program secure.cpp

TESTING WITH ASAN:
------------------
g++ -fsanitize=address,undefined -g -o secure_asan secure.cpp
./secure_asan "$(python3 -c "print('A'*200)")"
*/
