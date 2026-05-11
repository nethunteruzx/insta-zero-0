#include <iostream>
#include <cstring>

// VULNERABLE CODE - For educational/research purposes only
// CWE-121: Stack-based Buffer Overflow

void process_user_data(char* input_data) {
    // Dangerous: Fixed size buffer on the stack
    char buffer[128]; 
    
    // VULNERABILITY: strcpy does not check bounds
    // It will keep copying until it finds a null terminator
    strcpy(buffer, input_data); 
    
    std::cout << "Data processed: " << buffer << std::endl;
}

int main(int argc, char* argv[]) {
    if (argc > 1) {
        process_user_data(argv[1]);
    } else {
        std::cout << "Usage: <program> <input_string>" << std::endl;
    }
    return 0;
}
