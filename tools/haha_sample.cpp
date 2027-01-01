#include <chrono>
#include <cstdlib>
#include <iostream>
#include <random>
#include <string>
#include <thread>

int main() {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);

    std::mt19937 generator{std::random_device{}()};
    const std::string alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()[]{}<>/?\\|+-=_";
    std::uniform_int_distribution<size_t> pick(0, alphabet.size() - 1);

    std::cout << "haha" << std::endl;
    std::cout << "ASCII stream (Ctrl+C to close)" << std::endl;

    for (;;) {
        std::string line;
        line.reserve(72);
        for (size_t i = 0; i < 72; ++i)
            line.push_back(alphabet[pick(generator)]);
        std::cout << "haha | " << line << std::endl;
        std::this_thread::sleep_for(std::chrono::milliseconds(120));
    }
}
