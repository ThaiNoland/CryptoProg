#include <iostream>
#include <string>
#include <cryptopp/sha.h>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>

using namespace CryptoPP;

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Использование: " << argv[0] << " <путь_к_файлу>" << std::endl;
        return 1;
    }

    std::string filename = argv[1];
    std::string digest;

    try {
        SHA256 hash;
        FileSource(filename.c_str(), true, 
            new HashFilter(hash, 
                new HexEncoder(
                    new StringSink(digest), false
                )
            )
        );
        std::cout << "SHA-256: " << digest << std::endl;
    } catch (const Exception& e) {
        std::cerr << "Ошибка Crypto++: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}

