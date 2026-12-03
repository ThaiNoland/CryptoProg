#include <iostream>
#include <string>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cryptopp/secblock.h>

using namespace CryptoPP;

void DeriveKeyAndIV(const std::string& password, SecByteBlock& key, SecByteBlock& iv) {
    const byte salt[] = "FixedSaltForLab4";
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;

    SecByteBlock derived(AES::DEFAULT_KEYLENGTH + AES::BLOCKSIZE);
    pbkdf.DeriveKey(derived, derived.size(), 0, 
                    reinterpret_cast<const byte*>(password.data()), password.size(), 
                    salt, sizeof(salt) - 1, 10000);

    key.Assign(derived.data(), AES::DEFAULT_KEYLENGTH);
    iv.Assign(derived.data() + AES::DEFAULT_KEYLENGTH, AES::BLOCKSIZE);
}

int main() {
    int mode;
    std::string inFile, outFile, password;

    std::cout << "Выберите режим работы:\n1 - Зашифровать\n2 - Расшифровать\n> ";
    std::cin >> mode;

    std::cout << "Введите путь к исходному файлу: ";
    std::cin >> inFile;

    std::cout << "Введите путь к результирующему файлу: ";
    std::cin >> outFile;

    std::cout << "Введите пароль: ";
    std::cin >> password;

    SecByteBlock key(AES::DEFAULT_KEYLENGTH);
    SecByteBlock iv(AES::BLOCKSIZE);
    DeriveKeyAndIV(password, key, iv);

    try {
        if (mode == 1) {
            CBC_Mode<AES>::Encryption encryptor;
            encryptor.SetKeyWithIV(key, key.size(), iv);

            FileSource(inFile.c_str(), true,
                new StreamTransformationFilter(encryptor,
                    new FileSink(outFile.c_str())
                )
            );
            std::cout << "Файл успешно зашифрован." << std::endl;
        } 
        else if (mode == 2) {
            CBC_Mode<AES>::Decryption decryptor;
            decryptor.SetKeyWithIV(key, key.size(), iv);

            FileSource(inFile.c_str(), true,
                new StreamTransformationFilter(decryptor,
                    new FileSink(outFile.c_str())
                )
            );
            std::cout << "Файл успешно расшифрован." << std::endl;
        } 
        else {
            std::cerr << "Неверный режим работы!" << std::endl;
            return 1;
        }
    } catch (const Exception& e) {
        std::cerr << "Ошибка Crypto++: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
