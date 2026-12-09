#include <openssl/rsa.h>
#include <openssl/sha.h>

int main() {
    RSA *rsa = RSA_generate_key(2048, RSA_F4, NULL, NULL);
    SHA1_Init(NULL);
    return 0;
}
