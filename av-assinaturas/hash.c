#include "scanner.h"
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

void bytes_para_hex(const unsigned char* bytes, size_t tamanho, char* saida){
    size_t i;
    for (i = 0; i < tamanho; i++) {
        sprintf(saida + i * 2, "%02x", bytes[i]);
    }
    saida[tamanho * 2] = '\0';
}

BOOL hash_sha256(const BYTE* dados, DWORD tamanho, char saida_hex[65]){
    BCRYPT_ALG_HANDLE  algoritmo  = NULL;
    BCRYPT_HASH_HANDLE contexto   = NULL;
    NTSTATUS           estado;
    BYTE               bytes_hash[TAM_SHA256];
    BOOL               resultado = FALSE;

    estado = BCryptOpenAlgorithmProvider(&algoritmo, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(estado)) {
        fprintf(stderr, "[ERRO] BCryptOpenAlgorithmProvider falhou: 0x%08lX\n", estado);
        goto limpeza;
    }

    estado = BCryptCreateHash(algoritmo, &contexto, NULL, 0, NULL, 0, 0);
    if (!BCRYPT_SUCCESS(estado)) {
        fprintf(stderr, "[ERRO] BCryptCreateHash falhou: 0x%08lX\n", estado);
        goto limpeza;
    }

    estado = BCryptHashData(contexto, (PUCHAR)dados, tamanho, 0);
    if (!BCRYPT_SUCCESS(estado)) {
        fprintf(stderr, "[ERRO] BCryptHashData falhou: 0x%08lX\n", estado);
        goto limpeza;
    }

    estado = BCryptFinishHash(contexto, bytes_hash, TAM_SHA256, 0);
    if (!BCRYPT_SUCCESS(estado)) {
        fprintf(stderr, "[ERRO] BCryptFinishHash falhou: 0x%08lX\n", estado);
        goto limpeza;
    }

    bytes_para_hex(bytes_hash, TAM_SHA256, saida_hex);
    resultado = TRUE;

limpeza:
    if (contexto)  BCryptDestroyHash(contexto);
    if (algoritmo) BCryptCloseAlgorithmProvider(algoritmo, 0);

    return resultado;
}