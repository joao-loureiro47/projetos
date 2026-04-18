#ifndef SCANNER_H
#define SCANNER_H


#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define TAM_MAX_NOME_SIG    64
#define TAM_MAX_BYTES_SIG   32
#define MAX_ASSINATURAS     1024
#define TAM_SHA256          32
#define TAM_MD5             16

typedef struct {
    char          nome[TAM_MAX_NOME_SIG];
    unsigned char assinatura[TAM_MAX_BYTES_SIG];
    size_t        tamanho_sig;
    long          deslocamento;
} AssinaturaVirus;

typedef struct {
    BOOL  detectado;
    char  nome_ameaca[TAM_MAX_NOME_SIG];
    long  deslocamento_match;
    char  hash_arquivo[65];
} ResultadoScan;

typedef struct {
    AssinaturaVirus entradas[MAX_ASSINATURAS];
    size_t          quantidade;
} BancoAssinaturas;

BOOL db_carregar(BancoAssinaturas* bd, const char* caminho);
BOOL db_salvar(const BancoAssinaturas* bd, const char* caminho);
void db_adicionar_assinatura(BancoAssinaturas* bd, const char* nome, const unsigned char* assinatura, size_t tamanho, long deslocamento);

BOOL hash_sha256(const BYTE* dados, DWORD tamanho, char saida_hex[65]);

long bmh_buscar(const BYTE* texto, size_t tamanho_texto, const BYTE* padrao, size_t tamanho_padrao);

ResultadoScan scan_arquivo(const char* caminho, const BancoAssinaturas* bd);

void bytes_para_hex(const unsigned char* bytes, size_t tamanho, char* saida);

#endif