#include "scanner.h"

#define DB_MAGIC   0x44474953U
#define DB_VERSION 0x00000001U

typedef struct {
    uint32_t magico;
    uint32_t versao;
    uint64_t quantidade;
} CabecalhoDB;

BOOL db_carregar(BancoAssinaturas* bd, const char* caminho){
    FILE*        arquivo;
    CabecalhoDB  cabecalho;
    size_t       i;
    size_t       quantidade_leitura;

    memset(bd, 0, sizeof(BancoAssinaturas));

    arquivo = fopen(caminho, "rb");
    if (!arquivo) {
        fprintf(stderr, "[ERRO] Nao foi possivel abrir o banco: %s\n", caminho);
        return FALSE;
    }

    if (fread(&cabecalho, sizeof(CabecalhoDB), 1, arquivo) != 1) {
        fprintf(stderr, "[ERRO] Arquivo de banco corrompido ou vazio\n");
        fclose(arquivo);
        return FALSE;
    }

    if (cabecalho.magico != DB_MAGIC) {
        fprintf(stderr, "[ERRO] Arquivo nao e um banco de assinaturas valido\n");
        fclose(arquivo);
        return FALSE;
    }

    if (cabecalho.versao != DB_VERSION) {
        fprintf(stderr, "[AVISO] Versao do banco (%u) diferente do esperado (%u)\n", cabecalho.versao, DB_VERSION);
    }

    quantidade_leitura = (size_t)cabecalho.quantidade;
    if (quantidade_leitura > MAX_ASSINATURAS) {
        fprintf(stderr, "[AVISO] Banco tem %zu entradas, carregando apenas %d\n", quantidade_leitura, MAX_ASSINATURAS);
        quantidade_leitura = MAX_ASSINATURAS;
    }

    for (i = 0; i < quantidade_leitura; i++) {
        if (fread(&bd->entradas[i], sizeof(AssinaturaVirus), 1, arquivo) != 1) {
            fprintf(stderr, "[AVISO] Leitura interrompida na entrada %zu\n", i);
            break;
        }
    }

    bd->quantidade = i;

    fclose(arquivo);

    printf("[DB] Carregadas %zu assinaturas de '%s'\n", bd->quantidade, caminho);
    return TRUE;
}

BOOL db_salvar(const BancoAssinaturas* bd, const char* caminho){
    FILE*       arquivo;
    CabecalhoDB cabecalho;

    arquivo = fopen(caminho, "wb");
    if (!arquivo) {
        fprintf(stderr, "[ERRO] Nao foi possivel criar o arquivo: %s\n", caminho);
        return FALSE;
    }

    cabecalho.magico      = DB_MAGIC;
    cabecalho.versao      = DB_VERSION;
    cabecalho.quantidade  = (uint64_t)bd->quantidade;

    fwrite(&cabecalho, sizeof(CabecalhoDB), 1, arquivo);
    fwrite(bd->entradas, sizeof(AssinaturaVirus), bd->quantidade, arquivo);

    fclose(arquivo);

    printf("[DB] Salvas %zu assinaturas em '%s'\n", bd->quantidade, caminho);
    return TRUE;
}

void db_adicionar_assinatura(BancoAssinaturas* bd, const char* nome, const unsigned char* assinatura, size_t tamanho, long posicao)
{
    AssinaturaVirus* entrada;

    if (bd->quantidade >= MAX_ASSINATURAS) {
        fprintf(stderr, "[ERRO] Banco cheio — aumente MAX_ASSINATURAS\n");
        return;
    }

    if (tamanho > TAM_MAX_BYTES_SIG) {
        fprintf(stderr, "[AVISO] Assinatura truncada de %zu para %d bytes\n",
                tamanho, TAM_MAX_BYTES_SIG);
        tamanho = TAM_MAX_BYTES_SIG;
    }

    entrada = &bd->entradas[bd->quantidade];

    strncpy(entrada->nome, nome, TAM_MAX_NOME_SIG - 1);
    entrada->nome[TAM_MAX_NOME_SIG - 1] = '\0';

    memcpy(entrada->assinatura, assinatura, tamanho);
    entrada->tamanho_sig = tamanho;
    entrada->deslocamento  = posicao;

    bd->quantidade++;

    printf("[DB] Adicionada: '%s' (%zu bytes @ offset %ld)\n", nome, tamanho, posicao);
}