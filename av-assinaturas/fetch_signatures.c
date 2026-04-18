#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include "scanner.h"

#define CHAVE_API      "preencher_chave_api"
#define SERVIDOR_API    L"mb-api.abuse.ch"
#define CAMINHO_API     L"/api/v1/"

#define CORPO_API       "query=get_recent&selector=100"

#define TAMANHO_MAX_RESPOSTA (10 * 1024 * 1024)

static const char* extrair_string_json(const char* json, const char* chave, char* saida, size_t tam_saida) {
    const char* posicao;
    const char* inicio;
    const char* fim;
    size_t comprimento;
    char chave_pesquisa[128];

    snprintf(chave_pesquisa, sizeof(chave_pesquisa), "\"%s\": \"", chave);
    posicao = strstr(json, chave_pesquisa);
    if (!posicao) {
        snprintf(chave_pesquisa, sizeof(chave_pesquisa), "\"%s\":\"", chave);
        posicao = strstr(json, chave_pesquisa);
        if (!posicao) return NULL;
    }

    inicio = posicao + strlen(chave_pesquisa);
    fim = strchr(inicio, '"');
    if (!fim) return NULL;

    comprimento = (size_t)(fim - inicio);
    if (comprimento >= tam_saida) comprimento = tam_saida - 1;
    memcpy(saida, inicio, comprimento);
    saida[comprimento] = '\0';

    return fim + 1;
}

static void hex_para_bytes(const char* hex, unsigned char* saida, size_t tam_saida) {
    size_t i;
    for (i = 0; i < tam_saida && hex[i*2] && hex[i*2+1]; i++) {
        char par_hex[3] = { hex[i*2], hex[i*2+1], '\0' };
        saida[i] = (unsigned char)strtoul(par_hex, NULL, 16);
    }
}

static void processar_json_malwarebazaar(const char* json, BancoAssinaturas* banco) {
    const char* posicao = json;
    char sha256[65];
    char nome_assinatura[128];
    char nome_ficheiro[256];
    unsigned char bytes_hash[TAM_SHA256];
    int contador = 0;

    if (!strstr(json, "\"query_status\": \"ok\"") && !strstr(json, "\"query_status\":\"ok\"")) {
        fprintf(stderr, "[ERRO] API retornou status de erro ou não autorizado\n");
        return;
    }

    printf("[API] A processar resposta JSON...\n");

    while ((posicao = strstr(posicao, "\"sha256_hash\"")) != NULL) {
        if (banco->quantidade >= MAX_ASSINATURAS) break;

        posicao = extrair_string_json(posicao, "sha256_hash", sha256, sizeof(sha256));
        if (!posicao || strlen(sha256) != 64) continue;

        nome_assinatura[0] = '\0';
        extrair_string_json(posicao, "signature", nome_assinatura, sizeof(nome_assinatura));

        if (nome_assinatura[0] == '\0' || strcmp(nome_assinatura, "null") == 0) {
            nome_ficheiro[0] = '\0';
            extrair_string_json(posicao, "file_name", nome_ficheiro, sizeof(nome_ficheiro));
            
            if (nome_ficheiro[0] != '\0') {
                snprintf(nome_assinatura, sizeof(nome_assinatura), "Unknown.%s", nome_ficheiro);
            } else {
                snprintf(nome_assinatura, sizeof(nome_assinatura), "Unknown.%.8s", sha256);
            }
        }

        hex_para_bytes(sha256, bytes_hash, TAM_SHA256);
        db_adicionar_assinatura(banco, nome_assinatura, bytes_hash, TAM_SHA256, -2L);
        contador++;
    }
    printf("[API] Total importado: %d assinaturas\n", contador);
}

static size_t descarregar_da_api(const char* chave_auth, char* buffer_saida, size_t tam_buffer) {
    HINTERNET sessao = NULL, ligacao = NULL, pedido = NULL;
    DWORD bytes_lidos = 0, total_lido = 0;
    BOOL resultado;
    
    WCHAR cabecalhos[512];
    WCHAR chave_api_wide[128];
    char corpo[] = CORPO_API;

    MultiByteToWideChar(CP_UTF8, 0, chave_auth, -1, chave_api_wide, 128);

    swprintf(cabecalhos, 512, L"Content-Type: application/x-www-form-urlencoded\r\nAuth-Key: %s", chave_api_wide);

    sessao = WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
    if (!sessao) return 0;

    ligacao = WinHttpConnect(sessao, SERVIDOR_API, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!ligacao) goto limpeza;

    pedido = WinHttpOpenRequest(ligacao, L"POST", CAMINHO_API, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!pedido) goto limpeza;

    resultado = WinHttpSendRequest(pedido, cabecalhos, (DWORD)-1L, (LPVOID)corpo, (DWORD)strlen(corpo), (DWORD)strlen(corpo), 0);
    
    if (!resultado) {
        fprintf(stderr, "[DEBUG] Erro no SendRequest: %lu\n", GetLastError());
        goto limpeza;
    }

    resultado = WinHttpReceiveResponse(pedido, NULL);
    if (!resultado) goto limpeza;

    while (WinHttpReadData(pedido, buffer_saida + total_lido, (DWORD)(tam_buffer - total_lido - 1), &bytes_lidos) && bytes_lidos > 0) {
        total_lido += bytes_lidos;
        if (total_lido >= tam_buffer - 1) break;
    }
    buffer_saida[total_lido] = '\0';

    if (strstr(buffer_saida, "Unauthorized")) {
        printf("[DEBUG] Servidor respondeu: %s\n", buffer_saida);
    }

limpeza:
    if (pedido) WinHttpCloseHandle(pedido);
    if (ligacao) WinHttpCloseHandle(ligacao);
    if (sessao) WinHttpCloseHandle(sessao);
    return (size_t)total_lido;
}

int main(int argc, char* argv[]) {
    BancoAssinaturas banco;
    char* buffer_json;
    size_t bytes_recebidos;
    const char* caminho_saida = "signatures.sigdb";

    printf("MalwareBazaar Importer v1.1 (Fixed Auth)\n\n");

    buffer_json = (char*)malloc(TAMANHO_MAX_RESPOSTA);
    if (!buffer_json) return 1;

    memset(&banco, 0, sizeof(BancoAssinaturas));
    db_carregar(&banco, caminho_saida);

    bytes_recebidos = descarregar_da_api(CHAVE_API, buffer_json, TAMANHO_MAX_RESPOSTA);

    if (bytes_recebidos > 0) {
        processar_json_malwarebazaar(buffer_json, &banco);
        db_salvar(&banco, caminho_saida);
        printf("\nBanco atualizado: %zu assinaturas em %s\n", banco.quantidade, caminho_saida);
    } else {
        fprintf(stderr, "[ERRO] Falha na comunicação com a API.\n");
    }

    free(buffer_json);
    return 0;
}