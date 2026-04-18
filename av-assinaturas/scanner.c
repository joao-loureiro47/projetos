#include "scanner.h"



static BOOL abrir_e_mapear_arquivo(const char* caminho_arquivo, BYTE** saida_dados, DWORD* saida_tamanho, HANDLE* saida_hArquivo, HANDLE* saida_hMapa){
    HANDLE hArquivo, hMapa;
    DWORD  tamanho_arquivo;
    BYTE*  ponteiro_dados;

    hArquivo = CreateFileA(caminho_arquivo, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);




    if (hArquivo == INVALID_HANDLE_VALUE){
        fprintf(stderr, "[ERRO] CreateFile falhou para '%s': codigo %lu\n", caminho_arquivo, GetLastError());
        return FALSE;
    }
    

    tamanho_arquivo = GetFileSize(hArquivo, NULL);
    if (tamanho_arquivo == INVALID_FILE_SIZE || tamanho_arquivo == 0){
        fprintf(stderr, "Tamanho do Arquivo inválido ou tamanho do arquivo nulo: '%s'\n", caminho_arquivo);
        CloseHandle(hArquivo);
        return FALSE;
    }

    hMapa = CreateFileMappingA(hArquivo, NULL, PAGE_READONLY, 0, 0, NULL);
    if (hMapa == NULL){
        fprintf(stderr, "CreateFileMapping falhou: codigo %lu\n", GetLastError());
        CloseHandle(hArquivo);
        return FALSE;
    }

    ponteiro_dados = (BYTE*)MapViewOfFile(hMapa, FILE_MAP_READ, 0, 0, 0);
    if (ponteiro_dados == NULL){
        fprintf(stderr, "[ERRO] MapViewOfFile falhou: codigo %lu\n", GetLastError());
        CloseHandle(hMapa);
        CloseHandle(hArquivo);
        return FALSE;
    }

    *saida_dados  = ponteiro_dados;
    *saida_tamanho  = tamanho_arquivo;
    *saida_hArquivo = hArquivo;
    *saida_hMapa  = hMapa;

    return TRUE;
}

static const char* verificar_por_hash(const BYTE* dados, DWORD tamanho, const BancoAssinaturas* banco, char saida_hash[65]){
    size_t i;
    char assinatura_hex[65];

    if (!hash_sha256(dados, tamanho, saida_hash)){
        return NULL;
    }

    for (i = 0; i < banco->quantidade; i++){
        if (banco->entradas[i].deslocamento == -2L && banco->entradas[i].tamanho_sig == TAM_SHA256){
            bytes_para_hex(banco->entradas[i].assinatura, TAM_SHA256, assinatura_hex);

            if (memcmp(saida_hash, assinatura_hex, 64) == 0){
                return banco->entradas[i].nome;
            }
        }
    }

    return NULL;
}

ResultadoScan scan_arquivo(const char* caminho_arquivo, const BancoAssinaturas* banco){
    ResultadoScan resultado;
    HANDLE hArquivo = INVALID_HANDLE_VALUE;
    HANDLE hMapa  = NULL;
    BYTE* ponteiro_dados = NULL;
    DWORD tamanho_arquivo = 0;
    const char* correspondencia_hash;
    size_t i;
    long posicao_correspondencia;


    memset(&resultado, 0, sizeof(ResultadoScan));
    resultado.detectado     = FALSE;
    resultado.deslocamento_match = -1L;

    printf("[SCAN] Escaneando: %s\n", caminho_arquivo);


    if (!abrir_e_mapear_arquivo(caminho_arquivo, &ponteiro_dados, &tamanho_arquivo, &hArquivo, &hMapa)){
        fprintf(stderr, "[ERRO] Nao foi possivel mapear o arquivo\n");
        goto done;
    }

    printf("[SCAN] Arquivo mapeado: %lu bytes\n", tamanho_arquivo);

    correspondencia_hash = verificar_por_hash(ponteiro_dados, tamanho_arquivo, banco, resultado.hash_arquivo);


    if (correspondencia_hash != NULL){
        resultado.detectado = TRUE;
        strncpy(resultado.nome_ameaca, correspondencia_hash, TAM_MAX_NOME_SIG - 1);
        resultado.deslocamento_match = 0;

        printf("[ALERTA] Detectado por hash SHA-256: %s\n", resultado.nome_ameaca);
        goto done;
    }

    for (i = 0; i < banco->quantidade; i++){
        const AssinaturaVirus* assinatura = &banco->entradas[i];

        if (assinatura->deslocamento == -2L) continue;

        if (assinatura->tamanho_sig == 0 || assinatura->tamanho_sig > TAM_MAX_BYTES_SIG) continue;

        posicao_correspondencia = -1L;

        if (assinatura->deslocamento >= 0) {

            if ((size_t)assinatura->deslocamento + assinatura->tamanho_sig <= (size_t)tamanho_arquivo) {

                if (memcmp(ponteiro_dados + assinatura->deslocamento, assinatura->assinatura, assinatura->tamanho_sig) == 0)
                {
                    posicao_correspondencia = assinatura->deslocamento;
                }
            }

        } else {
            posicao_correspondencia = bmh_buscar(ponteiro_dados, (size_t)tamanho_arquivo, assinatura->assinatura, assinatura->tamanho_sig);
        }

        if (posicao_correspondencia >= 0) {
            resultado.detectado = TRUE;
            resultado.deslocamento_match = posicao_correspondencia;
            strncpy(resultado.nome_ameaca, assinatura->nome, TAM_MAX_NOME_SIG - 1);

            printf("[ALERTA] Detectado: %s @ offset 0x%08lX\n",
                   resultado.nome_ameaca, posicao_correspondencia);

            break;
        }
    }

    if (!resultado.detectado) {
        printf("[OK] Nenhuma ameaca detectada em: %s\n", caminho_arquivo);
        printf("[INFO] SHA-256: %s\n", resultado.hash_arquivo);
    }

done:
    if (ponteiro_dados)
        UnmapViewOfFile(ponteiro_dados);
    if (hMapa  && hMapa  != INVALID_HANDLE_VALUE)
        CloseHandle(hMapa);
    if (hArquivo && hArquivo != INVALID_HANDLE_VALUE)
        CloseHandle(hArquivo);

    return resultado;
}
