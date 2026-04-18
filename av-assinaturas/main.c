#include "scanner.h"

static void popular_banco(BancoAssinaturas* bd){
    unsigned char assinatura_eicar[] = {
        0x58, 0x35, 0x4F, 0x21, 0x50, 0x25, 0x40, 0x41,
        0x50, 0x5B, 0x34, 0x5C, 0x50, 0x5A, 0x58, 0x35
    };
    db_adicionar_assinatura(bd, "EICAR-Test-File", assinatura_eicar, sizeof(assinatura_eicar), -1L);

    unsigned char cabecalho_mz[] = {0x4D, 0x5A};
    db_adicionar_assinatura(bd, "Executable.PE.Windows", cabecalho_mz, sizeof(cabecalho_mz), 0L);

    unsigned char bytes_suspeitos[] = {
        0x65, 0x76, 0x69, 0x6C, 0x2E, 0x62, 0x6F, 0x74
    };
    db_adicionar_assinatura(bd, "Trojan.Downloader.GenericC2", bytes_suspeitos, sizeof(bytes_suspeitos), -1L);

    unsigned char rampa_nop[16];
    memset(rampa_nop, 0x90, sizeof(rampa_nop));
    db_adicionar_assinatura(bd, "Exploit.Shellcode.NOPSled", rampa_nop, sizeof(rampa_nop), -1L);
}

static void imprimir_resultado(const char* caminho_arquivo, const ResultadoScan* resultado){
    printf("\n");
    printf("====================================================\n");
    printf("RELATORIO DE SCAN\n");
    printf("====================================================\n");
    printf("Arquivo : %s\n", caminho_arquivo);
    printf("SHA-256 : %s\n", resultado->hash_arquivo[0] ? resultado->hash_arquivo : "(nao calculado)");
    printf("----------------------------------------------------\n");

    if (resultado->detectado) {
        printf("STATUS  : *** AMEACA DETECTADA ***\n");
        printf("Ameaca  : %s\n", resultado->nome_ameaca);
        printf("Offset  : 0x%08lX (%ld bytes)\n", resultado->deslocamento_match, resultado->deslocamento_match);
    } else {
        printf("STATUS  : Arquivo limpo\n");
    }

    printf("====================================================\n\n");
}

int main(int argc, char* argv[]){
    BancoAssinaturas bd;
    ResultadoScan  resultado;
    const char* caminho_banco  = "signatures.sigdb";
    const char* caminho_scan;

    printf("Scanner de Assinaturas v1.0\n");
    printf("===========================\n\n");

    if (argc < 2) {
        fprintf(stderr, "Uso: %s <arquivo> [banco.sigdb]\n", argv[0]);
        fprintf(stderr, "Exemplo: %s suspeito.exe\n", argv[0]);
        return 1;
    }

    caminho_scan = argv[1];

    if (argc >= 3) {
        caminho_banco = argv[2];
    }

    if (!db_carregar(&bd, caminho_banco)) {
        printf("[INFO] Banco nao encontrado, criando banco padrao...\n");

        memset(&bd, 0, sizeof(BancoAssinaturas));
        popular_banco(&bd);

        db_salvar(&bd, caminho_banco);
    }

    printf("\n[INFO] Total de assinaturas carregadas: %zu\n\n", bd.quantidade);

    resultado = scan_arquivo(caminho_scan, &bd);

    imprimir_resultado(caminho_scan, &resultado);

    return resultado.detectado ? 1 : 0;
}