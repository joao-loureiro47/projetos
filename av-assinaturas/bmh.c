
#include "scanner.h"

static void construir_tabela_saltos(const BYTE* padrao, size_t tamanho_padrao, size_t tabela_saltos[256]){
    size_t i;

    for (i = 0; i < 256; i++) {
        tabela_saltos[i] = tamanho_padrao;
    }

    for (i = 0; i < tamanho_padrao - 1; i++) {
        tabela_saltos[padrao[i]] = tamanho_padrao - 1 - i;
    }
}

long bmh_buscar(const BYTE* texto, size_t tamanho_texto, const BYTE* padrao, size_t tamanho_padrao){
    size_t tabela_saltos[256];
    size_t i;
    size_t j;

    if (tamanho_padrao == 0 || tamanho_padrao > tamanho_texto) {
        return -1L;
    }

    construir_tabela_saltos(padrao, tamanho_padrao, tabela_saltos);

    i = 0;
    while (i <= tamanho_texto - tamanho_padrao) {

        j = tamanho_padrao - 1;
        while (j < tamanho_padrao && padrao[j] == texto[i + j]) {
            if (j == 0) {
                return (long)i;
            }
            j--;
        }

        i += tabela_saltos[texto[i + tamanho_padrao - 1]];
    }

    return -1L;
}
