# Makefile para o Scanner de Assinaturas
# Suporta MinGW (Windows) e pode ser adaptado para MSVC
#
# Uso:
#   make          → compila o scanner
#   make clean    → remove arquivos gerados
#   make test     → compila e testa com arquivo de teste EICAR

CC = x86_64-w64-mingw32-gcc
TARGET  = scanner.exe
FETCHER = fetch_signatures.exe

# Arquivos fonte do projeto
SOURCES        = main.c scanner.c bmh.c hash.c db.c
FETCHER_SOURCES = fetch_signatures.c db.c hash.c

CFLAGS  = -Wall -Wextra -g -O2
LIBS         = -lbcrypt
FETCHER_LIBS = -lbcrypt -lwinhttp

# Compila tudo (scanner + importador)
all: $(TARGET) $(FETCHER)

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES) $(LIBS)
	@echo "Compilado: $(TARGET)"

$(FETCHER): $(FETCHER_SOURCES)
	$(CC) $(CFLAGS) -o $(FETCHER) $(FETCHER_SOURCES) $(FETCHER_LIBS)
	@echo "Compilado: $(FETCHER)"

# Para compilar com MSVC:
#   scanner:          cl main.c scanner.c bmh.c hash.c db.c /O2 /link bcrypt.lib
#   fetch_signatures: cl fetch_signatures.c db.c hash.c /O2 /link bcrypt.lib winhttp.lib

clean:
	del /Q $(TARGET) $(FETCHER) signatures.sigdb 2>nul || true

# Descarrega assinaturas do MalwareBazaar (substitui AUTH_KEY pela tua chave)
fetch:
	@echo Usa: $(FETCHER) TUA_AUTH_KEY_AQUI signatures.sigdb

# Teste com EICAR
test: $(TARGET)
	@echo X5O!P%%@AP[4\PZX54(P^)7CC)7}$$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$$H+H* > eicar_test.txt
	$(TARGET) eicar_test.txt
	@del eicar_test.txt 2>nul

.PHONY: all clean fetch test
