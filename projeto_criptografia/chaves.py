import os
import base64

# caminho da pasta do projeto
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

PASTA_CHAVE = os.path.join(BASE_DIR, "chave")
ARQUIVO_CHAVE_AES = os.path.join(PASTA_CHAVE, "Chave_AES.pem")


def gerar_chaves():
    os.makedirs(PASTA_CHAVE, exist_ok=True)

    chave = os.urandom(32)
    chave_base64 = base64.b64encode(chave).decode()

    with open(ARQUIVO_CHAVE_AES, "w") as f:
        f.write("-----BEGIN AES KEY-----\n")
        f.write(chave_base64 + "\n")
        f.write("-----END AES KEY-----\n")

def carregar_chave(caminho):
    with open(caminho, "r") as f:
        linhas = f.readlines()

    chave_base64 = linhas[1].strip()
    chave = base64.b64decode(chave_base64)

    if len(chave) != 32:
        raise ValueError("Chave AES inválida")

    return chave