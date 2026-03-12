import os
import json
import base64
import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

from chaves import carregar_chave

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PASTA_ARQUIVOS = os.path.join(BASE_DIR, "arquivos")


def criptografar_arquivo(caminho_arquivo, caminho_chave):
    os.makedirs(PASTA_ARQUIVOS, exist_ok=True)

    chave = carregar_chave(caminho_chave)

    with open(caminho_arquivo, "rb") as f:
        dados = f.read()

    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    dados_preenchidos = padder.update(dados) + padder.finalize()

    cipher = Cipher(algorithms.AES(chave), modes.CBC(iv))
    encryptor = cipher.encryptor()
    dados_criptografados = encryptor.update(dados_preenchidos) + encryptor.finalize()

    hash_original = hashlib.sha256(dados).hexdigest()

    nome_original = os.path.basename(caminho_arquivo)
    nome_base, _ = os.path.splitext(nome_original)
    nome_saida = f"{nome_base}_criptografado.enc"

    caminho_saida = os.path.join(PASTA_ARQUIVOS, nome_saida)

    pacote = {
        "nome_original": nome_original,
        "iv": base64.b64encode(iv).decode("utf-8"),
        "hash": hash_original,
        "dados_criptografados": base64.b64encode(dados_criptografados).decode("utf-8")
    }

    with open(caminho_saida, "w", encoding="utf-8") as f:
        json.dump(pacote, f, indent=4, ensure_ascii=False)

    return caminho_saida