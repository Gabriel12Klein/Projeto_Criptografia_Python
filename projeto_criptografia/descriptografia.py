import json
import base64
import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

from chaves import carregar_chave


def descriptografar_arquivo(caminho_arquivo_enc, caminho_chave, caminho_saida):
    chave = carregar_chave(caminho_chave)

    with open(caminho_arquivo_enc, "r", encoding="utf-8") as f:
        pacote = json.load(f)

    iv = base64.b64decode(pacote["iv"])
    dados_criptografados = base64.b64decode(pacote["dados_criptografados"])

    cipher = Cipher(algorithms.AES(chave), modes.CBC(iv))
    decryptor = cipher.decryptor()
    dados_preenchidos = decryptor.update(dados_criptografados) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    dados_originais = unpadder.update(dados_preenchidos) + unpadder.finalize()

    hash_restaurado = hashlib.sha256(dados_originais).hexdigest()

    if hash_restaurado != pacote["hash"]:
        raise Exception("Falha na verificação de integridade (SHA-256).")

    with open(caminho_saida, "wb") as f:
        f.write(dados_originais)

    return dados_originais