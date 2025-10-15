# Programa em Python que encripta um texto usando AES, salva o criptograma em um arquivo binário, lê o arquivo, e depois decripta o conteúdo e exibe o texto original no terminal. Esse exemplo usa a biblioteca cryptography para realizar a criptografia AES.

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from base64 import urlsafe_b64encode, urlsafe_b64decode
from os import urandom

# Função para gerar chave a partir de uma senha
def generate_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1,
        backend=default_backend()
    )
    key = kdf.derive(password.encode())
    return key

# Função para criptografar o texto
def encrypt_text(plaintext: str, key: bytes) -> bytes:
    iv = urandom(16)  # Gera um vetor de inicialização (IV) aleatório
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    # Padding para garantir que o texto tenha o tamanho certo
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext.encode()) + padder.finalize()

    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    return iv + ciphertext  # Prepend the IV for use in decryption

# Função para descriptografar o texto
def decrypt_text(ciphertext: bytes, key: bytes) -> str:
    iv = ciphertext[:16]  # Extrai o IV do início do criptograma
    actual_ciphertext = ciphertext[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()

    padded_plaintext = decryptor.update(actual_ciphertext) + decryptor.finalize()

    # Remove o padding
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

    return plaintext.decode()

# Solicita o texto do usuário e a senha
texto = input("Digite o texto a ser criptografado: ")
senha = input("Digite uma senha para a criptografia: ")

# Gera um sal aleatório
sal = urandom(16)

# Gera a chave de criptografia usando a senha e o sal
chave = generate_key(senha, sal)

# Criptografa o texto
criptograma = encrypt_text(texto, chave)

# Escreve o criptograma e o sal no arquivo binário
with open("criptograma.bin", "wb") as arquivo:
    arquivo.write(sal + criptograma)

# Lê o arquivo binário e recupera o criptograma e o sal
with open("criptograma.bin", "rb") as arquivo:
    dados = arquivo.read()
    sal_armazenado = dados[:16]
    criptograma_armazenado = dados[16:]

# Gera a chave de descriptografia usando a senha e o sal armazenado
chave_para_decriptar = generate_key(senha, sal_armazenado)

# Descriptografa o criptograma
texto_decriptado = decrypt_text(criptograma_armazenado, chave_para_decriptar)

# Exibe o texto original no terminal
print(f"Texto decriptado: {texto_decriptado}")