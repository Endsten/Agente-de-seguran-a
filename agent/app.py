import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing

DB_PATH = "banco_de_dados.db"
HASH_SCHEME = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 600_000
MIN_ACCEPTED_ITERATIONS = 100_000
MAX_ACCEPTED_ITERATIONS = 2_000_000
SALT_BYTES = 16
HASH_BYTES = 32
MAX_PASSWORD_BYTES = 1024


def _validar_senha(senha):
    if not isinstance(senha, str) or not senha:
        raise ValueError("A senha deve ser uma string não vazia.")
    senha_bytes = senha.encode("utf-8")
    if len(senha_bytes) > MAX_PASSWORD_BYTES:
        raise ValueError("A senha excede o tamanho máximo permitido.")
    return senha_bytes


def gerar_hash_senha(senha):
    """Gera hash PBKDF2-SHA256 com salt aleatório por senha."""
    senha_bytes = _validar_senha(senha)
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", senha_bytes, salt, PBKDF2_ITERATIONS, dklen=HASH_BYTES
    )
    return f"{HASH_SCHEME}${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def _decodificar_hash(valor):
    """Valida e decodifica o formato do hash armazenado."""
    if not isinstance(valor, str):
        return None
    partes = valor.split("$")
    if len(partes) != 4 or partes[0] != HASH_SCHEME:
        return None
    try:
        iteracoes = int(partes[1])
        salt = bytes.fromhex(partes[2])
        digest = bytes.fromhex(partes[3])
    except (TypeError, ValueError):
        return None
    if not MIN_ACCEPTED_ITERATIONS <= iteracoes <= MAX_ACCEPTED_ITERATIONS:
        return None
    if len(salt) != SALT_BYTES or len(digest) != HASH_BYTES:
        return None
    return iteracoes, salt, digest


def verificar_senha(senha, hash_armazenado):
    """Compara a senha informada com o hash sem comparação vulnerável a timing."""
    try:
        senha_bytes = _validar_senha(senha)
    except (TypeError, ValueError):
        return False

    dados_hash = _decodificar_hash(hash_armazenado)
    if dados_hash is None:
        return False
    iteracoes, salt, digest_esperado = dados_hash
    digest_calculado = hashlib.pbkdf2_hmac(
        "sha256", senha_bytes, salt, iteracoes, dklen=HASH_BYTES
    )
    return hmac.compare_digest(digest_calculado, digest_esperado)


def criar_usuario(usuario, senha, caminho_banco=DB_PATH):
    """Cria usuário armazenando somente o hash da senha."""
    if not isinstance(usuario, str) or not usuario:
        raise ValueError("O usuário deve ser uma string não vazia.")
    hash_senha = gerar_hash_senha(senha)
    with closing(sqlite3.connect(caminho_banco)) as conexao:
        try:
            conexao.execute(
                "INSERT INTO usuarios (username, password) VALUES (?, ?)",
                (usuario, hash_senha),
            )
            conexao.commit()
        except Exception:
            conexao.rollback()
            raise


def fazer_login(usuario, senha, caminho_banco=DB_PATH):
    """Autentica usando consulta parametrizada e validação do hash."""
    consulta = "SELECT password FROM usuarios WHERE username = ? LIMIT 1"
    with closing(sqlite3.connect(caminho_banco)) as conexao:
        linha = conexao.execute(consulta, (usuario,)).fetchone()

    if linha and verificar_senha(senha, linha[0]):
        return "Acesso Permitido!"
    return "Acesso Negado!"


def migrar_senhas_legadas(caminho_banco=DB_PATH):
    """Converte senhas em texto puro da coluna password para hashes.

    Execute uma vez, com backup do banco, antes de ativar a nova autenticação.
    A migração é transacional: qualquer erro desfaz todas as alterações.
    """
    migradas = 0
    with closing(sqlite3.connect(caminho_banco)) as conexao:
        try:
            linhas = conexao.execute(
                "SELECT rowid, password FROM usuarios"
            ).fetchall()
            for rowid, valor in linhas:
                if isinstance(valor, str) and valor.startswith(HASH_SCHEME + "$"):
                    if _decodificar_hash(valor) is None:
                        raise ValueError("Formato de hash existente inválido.")
                    continue
                hash_senha = gerar_hash_senha(valor)
                conexao.execute(
                    "UPDATE usuarios SET password = ? WHERE rowid = ?",
                    (hash_senha, rowid),
                )
                migradas += 1
            conexao.commit()
        except Exception:
            conexao.rollback()
            raise
    return migradas
