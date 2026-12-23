import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import app


class PasswordStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test.db")
        with closing(sqlite3.connect(self.db_path)) as connection:
            connection.execute(
                "CREATE TABLE usuarios ("
                "username TEXT UNIQUE NOT NULL, password TEXT NOT NULL)"
            )
            connection.commit()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_new_password_is_hashed_and_login_verifies_it(self):
        app.criar_usuario("ana", "Senha-forte-123", self.db_path)

        with closing(sqlite3.connect(self.db_path)) as connection:
            stored = connection.execute(
                "SELECT password FROM usuarios WHERE username = ?", ("ana",)
            ).fetchone()[0]

        self.assertNotEqual(stored, "Senha-forte-123")
        self.assertTrue(stored.startswith("pbkdf2_sha256$"))
        self.assertEqual(
            app.fazer_login("ana", "Senha-forte-123", self.db_path),
            "Acesso Permitido!",
        )
        self.assertEqual(
            app.fazer_login("ana", "senha-incorreta", self.db_path),
            "Acesso Negado!",
        )

    def test_legacy_password_migration_is_secure_and_idempotent(self):
        with closing(sqlite3.connect(self.db_path)) as connection:
            connection.execute(
                "INSERT INTO usuarios (username, password) VALUES (?, ?)",
                ("bia", "senha-legada"),
            )
            connection.commit()

        self.assertEqual(app.migrar_senhas_legadas(self.db_path), 1)
        with closing(sqlite3.connect(self.db_path)) as connection:
            stored = connection.execute(
                "SELECT password FROM usuarios WHERE username = ?", ("bia",)
            ).fetchone()[0]

        self.assertNotEqual(stored, "senha-legada")
        self.assertTrue(stored.startswith("pbkdf2_sha256$"))
        self.assertEqual(
            app.fazer_login("bia", "senha-legada", self.db_path),
            "Acesso Permitido!",
        )
        self.assertEqual(app.migrar_senhas_legadas(self.db_path), 0)

    def test_login_input_cannot_change_query_logic(self):
        app.criar_usuario("ana", "Senha-forte-123", self.db_path)
        self.assertEqual(
            app.fazer_login("' OR 1=1 --", "x", self.db_path),
            "Acesso Negado!",
        )


if __name__ == "__main__":
    unittest.main()
