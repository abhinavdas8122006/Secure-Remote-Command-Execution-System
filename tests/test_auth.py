import unittest

from secure_exec.auth import authenticate, client_password_hash, make_user_record


class AuthenticationTests(unittest.TestCase):
    def test_authentication_succeeds_with_correct_password(self) -> None:
        user_db = {"users": {"alice": make_user_record("secret123")}}
        self.assertTrue(authenticate(user_db, "alice", client_password_hash("secret123")))

    def test_authentication_fails_with_wrong_password(self) -> None:
        user_db = {"users": {"alice": make_user_record("secret123")}}
        self.assertFalse(authenticate(user_db, "alice", client_password_hash("wrongpass")))
        self.assertFalse(authenticate(user_db, "bob", client_password_hash("secret123")))


if __name__ == "__main__":
    unittest.main()

