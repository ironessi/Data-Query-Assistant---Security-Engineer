import unittest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security.crypto.aes_utils import AESCrypto
from security.crypto.key_manager import KeyManager


class TestAESCrypto(unittest.TestCase):

    def setUp(self):
        self.test_key = AESCrypto.generate_key()
        self.test_plaintext = "\u8fd9\u662f\u4e00\u6761\u6d4b\u8bd5\u6570\u636e\uff0c\u5305\u542b\u4e2d\u6587\u548c\u7279\u6b8a\u5b57\u7b26\uff01@#$%"

    def test_generate_key(self):
        key = AESCrypto.generate_key()
        self.assertIsInstance(key, str)
        self.assertTrue(len(key) > 0)

    def test_generate_iv(self):
        iv = AESCrypto.generate_iv()
        self.assertIsInstance(iv, str)
        self.assertTrue(len(iv) > 0)

    def test_encrypt_decrypt_gcm(self):
        result = AESCrypto.encrypt_gcm(self.test_plaintext, self.test_key)
        self.assertIn('ciphertext', result)
        self.assertIn('iv', result)
        self.assertIn('tag', result)
        self.assertEqual(result['mode'], 'gcm')

        decrypted = AESCrypto.decrypt_gcm(
            result['ciphertext'],
            self.test_key,
            result['iv'],
            result['tag']
        )
        self.assertEqual(decrypted, self.test_plaintext)

    def test_encrypt_decrypt_gcm_with_custom_iv(self):
        custom_iv = AESCrypto.generate_iv()
        result = AESCrypto.encrypt_gcm(self.test_plaintext, self.test_key, custom_iv)
        decrypted = AESCrypto.decrypt_gcm(
            result['ciphertext'],
            self.test_key,
            result['iv'],
            result['tag']
        )
        self.assertEqual(decrypted, self.test_plaintext)

    def test_encrypt_decrypt_cbc(self):
        result = AESCrypto.encrypt_cbc(self.test_plaintext, self.test_key)
        self.assertIn('ciphertext', result)
        self.assertIn('iv', result)
        self.assertEqual(result['mode'], 'cbc')

        decrypted = AESCrypto.decrypt_cbc(
            result['ciphertext'],
            self.test_key,
            result['iv']
        )
        self.assertEqual(decrypted, self.test_plaintext)

    def test_encrypt_decrypt_cbc_with_custom_iv(self):
        custom_iv = AESCrypto.generate_iv()
        result = AESCrypto.encrypt_cbc(self.test_plaintext, self.test_key, custom_iv)
        decrypted = AESCrypto.decrypt_cbc(
            result['ciphertext'],
            self.test_key,
            result['iv']
        )
        self.assertEqual(decrypted, self.test_plaintext)

    def test_unified_encrypt_decrypt_interface(self):
        result_gcm = AESCrypto.encrypt(self.test_plaintext, self.test_key, 'gcm')
        decrypted_gcm = AESCrypto.decrypt(
            result_gcm['ciphertext'],
            self.test_key,
            result_gcm['iv'],
            'gcm',
            result_gcm['tag']
        )
        self.assertEqual(decrypted_gcm, self.test_plaintext)

        result_cbc = AESCrypto.encrypt(self.test_plaintext, self.test_key, 'cbc')
        decrypted_cbc = AESCrypto.decrypt(
            result_cbc['ciphertext'],
            self.test_key,
            result_cbc['iv'],
            'cbc'
        )
        self.assertEqual(decrypted_cbc, self.test_plaintext)

    def test_encrypt_decrypt_dict(self):
        test_data = {
            "name": "\u5f20\u4e09",
            "age": 30,
            "phone": "13800138000",
            "email": "zhangsan@example.com"
        }

        result = AESCrypto.encrypt_dict(test_data, self.test_key, 'gcm')
        decrypted = AESCrypto.decrypt_dict(
            result['ciphertext'],
            self.test_key,
            result['iv'],
            'gcm',
            result['tag']
        )
        self.assertEqual(decrypted, test_data)

    def test_tamper_detection_gcm(self):
        result = AESCrypto.encrypt_gcm(self.test_plaintext, self.test_key)

        tampered_ciphertext = result['ciphertext'][:-4] + 'XXXX'
        with self.assertRaises(ValueError):
            AESCrypto.decrypt_gcm(
                tampered_ciphertext,
                self.test_key,
                result['iv'],
                result['tag']
            )

    def test_wrong_key_decryption(self):
        result = AESCrypto.encrypt_gcm(self.test_plaintext, self.test_key)
        wrong_key = AESCrypto.generate_key()

        with self.assertRaises(ValueError):
            AESCrypto.decrypt_gcm(
                result['ciphertext'],
                wrong_key,
                result['iv'],
                result['tag']
            )

    def test_invalid_key_length(self):
        import base64
        short_key = base64.b64encode(b'short').decode('utf-8')

        with self.assertRaises(ValueError):
            AESCrypto.encrypt_gcm(self.test_plaintext, short_key)

    def test_empty_plaintext(self):
        with self.assertRaises(ValueError):
            AESCrypto.encrypt_gcm("", self.test_key)

    def test_empty_key(self):
        with self.assertRaises(ValueError):
            AESCrypto.encrypt_gcm(self.test_plaintext, "")


class TestKeyManager(unittest.TestCase):

    def test_derive_key(self):
        password = "TestPassword123"
        key, salt = KeyManager.derive_key(password)

        self.assertIsInstance(key, str)
        self.assertIsInstance(salt, str)
        self.assertTrue(len(key) > 0)
        self.assertTrue(len(salt) > 0)

    def test_derive_key_deterministic(self):
        password = "TestPassword123"
        key1, salt1 = KeyManager.derive_key(password)
        key2, _ = KeyManager.derive_key(password, salt1)

        self.assertEqual(key1, key2)

    def test_derive_key_different_salts(self):
        password = "TestPassword123"
        key1, salt1 = KeyManager.derive_key(password)
        key2, salt2 = KeyManager.derive_key(password)

        self.assertNotEqual(salt1, salt2)

    def test_generate_master_key(self):
        master_key = KeyManager.generate_master_key()
        self.assertIsInstance(master_key, str)
        self.assertTrue(len(master_key) > 0)

    def test_create_and_load_key_store(self):
        user_password = "MySecurePassword123"
        key_store = KeyManager.create_key_store(user_password, "test_key")

        self.assertIn('version', key_store)
        self.assertIn('created_at', key_store)
        self.assertIn('encrypted_master_key', key_store)

        loaded_key = KeyManager.load_key_store(key_store, user_password)
        self.assertIsInstance(loaded_key, str)
        self.assertTrue(len(loaded_key) > 0)

    def test_wrong_password_key_store(self):
        user_password = "MySecurePassword123"
        wrong_password = "WrongPassword123"
        key_store = KeyManager.create_key_store(user_password, "test_key")

        with self.assertRaises(ValueError):
            KeyManager.load_key_store(key_store, wrong_password)

    def test_generate_session_key(self):
        session_key, session_id = KeyManager.generate_session_key()
        self.assertIsInstance(session_key, str)
        self.assertIsInstance(session_id, str)
        self.assertTrue(len(session_key) > 0)
        self.assertTrue(len(session_id) > 0)

    def test_is_strong_password(self):
        weak_pass = "12345678"
        strong_pass = "MySecurePass123"

        is_weak, msg = KeyManager.is_strong_password(weak_pass)
        self.assertFalse(is_weak)

        is_strong, msg = KeyManager.is_strong_password(strong_pass)
        self.assertTrue(is_strong)


class TestSM4Crypto(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        try:
            from security.crypto.sm4_utils import SM4Crypto
            cls.SM4Crypto = SM4Crypto
            cls.sm4_available = True
        except ImportError:
            cls.sm4_available = False

    def test_generate_key(self):
        if not self.sm4_available:
            self.skipTest("gmssl not available")
        key = self.SM4Crypto.generate_key()
        self.assertIsInstance(key, str)
        self.assertTrue(len(key) > 0)

    def test_encrypt_decrypt_cbc(self):
        if not self.sm4_available:
            self.skipTest("gmssl not available")
        plaintext = "SM4\u6d4b\u8bd5\u6570\u636e"
        key = self.SM4Crypto.generate_key()
        result = self.SM4Crypto.encrypt_cbc(plaintext, key)
        decrypted = self.SM4Crypto.decrypt_cbc(
            result['ciphertext'], key, result['iv']
        )
        self.assertEqual(decrypted, plaintext)

    def test_encrypt_decrypt_ecb(self):
        if not self.sm4_available:
            self.skipTest("gmssl not available")
        plaintext = "ECB test data"
        key = self.SM4Crypto.generate_key()
        result = self.SM4Crypto.encrypt_ecb(plaintext, key)
        decrypted = self.SM4Crypto.decrypt_ecb(
            result['ciphertext'], key
        )
        self.assertEqual(decrypted, plaintext)

    def test_double_encryption(self):
        if not self.sm4_available:
            self.skipTest("gmssl not available")
        plaintext = "\u53cc\u91cd\u52a0\u5bc6\u6d4b\u8bd5"
        aes_key = AESCrypto.generate_key()
        sm4_key = self.SM4Crypto.generate_key()

        aes_result = AESCrypto.encrypt_gcm(plaintext, aes_key)
        sm4_result = self.SM4Crypto.encrypt_cbc(
            aes_result['ciphertext'], sm4_key
        )

        decrypted_sm4 = self.SM4Crypto.decrypt_cbc(
            sm4_result['ciphertext'], sm4_key, sm4_result['iv']
        )
        decrypted_aes = AESCrypto.decrypt_gcm(
            decrypted_sm4, aes_key, aes_result['iv'], aes_result['tag']
        )
        self.assertEqual(decrypted_aes, plaintext)


if __name__ == '__main__':
    unittest.main(verbosity=2)