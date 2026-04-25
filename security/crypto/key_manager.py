import base64
import hashlib
import os
import json
import secrets
from typing import Optional, Tuple
from datetime import datetime, timedelta

try:
    from Crypto.Random import get_random_bytes
    PBKDF2_AVAILABLE = True
except ImportError:
    PBKDF2_AVAILABLE = False

from .aes_utils import AESCrypto


class KeyManager:
    """
    密钥管理系统

    功能：
    - 密钥派生（从主密码生成加密密钥）
    - 密钥存储（加密保存到文件）
    - 密钥轮换支持
    """

    DEFAULT_SALT_SIZE = 32
    DEFAULT_ITERATIONS = 100000

    @classmethod
    def _check_pbkdf2(cls):
        if not PBKDF2_AVAILABLE:
            raise ImportError(
                "密钥派生需要 pycryptodome 库，请运行: pip install pycryptodome"
            )

    @classmethod
    def derive_key(cls, password: str, salt: Optional[str] = None, iterations: int = None) -> Tuple[str, str]:
        """
        从用户密码派生加密密钥（PBKDF2）

        Args:
            password: 用户主密码
            salt: Base64编码的盐值（可选，不提供则自动生成）
            iterations: PBKDF2迭代次数（默认100000）

        Returns:
            Tuple[str, str]: (派生的密钥Base64, 盐值Base64)
        """
        if iterations is None:
            iterations = cls.DEFAULT_ITERATIONS

        if salt:
            salt_bytes = base64.b64decode(salt)
        else:
            salt_bytes = get_random_bytes(cls.DEFAULT_SALT_SIZE)
            salt = base64.b64encode(salt_bytes).decode('utf-8')

        password_bytes = password.encode('utf-8')

        derived_key = hashlib.pbkdf2_hmac(
            'sha256',
            password_bytes,
            salt_bytes,
            iterations,
            dklen=16
        )

        key = base64.b64encode(derived_key).decode('utf-8')

        return key, salt

    @classmethod
    def generate_master_key(cls) -> str:
        """
        生成随机主密钥（用于加密存储的密钥）

        Returns:
            str: Base64编码的随机主密钥
        """
        return AESCrypto.generate_key()

    @classmethod
    def encrypt_key_for_storage(cls, key_to_store: str, master_key: str) -> dict:
        """
        加密要存储的密钥（双重加密）

        Args:
            key_to_store: 要存储的密钥（Base64）
            master_key: 主密钥（Base64）

        Returns:
            dict: 加密后的存储格式
        """
        salt = base64.b64encode(get_random_bytes(16)).decode('utf-8')
        derived_key, _ = cls.derive_key(master_key, salt)

        result = AESCrypto.encrypt_gcm(key_to_store, derived_key, salt[:16])

        return {
            'encrypted_key': result['ciphertext'],
            'iv': result['iv'],
            'tag': result['tag'],
            'salt': salt,
            'algorithm': 'AES-128-GCM',
            'kdf': 'PBKDF2-SHA256'
        }

    @classmethod
    def decrypt_key_from_storage(cls, stored_key: dict, master_key: str) -> str:
        """
        解密存储的密钥

        Args:
            stored_key: 加密存储的密钥字典
            master_key: 主密钥（Base64）

        Returns:
            str: 解密后的原始密钥
        """
        derived_key, _ = cls.derive_key(master_key, stored_key['salt'])

        return AESCrypto.decrypt_gcm(
            stored_key['encrypted_key'],
            derived_key,
            stored_key['iv'],
            stored_key['tag']
        )

    @classmethod
    def create_key_store(cls, user_password: str, key_label: str = "default") -> dict:
        """
        创建密钥存储（用于首次初始化）

        Args:
            user_password: 用户主密码
            key_label: 密钥标签

        Returns:
            dict: 完整的密钥存储结构
        """
        master_key = cls.generate_master_key()
        encrypted_master = cls.encrypt_key_for_storage(master_key, user_password)

        return {
            'version': 1,
            'created_at': datetime.now().isoformat(),
            'key_label': key_label,
            'encrypted_master_key': encrypted_master,
            'algorithm': 'AES-128-GCM'
        }

    @classmethod
    def load_key_store(cls, key_store: dict, user_password: str) -> str:
        """
        从密钥存储中获取主密钥

        Args:
            key_store: 密钥存储字典
            user_password: 用户主密码

        Returns:
            str: 主密钥

        Raises:
            ValueError: 密码错误或存储损坏
        """
        try:
            return cls.decrypt_key_from_storage(
                key_store['encrypted_master_key'],
                user_password
            )
        except Exception as e:
            raise ValueError(f"密钥解锁失败：密码错误或数据损坏 - {str(e)}")

    @classmethod
    def save_key_store_to_file(cls, key_store: dict, filepath: str):
        """
        保存密钥存储到文件

        Args:
            key_store: 密钥存储字典
            filepath: 文件路径
        """
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(key_store, f, indent=2, ensure_ascii=False)

    @classmethod
    def load_key_store_from_file(cls, filepath: str) -> dict:
        """
        从文件加载密钥存储

        Args:
            filepath: 文件路径

        Returns:
            dict: 密钥存储字典
        """
        with open(filepath, 'r', encoding='utf-8') as f:
            return json.load(f)

    @classmethod
    def generate_session_key(cls) -> Tuple[str, str]:
        """
        生成会话密钥对（用于短期数据加密）

        Returns:
            Tuple[str, str]: (会话密钥, 会话ID)
        """
        session_key = AESCrypto.generate_key()
        session_id = secrets.token_urlsafe(32)
        return session_key, session_id

    @classmethod
    def is_strong_password(cls, password: str) -> Tuple[bool, str]:
        """
        检查密码强度

        Args:
            password: 待检查的密码

        Returns:
            Tuple[bool, str]: (是否通过, 错误信息)
        """
        if len(password) < 8:
            return False, "密码长度至少8位"

        if not any(c.isupper() for c in password):
            return False, "密码必须包含大写字母"

        if not any(c.islower() for c in password):
            return False, "密码必须包含小写字母"

        if not any(c.isdigit() for c in password):
            return False, "密码必须包含数字"

        return True, ""
