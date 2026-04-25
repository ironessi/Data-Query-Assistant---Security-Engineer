import base64
import json
import os
from typing import Optional

try:
    from gmssl import sm4
    GMSSL_AVAILABLE = True
except ImportError:
    GMSSL_AVAILABLE = False


class SM4Crypto:
    """
    SM4 国密加密工具类

    SM4是中国国家密码管理局发布的分组密码算法标准
    与AES类似，但具有自主知识产权，适合国内项目加分
    """

    KEY_SIZE = 16
    IV_SIZE = 16

    @classmethod
    def _check_gmssl(cls):
        """检查gmssl库是否可用"""
        if not GMSSL_AVAILABLE:
            raise ImportError(
                "SM4加密需要安装 gmssl 库，请运行: pip install gmssl"
            )

    @staticmethod
    def generate_key() -> str:
        """生成随机 SM4 密钥（Base64编码）"""
        if not GMSSL_AVAILABLE:
            raise ImportError("SM4加密需要安装 gmssl 库，请运行: pip install gmssl")
        key = os.urandom(16)
        return base64.b64encode(key).decode('utf-8')

    @classmethod
    def generate_iv(cls) -> str:
        """生成随机 IV（Base64编码）"""
        iv = b'\x00' * cls.IV_SIZE
        return base64.b64encode(iv).decode('utf-8')

    @classmethod
    def encrypt_ecb(cls, plaintext: str, key: str) -> dict:
        """
        SM4-ECB 加密（电子密码本模式，适合短数据）

        Args:
            plaintext: 待加密的明文
            key: Base64编码的密钥

        Returns:
            dict: {'ciphertext': Base64编码的密文, 'mode': 'ecb'}
        """
        cls._check_gmssl()

        if not plaintext or not key:
            raise ValueError("plaintext 和 key 不能为空")

        key_bytes = base64.b64decode(key)
        if len(key_bytes) != cls.KEY_SIZE:
            raise ValueError(f"SM4密钥长度必须是 {cls.KEY_SIZE} 字节")

        plaintext_bytes = plaintext.encode('utf-8')

        crypt_sm4 = sm4.CryptSM4()
        crypt_sm4.set_key(key_bytes, sm4.SM4_ENCRYPT)

        ciphertext = crypt_sm4.crypt_ecb(plaintext_bytes)

        return {
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'mode': 'ecb'
        }

    @classmethod
    def decrypt_ecb(cls, ciphertext: str, key: str) -> str:
        """
        SM4-ECB 解密

        Args:
            ciphertext: Base64编码的密文
            key: Base64编码的密钥

        Returns:
            str: 解密后的明文
        """
        cls._check_gmssl()

        key_bytes = base64.b64decode(key)
        ciphertext_bytes = base64.b64decode(ciphertext)

        crypt_sm4 = sm4.CryptSM4()
        crypt_sm4.set_key(key_bytes, sm4.SM4_DECRYPT)

        plaintext_bytes = crypt_sm4.crypt_ecb(ciphertext_bytes)

        return plaintext_bytes.decode('utf-8')

    @classmethod
    def encrypt_cbc(cls, plaintext: str, key: str, iv: Optional[str] = None) -> dict:
        """
        SM4-CBC 加密（密码分组链接模式，推荐使用）

        Args:
            plaintext: 待加密的明文
            key: Base64编码的密钥
            iv: Base64编码的IV（可选，不提供则使用全零IV）

        Returns:
            dict: {'ciphertext': Base64编码的密文, 'iv': Base64编码的IV, 'mode': 'cbc'}
        """
        cls._check_gmssl()

        if not plaintext or not key:
            raise ValueError("plaintext 和 key 不能为空")

        key_bytes = base64.b64decode(key)
        if len(key_bytes) != cls.KEY_SIZE:
            raise ValueError(f"SM4密钥长度必须是 {cls.KEY_SIZE} 字节")

        if iv:
            iv_bytes = base64.b64decode(iv)
        else:
            iv_bytes = b'\x00' * cls.IV_SIZE

        plaintext_bytes = plaintext.encode('utf-8')

        crypt_sm4 = sm4.CryptSM4()
        crypt_sm4.set_key(key_bytes, sm4.SM4_ENCRYPT)

        ciphertext = crypt_sm4.crypt_cbc(iv_bytes, plaintext_bytes)

        return {
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'iv': base64.b64encode(iv_bytes).decode('utf-8'),
            'mode': 'cbc'
        }

    @classmethod
    def decrypt_cbc(cls, ciphertext: str, key: str, iv: str) -> str:
        """
        SM4-CBC 解密

        Args:
            ciphertext: Base64编码的密文
            key: Base64编码的密钥
            iv: Base64编码的IV

        Returns:
            str: 解密后的明文
        """
        cls._check_gmssl()

        key_bytes = base64.b64decode(key)
        iv_bytes = base64.b64decode(iv)
        ciphertext_bytes = base64.b64decode(ciphertext)

        crypt_sm4 = sm4.CryptSM4()
        crypt_sm4.set_key(key_bytes, sm4.SM4_DECRYPT)

        plaintext_bytes = crypt_sm4.crypt_cbc(iv_bytes, ciphertext_bytes)

        return plaintext_bytes.decode('utf-8')

    @classmethod
    def encrypt(cls, plaintext: str, key: str, mode: str = 'cbc', iv: Optional[str] = None) -> dict:
        """
        统一加密接口

        Args:
            plaintext: 待加密的明文
            key: Base64编码的密钥
            mode: 加密模式，'ecb' 或 'cbc'（默认CBC）
            iv: Base64编码的IV（可选）

        Returns:
            dict: 包含加密结果的字典
        """
        if mode.lower() == 'ecb':
            return cls.encrypt_ecb(plaintext, key)
        elif mode.lower() == 'cbc':
            return cls.encrypt_cbc(plaintext, key, iv)
        else:
            raise ValueError("mode 必须是 'ecb' 或 'cbc'")

    @classmethod
    def decrypt(cls, ciphertext: str, key: str, iv: Optional[str] = None, mode: str = 'cbc') -> str:
        """
        统一解密接口

        Args:
            ciphertext: Base64编码的密文
            key: Base64编码的密钥
            iv: Base64编码的IV（CBC模式必须提供）
            mode: 解密模式

        Returns:
            str: 解密后的明文
        """
        if mode.lower() == 'ecb':
            return cls.decrypt_ecb(ciphertext, key)
        elif mode.lower() == 'cbc':
            if not iv:
                raise ValueError("CBC模式需要提供 iv 参数")
            return cls.decrypt_cbc(ciphertext, key, iv)
        else:
            raise ValueError("mode 必须是 'ecb' 或 'cbc'")

    @classmethod
    def encrypt_dict(cls, data: dict, key: str, mode: str = 'cbc') -> dict:
        """加密字典数据"""
        plaintext = json.dumps(data, ensure_ascii=False)
        return cls.encrypt(plaintext, key, mode)

    @classmethod
    def decrypt_dict(cls, ciphertext: str, key: str, iv: Optional[str] = None, mode: str = 'cbc') -> dict:
        """解密为字典数据"""
        plaintext = cls.decrypt(ciphertext, key, iv, mode)
        return json.loads(plaintext)
