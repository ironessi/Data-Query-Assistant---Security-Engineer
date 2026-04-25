import base64
import json
import os
from typing import Union, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Util import Padding
from Crypto.Random import get_random_bytes


class AESCrypto:
    """
    AES-128 加密工具类
    支持 GCM（推荐）和 CBC 两种模式
    """

    KEY_SIZE = 16
    IV_SIZE = 16
    TAG_SIZE = 16

    @staticmethod
    def generate_key() -> str:
        """生成随机 AES-128 密钥（Base64编码）"""
        key = get_random_bytes(AESCrypto.KEY_SIZE)
        return base64.b64encode(key).decode('utf-8')

    @staticmethod
    def generate_iv() -> str:
        """生成随机 IV（Base64编码）"""
        iv = get_random_bytes(AESCrypto.IV_SIZE)
        return base64.b64encode(iv).decode('utf-8')

    @classmethod
    def encrypt_gcm(cls, plaintext: str, key: str, iv: Optional[str] = None) -> dict:
        """
        AES-128-GCM 加密（推荐模式，自带完整性校验）

        Args:
            plaintext: 待加密的明文
            key: Base64编码的密钥
            iv: Base64编码的IV（可选，不提供则自动生成）

        Returns:
            dict: {
                'ciphertext': Base64编码的密文,
                'iv': Base64编码的IV,
                'mode': 'gcm'
            }

        Raises:
            ValueError: 参数无效时抛出
        """
        if not plaintext or not key:
            raise ValueError("plaintext 和 key 不能为空")

        key_bytes = base64.b64decode(key)
        if len(key_bytes) != cls.KEY_SIZE:
            raise ValueError(f"密钥长度必须是 {cls.KEY_SIZE} 字节")

        if iv:
            iv_bytes = base64.b64decode(iv)
        else:
            iv_bytes = get_random_bytes(cls.IV_SIZE)

        plaintext_bytes = plaintext.encode('utf-8')

        cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=iv_bytes)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext_bytes)

        result = {
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'iv': base64.b64encode(iv_bytes).decode('utf-8'),
            'tag': base64.b64encode(tag).decode('utf-8'),
            'mode': 'gcm'
        }

        return result

    @classmethod
    def decrypt_gcm(cls, ciphertext: str, key: str, iv: str, tag: str) -> str:
        """
        AES-128-GCM 解密（带完整性校验）

        Args:
            ciphertext: Base64编码的密文
            key: Base64编码的密钥
            iv: Base64编码的IV
            tag: Base64编码的认证标签

        Returns:
            str: 解密后的明文

        Raises:
            ValueError: 密钥长度错误或密文被篡改
        """
        key_bytes = base64.b64decode(key)
        iv_bytes = base64.b64decode(iv)
        tag_bytes = base64.b64decode(tag)
        ciphertext_bytes = base64.b64decode(ciphertext)

        if len(key_bytes) != cls.KEY_SIZE:
            raise ValueError(f"密钥长度必须是 {cls.KEY_SIZE} 字节")

        cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=iv_bytes)

        try:
            plaintext_bytes = cipher.decrypt_and_verify(ciphertext_bytes, tag_bytes)
        except ValueError:
            raise ValueError("解密失败：密文已被篡改或密钥错误")

        return plaintext_bytes.decode('utf-8')

    @classmethod
    def encrypt_cbc(cls, plaintext: str, key: str, iv: Optional[str] = None) -> dict:
        """
        AES-128-CBC 加密（需要自行保证完整性）

        Args:
            plaintext: 待加密的明文
            key: Base64编码的密钥
            iv: Base64编码的IV（可选，不提供则自动生成）

        Returns:
            dict: {
                'ciphertext': Base64编码的密文,
                'iv': Base64编码的IV,
                'mode': 'cbc'
            }
        """
        if not plaintext or not key:
            raise ValueError("plaintext 和 key 不能为空")

        key_bytes = base64.b64decode(key)
        if len(key_bytes) != cls.KEY_SIZE:
            raise ValueError(f"密钥长度必须是 {cls.KEY_SIZE} 字节")

        if iv:
            iv_bytes = base64.b64decode(iv)
        else:
            iv_bytes = get_random_bytes(cls.IV_SIZE)

        plaintext_bytes = plaintext.encode('utf-8')
        padded_data = Padding.pad(plaintext_bytes, AES.block_size, style='pkcs7')

        cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
        ciphertext = cipher.encrypt(padded_data)

        return {
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'iv': base64.b64encode(iv_bytes).decode('utf-8'),
            'mode': 'cbc'
        }

    @classmethod
    def decrypt_cbc(cls, ciphertext: str, key: str, iv: str) -> str:
        """
        AES-128-CBC 解密

        Args:
            ciphertext: Base64编码的密文
            key: Base64编码的密钥
            iv: Base64编码的IV

        Returns:
            str: 解密后的明文
        """
        key_bytes = base64.b64decode(key)
        iv_bytes = base64.b64decode(iv)
        ciphertext_bytes = base64.b64decode(ciphertext)

        if len(key_bytes) != cls.KEY_SIZE:
            raise ValueError(f"密钥长度必须是 {cls.KEY_SIZE} 字节")

        cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
        padded_plaintext = cipher.decrypt(ciphertext_bytes)
        plaintext_bytes = Padding.unpad(padded_plaintext, AES.block_size, style='pkcs7')

        return plaintext_bytes.decode('utf-8')

    @classmethod
    def encrypt(cls, plaintext: str, key: str, mode: str = 'gcm', iv: Optional[str] = None) -> dict:
        """
        统一加密接口

        Args:
            plaintext: 待加密的明文
            key: Base64编码的密钥
            mode: 加密模式，'gcm' 或 'cbc'（默认GCM）
            iv: Base64编码的IV（可选）

        Returns:
            dict: 包含 ciphertext, iv, mode 的字典
        """
        if mode.lower() == 'gcm':
            return cls.encrypt_gcm(plaintext, key, iv)
        elif mode.lower() == 'cbc':
            return cls.encrypt_cbc(plaintext, key, iv)
        else:
            raise ValueError("mode 必须是 'gcm' 或 'cbc'")

    @classmethod
    def decrypt(cls, ciphertext: str, key: str, iv: str, mode: str = 'gcm', tag: Optional[str] = None) -> str:
        """
        统一解密接口

        Args:
            ciphertext: Base64编码的密文
            key: Base64编码的密钥
            iv: Base64编码的IV
            mode: 解密模式，'gcm' 或 'cbc'（默认GCM）
            tag: GCM模式需要的认证标签

        Returns:
            str: 解密后的明文
        """
        if mode.lower() == 'gcm':
            if not tag:
                raise ValueError("GCM模式需要提供 tag 参数")
            return cls.decrypt_gcm(ciphertext, key, iv, tag)
        elif mode.lower() == 'cbc':
            return cls.decrypt_cbc(ciphertext, key, iv)
        else:
            raise ValueError("mode 必须是 'gcm' 或 'cbc'")

    @classmethod
    def encrypt_dict(cls, data: dict, key: str, mode: str = 'gcm') -> dict:
        """
        加密字典数据（自动JSON序列化）

        Args:
            data: 待加密的字典
            key: Base64编码的密钥
            mode: 加密模式

        Returns:
            dict: 包含加密结果的字典
        """
        plaintext = json.dumps(data, ensure_ascii=False)
        result = cls.encrypt(plaintext, key, mode)
        return result

    @classmethod
    def decrypt_dict(cls, ciphertext: str, key: str, iv: str, mode: str = 'gcm', tag: Optional[str] = None) -> dict:
        """
        解密为字典数据

        Args:
            ciphertext: Base64编码的密文
            key: Base64编码的密钥
            iv: Base64编码的IV
            mode: 解密模式
            tag: GCM模式需要的认证标签

        Returns:
            dict: 解密后的字典
        """
        plaintext = cls.decrypt(ciphertext, key, iv, mode, tag)
        return json.loads(plaintext)
