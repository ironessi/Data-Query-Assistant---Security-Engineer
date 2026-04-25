# 数据查询助手

2026-4-7 准备工作差不多完成

### 静态安全 - 加密算法 

#### AES-128 加密工具类
- **文件**: `security/crypto/aes_utils.py`
- **支持模式**: GCM（推荐，带完整性校验）、CBC
- **功能**:
  - `generate_key()` - 生成随机密钥
  - `generate_iv()` - 生成随机IV
  - `encrypt_gcm()` / `decrypt_gcm()` - GCM模式加解密
  - `encrypt_cbc()` / `decrypt_cbc()` - CBC模式加解密
  - `encrypt_dict()` / `decrypt_dict()` - 字典数据加解密
- **特点**: GCM模式自带防篡改校验，密文被修改会抛出异常

#### SM4 国密加密工具类（加分项）
- **文件**: `security/crypto/sm4_utils.py`
- **支持模式**: ECB、CBC
- **功能**:
  - `generate_key()` - 生成随机密钥
  - `encrypt_ecb()` / `decrypt_ecb()` - ECB模式加解密
  - `encrypt_cbc()` / `decrypt_cbc()` - CBC模式加解密
- **特点**: 中国国家密码管理局标准，具有自主知识产权

#### 密钥管理系统
- **文件**: `security/crypto/key_manager.py`
- **功能**:
  - `derive_key()` - PBKDF2密钥派生（从用户密码生成加密密钥）
  - `generate_master_key()` - 生成主密钥
  - `create_key_store()` - 创建密钥存储（双重加密）
  - `load_key_store()` - 解锁密钥存储
  - `is_strong_password()` - 密码强度校验

---

## 测试验证

### 手动测试
```python
from security.crypto import AESCrypto, SM4Crypto, KeyManager

# AES-128-GCM 测试
key = AESCrypto.generate_key()
result = AESCrypto.encrypt_gcm("敏感数据", key)
decrypted = AESCrypto.decrypt_gcm(result['ciphertext'], key, result['iv'], result['tag'])

# SM4-CBC 国密测试
sm4_key = SM4Crypto.generate_key()
sm4_result = SM4Crypto.encrypt_cbc("敏感数据", sm4_key)
sm4_decrypted = SM4Crypto.decrypt_cbc(sm4_result['ciphertext'], sm4_key, sm4_result['iv'])

# 密钥派生测试
derived_key, salt = KeyManager.derive_key("MyPassword123")
```

可以直接调用
