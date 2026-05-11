# 数据查询助手

2026-4-7 准备工作差不多完成

---

## 安全模块 ✅ 全部完成

---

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

### 动态安全 - 数据脱敏

#### 敏感数据脱敏引擎
- **文件**: `security/masking/masker.py`
- **正则可识别**: 手机号、身份证、银行卡、邮箱、金额、姓名
- **三种脱敏模式**:
  - `mask_regex_scan()` - 全文正则扫描自动脱敏
  - `auto_mask_field()` - 按字段名智能匹配脱敏类型
  - `mask_query_result()` - 批量脱敏查询结果
- **示例**:
  ```python
  from security.masking import SensitiveDataMasker
  
  # 13812345678 → 138****5678
  SensitiveDataMasker.mask_value("13812345678", "phone")
  
  # "电话是13812345678" → "电话是138****5678"
  SensitiveDataMasker.mask_regex_scan("电话是13812345678")
  ```

---

### 查询安全 - 权限与阈值

#### 查询校验器（拔高项）
- **文件**: `security/validator.py`
- **三级权限**: Guest(10条上限) / User(50条上限) / Admin(无限制)
- **超阈值策略**:
  - Guest 超限 → 直接拒绝
  - User 超过50条 → 仅返回统计摘要（count/min/max/avg）
  - Admin → 无限制放行
- **示例**:
  ```python
  from security.validator import QueryValidator, QueryContext, Role
  
  context = QueryContext(role=Role.USER, result_count=60)
  result = QueryValidator.check_and_mask(context)
  # → action_taken = "summary_only"
  ```

---

## 合并后调用指南

### 前置准备
```bash
pip install pycryptodome gmssl
```

### 各分支对接方式

#### 1. 数据研发工程师 - 数据导入时加密落盘
```python
from security.crypto import AESCrypto

# 系统启动时生成一次主密钥（保存到环境变量 / 配置文件）
master_key = AESCrypto.generate_key()

# 导入数据时：先加密，再写入数据库
def import_csv_data(rows: list[dict]) -> None:
    for row in rows:
        encrypted_row = {}
        for field, value in row.items():
            # 敏感字段全部加密存储
            if isinstance(value, str):
                result = AESCrypto.encrypt_gcm(value, master_key)
                encrypted_row[field] = {
                    "ciphertext": result["ciphertext"],
                    "iv": result["iv"],
                    "tag": result["tag"],
                }
            else:
                encrypted_row[field] = value
        db.insert(encrypted_row)

# 查询时：解密后返回
def decrypt_row(row: dict) -> dict:
    for field, value in row.items():
        if isinstance(value, dict) and "ciphertext" in value:
            row[field] = AESCrypto.decrypt_gcm(
                value["ciphertext"], master_key,
                value["iv"], value["tag"]
            )
    return row
```

#### 2. AI 算法工程师 - Promp t输入前脱敏
```python
from security.masking import SensitiveDataMasker
from security.validator import QueryValidator, QueryContext, Role

# AI 查询链路：数据库 → 解密 → 脱敏 → AI
def ai_query(user_role: str, user_question: str):
    # 1. 查询数据库
    raw_rows = db.execute(ai_to_sql(user_question))

    # 2. 权限校验 + 50条阈值
    perm = QueryValidator.get_permission(Role(user_role))
    if perm.max_rows and len(raw_rows) > perm.max_rows:
        if user_role == "user":
            return {"summary": QueryValidator.generate_summary(raw_rows)}
        raise PermissionError("超过查询限制")

    # 3. 脱敏后送入 AI Prompt
    safe_rows = SensitiveDataMasker.mask_query_result(
        raw_rows, mode="fields"
    )
    ai_response = llm.chat(user_question, context=safe_rows)
    return ai_response
```

#### 3. 前端工程师 - API 中间层统一处理
```python
from security.masking import SensitiveDataMasker
from security.validator import QueryValidator, QueryContext, Role

# 在 Flask/FastAPI 路由中添加中间层
def api_query_handler(user_role: str, sql_result: list[dict]):
    context = QueryContext(
        role=Role(user_role),
        result_count=len(sql_result),
        result_data=sql_result,
    )

    # 阈值校验
    result = QueryValidator.check_and_mask(context)

    if result.action_taken == "summary_only":
        return {"type": "summary", "data": QueryValidator.generate_summary(sql_result)}

    # 根据角色决定是否脱敏
    if QueryValidator.need_mask(Role(user_role)):
        safe_data = SensitiveDataMasker.mask_query_result(sql_result, mode="fields")
    else:
        safe_data = sql_result

    return {"type": "detail", "data": safe_data, "count": len(safe_data)}
```

---

## 手动测试
```python
# 加密
from security.crypto import AESCrypto, SM4Crypto, KeyManager
key = AESCrypto.generate_key()
result = AESCrypto.encrypt_gcm("敏感数据", key)

# 脱敏
from security.masking import SensitiveDataMasker
SensitiveDataMasker.mask_phone("13812345678")  # → 138****5678

# 权限
from security.validator import QueryValidator, Role
QueryValidator.get_action_for_count(Role.USER, 51)  # → SUMMARY_ONLY
```

### 运行测试
```bash
D:\miniconda\envs\muenv\python.exe -m unittest tests.test_crypto -v
D:\miniconda\envs\muenv\python.exe -m unittest tests.test_security -v
```
