import re
import json
from typing import Any, Union, Optional, List, Dict

from .patterns import (
    PATTERN_MAP,
    MASK_FUNCTIONS,
    FIELD_NAME_MAP,
    TYPE_LABELS,
)


class SensitiveDataMasker:
    """
    敏感数据脱敏引擎

    功能：
    - 基于正则表达式自动识别手机号、身份证、银行卡等
    - 支持按字段名自动选择脱敏策略
    - 支持对象、列表递归脱敏
    """

    @staticmethod
    def mask_phone(value: str) -> str:
        """手机号脱敏: 138****1234"""
        return MASK_FUNCTIONS['phone'](re.match(r'(.+)', value))

    @staticmethod
    def mask_id_card(value: str) -> str:
        """身份证脱敏: 310101****1234"""
        return MASK_FUNCTIONS['id_card'](re.match(r'(.+)', value))

    @staticmethod
    def mask_bank_card(value: str) -> str:
        """银行卡脱敏: **** **** **** 1234"""
        return MASK_FUNCTIONS['bank_card'](re.match(r'(.+)', value))

    @staticmethod
    def mask_email(value: str) -> str:
        """邮箱脱敏: zh***@example.com"""
        return MASK_FUNCTIONS['email'](re.match(r'(.+)', value))

    @staticmethod
    def mask_amount(value: str) -> str:
        """金额脱敏: ¥***.**"""
        return MASK_FUNCTIONS['amount'](re.match(r'(.+)', value))

    @staticmethod
    def mask_name(value: str) -> str:
        """姓名脱敏: 张*"""
        name_pat = PATTERN_MAP['name']
        if re.match(name_pat, value):
            return value[0] + '*' * (len(value) - 1)
        return value

    @classmethod
    def mask_value(cls, value: str, data_type: Optional[str] = None) -> str:
        """
        按指定类型脱敏

        Args:
            value: 原始值
            data_type: 数据类型 (phone/id_card/bank_card/email/amount/name)

        Returns:
            str: 脱敏后的值
        """
        if data_type and data_type in MASK_FUNCTIONS:
            return MASK_FUNCTIONS[data_type](re.match(r'(.*)', str(value)))
        return value

    @classmethod
    def auto_mask_field(cls, field_name: str, value: Any) -> Any:
        """
        根据字段名自动识别并脱敏

        Args:
            field_name: 字段名
            value: 字段值

        Returns:
            Any: 脱敏后的值
        """
        field_lower = str(field_name).lower().strip().replace('_', '')

        for data_type, aliases in FIELD_NAME_MAP.items():
            for alias in aliases:
                normalized = alias.lower().strip().replace('_', '')
                if field_lower == normalized or field_lower.startswith(normalized):
                    if isinstance(value, str):
                        return cls.mask_value(value, data_type)
                    return value

        if isinstance(value, str):
            value_str = str(value)
            masked = cls.mask_regex_scan(value_str, silence=True)
            return masked
        return value

    @classmethod
    def mask_regex_scan(cls, text: str, silence: bool = False) -> str:
        """
        全文本正则扫描脱敏（自动识别所有敏感信息）

        Args:
            text: 原始文本
            silence: 是否静默（不输出日志）

        Returns:
            str: 脱敏后的文本
        """
        result = text
        for data_type, pattern in PATTERN_MAP.items():
            if data_type == 'name':
                continue
            pattern_str = pattern
            result = re.sub(pattern_str, MASK_FUNCTIONS[data_type], result)
        return result

    @classmethod
    def mask_object(cls, obj: Any, mask_all: bool = True) -> Any:
        """
        递归脱敏对象（支持 dict/list/str 三种类型）

        Args:
            obj: 待脱敏的对象
            mask_all: True=全字段自动识别, False=仅显式标记的字段

        Returns:
            Any: 脱敏后的对象
        """
        if isinstance(obj, dict):
            return {
                key: cls.mask_object(val, mask_all)
                for key, val in obj.items()
                if not (isinstance(key, str) and key.startswith('_'))
            }
        elif isinstance(obj, list):
            return [cls.mask_object(item, mask_all) for item in obj]
        elif isinstance(obj, str):
            return cls.mask_regex_scan(obj)
        else:
            return obj

    @classmethod
    def mask_object_by_fields(cls, obj: dict) -> dict:
        """
        按字段名路由脱敏

        Args:
            obj: 字典对象

        Returns:
            dict: 脱敏后的字典
        """
        result = {}
        for key, val in obj.items():
            if isinstance(val, str):
                result[key] = cls.auto_mask_field(key, val)
            elif isinstance(val, dict):
                result[key] = cls.mask_object_by_fields(val)
            elif isinstance(val, list):
                masked_list = []
                for item in val:
                    if isinstance(item, dict):
                        masked_list.append(cls.mask_object_by_fields(item))
                    elif isinstance(item, str):
                        masked_list.append(cls.auto_mask_field(key, item))
                    else:
                        masked_list.append(item)
                result[key] = masked_list
            else:
                result[key] = val
        return result

    @classmethod
    def mask_json(cls, json_str: str, mask_all: bool = True) -> str:
        """
        脱敏JSON字符串

        Args:
            json_str: JSON格式字符串
            mask_all: True=全字段, False=按字段名

        Returns:
            str: 脱敏后的JSON字符串
        """
        data = json.loads(json_str)
        if mask_all:
            masked = cls.mask_object(data, mask_all=True)
        else:
            masked = cls.mask_object_by_fields(data)
        return json.dumps(masked, ensure_ascii=False)

    @classmethod
    def mask_query_result(
        cls,
        rows: List[dict],
        data_types: Optional[Dict[str, str]] = None,
        mode: str = 'auto'
    ) -> List[dict]:
        """
        脱敏查询结果

        Args:
            rows: 查询结果列表
            data_types: 字段名到数据类型的映射，如 {'phone': 'phone', 'salary': 'amount'}
            mode: 'auto'(自动识别) / 'fields'(按字段名) / 'all'(全文本扫描)

        Returns:
            List[dict]: 脱敏后的结果列表
        """
        masked_rows = []
        for row in rows:
            masked_row = {}
            for key, val in row.items():
                if mode == 'fields':
                    masked_row[key] = cls.auto_mask_field(key, val)
                elif mode == 'all':
                    if isinstance(val, str):
                        masked_row[key] = cls.mask_regex_scan(val)
                    else:
                        masked_row[key] = val
                else:
                    if isinstance(val, str):
                        masked_row[key] = cls.auto_mask_field(key, val)
                    else:
                        masked_row[key] = val
            masked_rows.append(masked_row)
        return masked_rows

    @classmethod
    def detect_sensitive_fields(cls, data: dict) -> List[dict]:
        """
        检测数据中的敏感字段

        Args:
            data: 待检测的字典数据

        Returns:
            List[dict]: 敏感字段列表
        """
        results = []
        for key, val in data.items():
            if not isinstance(val, str):
                continue
            for data_type, pattern_str in PATTERN_MAP.items():
                if data_type == 'name':
                    continue
                match = re.search(pattern_str, val)
                if match:
                    results.append({
                        'field': key,
                        'type': data_type,
                        'label': TYPE_LABELS.get(data_type, data_type),
                        'matched': match.group(0),
                    })
        return results