"""
敏感字段正则模式配置

支持的数据类型：
    phone     - 手机号     138****1234
    id_card   - 身份证     310***@****1234
    bank_card - 银行卡     **** **** **** 1234
    email     - 邮箱      zh***@example.com
    amount    - 金额      ¥1,***.**
    name      - 姓名      张*
"""

PHONE_PATTERN = r'(?<!\d)(1[3-9]\d{9})(?!\d)'

ID_CARD_PATTERN = r'(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)'

BANK_CARD_PATTERN = r'(?<!\d)(\d{16,19})(?!\d)'

EMAIL_PATTERN = r'([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})'

AMOUNT_PATTERN = r'(¥\s*[\d,]+\.\d{2})'

NAME_PATTERN_FIELD = r'^[\u4e00-\u9fa5]{2,4}$'

FIELD_NAME_MAP = {
    'phone': ['phone', 'mobile', 'cellphone', 'tel', 'telephone', '手机', '手机号', '电话', '联系电话'],
    'id_card': ['id_card', 'idcard', 'identity', 'id_no', 'identity_card', '身份证', '身份证号'],
    'bank_card': ['bank_card', 'bankcard', 'card_no', 'bank_no', '银行卡', '卡号'],
    'email': ['email', 'mail', 'e_mail', '邮箱', '电子邮箱'],
    'amount': ['amount', 'salary', 'income', 'money', 'price', 'balance', '金额', '工资', '收入', '余额'],
    'name': ['name', '姓名', '客户名', '用户名'],
}

PATTERN_MAP = {
    'phone': PHONE_PATTERN,
    'id_card': ID_CARD_PATTERN,
    'bank_card': BANK_CARD_PATTERN,
    'email': EMAIL_PATTERN,
    'amount': AMOUNT_PATTERN,
    'name': NAME_PATTERN_FIELD,
}

MASK_FUNCTIONS = {
    'phone': lambda m: m.group(0)[:3] + '****' + m.group(0)[7:],
    'id_card': lambda m: m.group(0)[:6] + '********' + m.group(0)[14:],
    'bank_card': lambda m: '**** **** **** ' + m.group(0)[-4:],
    'email': lambda m: m.group(0).split('@')[0][:2] + '***@' + m.group(0).split('@')[1] if '@' in m.group(0) else m.group(0)[:2] + '***@***',
    'amount': lambda m: '¥***.**',
    'name': lambda m: m.group(0)[0] + '*' * (len(m.group(0)) - 1),
}

TYPE_LABELS = {
    'phone': '手机号',
    'id_card': '身份证',
    'bank_card': '银行卡',
    'email': '邮箱',
    'amount': '金额',
    'name': '姓名',
}