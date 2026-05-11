import unittest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security.masking.masker import SensitiveDataMasker
from security.validator import (
    QueryValidator,
    QueryContext,
    QueryAction,
    QueryThresholdExceeded,
    PermissionDenied,
    Role,
)


class TestSensitiveDataMasker(unittest.TestCase):

    def test_mask_phone(self):
        masked = SensitiveDataMasker.mask_value("13812345678", "phone")
        self.assertEqual(masked, "138****5678")

    def test_mask_phone_in_text(self):
        text = "用户张三，手机号是13812345678，请查收"
        masked = SensitiveDataMasker.mask_regex_scan(text)
        self.assertNotIn("13812345678", masked)
        self.assertIn("138****5678", masked)
        self.assertIn("用户张三", masked)

    def test_mask_id_card(self):
        masked = SensitiveDataMasker.mask_value("310101199001011234", "id_card")
        self.assertEqual(masked, "310101********1234")

    def test_mask_id_card_in_text(self):
        text = "身份证号310101199001011234已登记"
        masked = SensitiveDataMasker.mask_regex_scan(text)
        self.assertIn("310101********1234", masked)
        self.assertNotIn("310101199001011234", masked)

    def test_mask_bank_card(self):
        masked = SensitiveDataMasker.mask_value("6222021234567890", "bank_card")
        self.assertEqual(masked, "**** **** **** 7890")

    def test_mask_email(self):
        masked = SensitiveDataMasker.mask_value("zhangsan@example.com", "email")
        self.assertEqual(masked, "zh***@example.com")

    def test_mask_amount(self):
        masked = SensitiveDataMasker.mask_value("¥1,234.56", "amount")
        self.assertEqual(masked, "¥***.**")

    def test_mask_name(self):
        masked = SensitiveDataMasker.mask_name("张三丰")
        self.assertEqual(masked, "张**")

    def test_mask_object_dict(self):
        data = {
            "name": "李四",
            "phone": "13900001111",
            "note": "电话是13900001111",
            "salary": 15000.5
        }
        masked = SensitiveDataMasker.mask_object(data, mask_all=True)
        self.assertNotIn("13900001111", masked["note"])
        self.assertEqual(masked["salary"], 15000.5)

    def test_mask_object_list(self):
        data = [
            {"name": "王五", "phone": "13811112222"},
            {"name": "赵六", "phone": "13933334444"},
        ]
        masked = SensitiveDataMasker.mask_object(data, mask_all=True)
        self.assertNotIn("13811112222", masked[0]["phone"])
        self.assertNotIn("13933334444", masked[1]["phone"])

    def test_mask_query_result_auto(self):
        rows = [
            {"id": 1, "phone": "13800138000", "name": "张三"},
            {"id": 2, "phone": "13900139000", "name": "李四"},
        ]
        masked = SensitiveDataMasker.mask_query_result(rows, mode='fields')
        self.assertEqual(masked[0]["phone"], "138****8000")
        self.assertEqual(masked[1]["name"], "李*")

    def test_mask_query_result_fields(self):
        rows = [
            {"id": 1, "mobile": "13800138000", "bank_card": "6222021234567890"},
        ]
        masked = SensitiveDataMasker.mask_query_result(rows, mode='fields')
        self.assertEqual(masked[0]["mobile"], "138****8000")
        self.assertEqual(masked[0]["bank_card"], "**** **** **** 7890")

    def test_mask_json(self):
        json_str = '{"phone": "13800138000", "name": "张三"}'
        masked_json = SensitiveDataMasker.mask_json(json_str, mask_all=True)
        self.assertNotIn("13800138000", masked_json)
        self.assertIn("138****8000", masked_json)

    def test_detect_sensitive_fields(self):
        data = {
            "phone": "13800138000",
            "id_card": "310101199001011234",
            "name": "张三",
            "amount": "¥5,000.00",
            "normal_field": "正常值"
        }
        detected = SensitiveDataMasker.detect_sensitive_fields(data)
        detected_types = [d['type'] for d in detected]
        self.assertIn("phone", detected_types)
        self.assertIn("id_card", detected_types)
        self.assertIn("amount", detected_types)
        self.assertNotIn("normal_field", [d['field'] for d in detected])

    def test_multiple_phones_in_text(self):
        text = "联系人A: 13800138000, 联系人B: 13900139000"
        masked = SensitiveDataMasker.mask_regex_scan(text)
        self.assertNotIn("13800138000", masked)
        self.assertNotIn("13900139000", masked)
        self.assertIn("138****8000", masked)
        self.assertIn("139****9000", masked)


class TestQueryValidator(unittest.TestCase):

    def test_admin_unlimited(self):
        context = QueryContext(role=Role.ADMIN, result_count=500)
        result = QueryValidator.validate(context)
        self.assertEqual(result.action_taken, QueryAction.ALLOW)

    def test_user_below_threshold(self):
        context = QueryContext(role=Role.USER, result_count=30)
        result = QueryValidator.validate(context)
        self.assertEqual(result.action_taken, QueryAction.ALLOW)

    def test_user_above_threshold(self):
        context = QueryContext(role=Role.USER, result_count=51)
        result = QueryValidator.validate(context)
        self.assertEqual(result.action_taken, QueryAction.SUMMARY_ONLY)

    def test_user_exactly_50(self):
        context = QueryContext(role=Role.USER, result_count=50)
        result = QueryValidator.validate(context)
        self.assertEqual(result.action_taken, QueryAction.ALLOW)

    def test_guest_exceeded(self):
        context = QueryContext(role=Role.GUEST, result_count=11)
        with self.assertRaises(QueryThresholdExceeded):
            QueryValidator.validate(context)

    def test_guest_below_threshold(self):
        context = QueryContext(role=Role.GUEST, result_count=5)
        result = QueryValidator.validate(context)
        self.assertEqual(result.action_taken, QueryAction.ALLOW)

    def test_permission_denied_export(self):
        with self.assertRaises(PermissionDenied):
            QueryValidator.can_export(Role.USER)

    def test_permission_allowed_export(self):
        result = QueryValidator.can_export(Role.ADMIN)
        self.assertTrue(result)

    def test_need_mask_user(self):
        self.assertTrue(QueryValidator.need_mask(Role.USER))

    def test_need_mask_admin(self):
        self.assertFalse(QueryValidator.need_mask(Role.ADMIN))

    def test_generate_summary(self):
        rows = [
            {"age": 25, "salary": 5000, "city": "北京"},
            {"age": 30, "salary": 8000, "city": "上海"},
            {"age": 35, "salary": 12000, "city": "北京"},
        ]
        summary = QueryValidator.generate_summary(rows)
        self.assertEqual(summary["count"], 3)
        self.assertEqual(summary["age_min"], 25)
        self.assertEqual(summary["age_max"], 35)
        self.assertAlmostEqual(summary["age_avg"], 30.0)
        self.assertEqual(summary["salary_min"], 5000)
        self.assertEqual(summary["salary_max"], 12000)
        self.assertEqual(summary["city_unique"], 2)

    def test_action_for_count_admin(self):
        action = QueryValidator.get_action_for_count(Role.ADMIN, 100)
        self.assertEqual(action, QueryAction.ALLOW)

    def test_action_for_count_user_normal(self):
        action = QueryValidator.get_action_for_count(Role.USER, 10)
        self.assertEqual(action, QueryAction.ALLOW)

    def test_action_for_count_user_exceeded(self):
        action = QueryValidator.get_action_for_count(Role.USER, 51)
        self.assertEqual(action, QueryAction.SUMMARY_ONLY)

    def test_action_for_count_guest(self):
        action = QueryValidator.get_action_for_count(Role.GUEST, 11)
        self.assertEqual(action, QueryAction.REJECT)


class TestIntegration(unittest.TestCase):

    def test_full_flow_user_normal(self):
        """普通用户查询20条：通过 + 脱敏"""
        rows = [
            {"id": i, "phone": f"1380013800{i}", "amount": f"¥{i}000.00"}
            for i in range(20)
        ]

        context = QueryContext(
            role=Role.USER,
            result_count=len(rows),
            result_data=rows
        )
        context = QueryValidator.check_and_mask(context)
        self.assertEqual(context.action_taken, QueryAction.ALLOW)

        masked = SensitiveDataMasker.mask_query_result(
            context.result_data, mode='fields'
        )
        self.assertNotEqual(masked[0]["phone"], "13800138000")
        self.assertEqual(masked[0]["phone"], "138****8000")

    def test_full_flow_user_exceeded(self):
        """普通用户查询60条：只显示摘要"""
        rows = [
            {"id": i, "salary": i * 1000}
            for i in range(60)
        ]

        context = QueryContext(
            role=Role.USER,
            result_count=len(rows),
            result_data=rows
        )
        context = QueryValidator.check_and_mask(context)
        self.assertEqual(context.action_taken, QueryAction.SUMMARY_ONLY)

        summary = QueryValidator.generate_summary(rows)
        self.assertEqual(summary["count"], 60)
        self.assertIn("salary_min", summary)
        self.assertIn("salary_max", summary)

    def test_full_flow_admin(self):
        """管理员查询100条：全部放行"""
        rows = [{"id": i} for i in range(100)]
        context = QueryContext(
            role=Role.ADMIN,
            result_count=len(rows),
            result_data=rows
        )
        context = QueryValidator.check_and_mask(context)
        self.assertEqual(context.action_taken, QueryAction.ALLOW)

    def test_full_flow_guest_rejected(self):
        """访客查询15条：拒绝"""
        rows = [{"id": i} for i in range(15)]
        context = QueryContext(
            role=Role.GUEST,
            result_count=len(rows),
            result_data=rows
        )
        with self.assertRaises(QueryThresholdExceeded):
            QueryValidator.check_and_mask(context)


if __name__ == '__main__':
    unittest.main(verbosity=2)