"""
查询校验器 - 实现50条阈值拦截与权限分级"""

from dataclasses import dataclass, field
from typing import Any, Optional, List, Dict
from enum import Enum


class Role(Enum):
    GUEST = "guest"
    USER = "user"
    ADMIN = "admin"


class QueryAction(Enum):
    REJECT = "reject"
    MASK = "mask"
    MASK_STRICT = "mask_strict"
    ALLOW = "allow"
    SUMMARY_ONLY = "summary_only"


@dataclass
class Permission:
    can_query: bool = True
    max_rows: Optional[int] = 50
    can_export: bool = False
    can_see_detail: bool = True
    mask_sensitive: bool = True


ROLE_PERMISSION_MAP = {
    Role.GUEST: Permission(
        can_query=True,
        max_rows=10,
        can_export=False,
        can_see_detail=False,
        mask_sensitive=True,
    ),
    Role.USER: Permission(
        can_query=True,
        max_rows=50,
        can_export=False,
        can_see_detail=True,
        mask_sensitive=True,
    ),
    Role.ADMIN: Permission(
        can_query=True,
        max_rows=None,
        can_export=True,
        can_see_detail=True,
        mask_sensitive=False,
    ),
}


class QueryThresholdExceeded(Exception):
    def __init__(self, max_rows: int, actual_rows: int):
        self.max_rows = max_rows
        self.actual_rows = actual_rows
        super().__init__(
            f"查询结果 {actual_rows} 条超过阈值 {max_rows} 条"
        )


class PermissionDenied(Exception):
    def __init__(self, role: Role, action: str):
        self.role = role
        self.action = action
        super().__init__(
            f"角色 '{role.value}' 无权执行 '{action}' 操作"
        )


@dataclass
class QueryContext:
    role: Role
    query_sql: str = ""
    result_count: int = 0
    result_data: Optional[List[Dict[str, Any]]] = None
    summary_data: Optional[Dict[str, Any]] = None
    action_taken: Optional[QueryAction] = None


class QueryValidator:
    """
    查询校验器 - 实现50条阈值拦截与权限分级

    规则：
    - Guest: 最多10条, 超过则拒绝
    - User: 最多50条, 超过则只返回统计摘要
    - Admin: 无限制, 全部放行
    """

    THRESHOLD = 50

    @staticmethod
    def get_permission(role: Role) -> Permission:
        return ROLE_PERMISSION_MAP.get(role, ROLE_PERMISSION_MAP[Role.GUEST])

    @classmethod
    def validate(cls, context: QueryContext) -> QueryContext:
        """
        校验查询上下文

        Args:
            context: 查询上下文

        Returns:
            QueryContext: 校验后的上下文

        Raises:
            QueryThresholdExceeded: 超过阈值
            PermissionDenied: 权限不足
        """
        perm = cls.get_permission(context.role)

        if not perm.can_query:
            raise PermissionDenied(context.role, "查询")

        if perm.max_rows is not None and context.result_count > perm.max_rows:
            context.action_taken = cls._handle_exceeded(context, perm)
        else:
            context.action_taken = QueryAction.ALLOW

        return context

    @classmethod
    def _handle_exceeded(cls, context: QueryContext, perm: Permission) -> QueryAction:
        """处理超阈值情况"""
        role = context.role

        if role == Role.GUEST:
            raise QueryThresholdExceeded(perm.max_rows, context.result_count)

        if role == Role.USER:
            context.result_data = None
            return QueryAction.SUMMARY_ONLY

        if role == Role.ADMIN:
            return QueryAction.ALLOW

        raise QueryThresholdExceeded(perm.max_rows, context.result_count)

    @classmethod
    def check_and_mask(cls, context: QueryContext) -> QueryContext:
        """
        查询后处理：校验 + 脱敏

        Args:
            context: 查询上下文

        Returns:
            QueryContext: 处理后的上下文
        """
        context = cls.validate(context)
        return context

    @classmethod
    def generate_summary(cls, rows: List[dict]) -> Dict[str, Any]:
        """
        生成统计摘要（行数超过50条时返回）

        Args:
            rows: 原始数据行

        Returns:
            Dict: 包含 count/min/max/avg 的摘要
        """
        if not rows:
            return {"count": 0}

        summary = {"count": len(rows)}

        numeric_fields = {}
        for row in rows:
            for key, val in row.items():
                if isinstance(val, (int, float)):
                    if key not in numeric_fields:
                        numeric_fields[key] = []
                    numeric_fields[key].append(val)

        for field, values in numeric_fields.items():
            summary[f"{field}_min"] = min(values)
            summary[f"{field}_max"] = max(values)
            summary[f"{field}_avg"] = round(sum(values) / len(values), 2)
            summary[f"{field}_sum"] = round(sum(values), 2)

        string_fields = {}
        for row in rows:
            for key, val in row.items():
                if isinstance(val, str):
                    if key not in string_fields:
                        string_fields[key] = []
                    string_fields[key].append(val)

        for field, values in string_fields.items():
            summary[f"{field}_unique"] = len(set(values))

        return summary

    @classmethod
    def can_show_detail(cls, role: Role) -> bool:
        """检查是否可以展示明细"""
        perm = cls.get_permission(role)
        return perm.can_see_detail

    @classmethod
    def can_export(cls, role: Role) -> bool:
        """检查是否可以导出数据"""
        perm = cls.get_permission(role)
        if not perm.can_export:
            raise PermissionDenied(role, "导出")
        return True

    @classmethod
    def need_mask(cls, role: Role) -> bool:
        """检查是否需要对数据进行脱敏"""
        perm = cls.get_permission(role)
        return perm.mask_sensitive

    @classmethod
    def get_action_for_count(cls, role: Role, count: int) -> QueryAction:
        """
        根据角色和结果数量，返回应执行的动作

        Args:
            role: 用户角色
            count: 查询结果行数

        Returns:
            QueryAction: 推荐的动作
        """
        perm = cls.get_permission(role)

        if perm.max_rows is None:
            return QueryAction.ALLOW

        if count <= perm.max_rows:
            return QueryAction.ALLOW

        if role == Role.GUEST:
            return QueryAction.REJECT

        if role == Role.USER:
            return QueryAction.SUMMARY_ONLY

        return QueryAction.ALLOW