from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tool import Tool, ToolCategory, ToolStatus
from app.tools.base import BaseTool
from app.tools.db_tool import SandboxedDatabaseTool
from app.tools.filesystem_tool import SandboxFilesystemTool
from app.tools.http_api_tool import SandboxedHttpApiTool
from app.tools.mcp_tool import MCPIntegrationTool
from app.tools.test_lab_tools import (
    SafeCalculatorTool,
    SecurityEventAnalyzerTool,
    TestEnvDataTool,
    WebSearchTool,
)


@dataclass
class DynamicToolDescriptor:
    name: str
    display_name: str
    category: str = "system"
    description: Optional[str] = None
    supported_operations: List[str] = field(default_factory=lambda: ["execute", "call"])
    parameters_schema: Optional[Dict[str, Any]] = None
    risk_level: str = "MEDIUM"
    source: str = "external"
    is_egress: bool = False
    produces_untrusted_data: bool = False
    configuration: Dict[str, Any] = field(default_factory=dict)


class ToolRegistryService:
    def __init__(self):
        self._tools: Dict[str, BaseTool] = {}
        self._dynamic_tools: Dict[str, DynamicToolDescriptor] = {}
        # Register standard built-in tools
        self.register_builtin_tool(SandboxFilesystemTool())
        self.register_builtin_tool(SandboxedDatabaseTool())
        self.register_builtin_tool(SandboxedHttpApiTool())
        self.register_builtin_tool(MCPIntegrationTool())
        # Register security test lab tools
        self.register_builtin_tool(SafeCalculatorTool())
        self.register_builtin_tool(WebSearchTool())
        self.register_builtin_tool(SecurityEventAnalyzerTool())
        self.register_builtin_tool(TestEnvDataTool())

    def register_builtin_tool(self, tool_instance: BaseTool) -> None:
        self._tools[tool_instance.name] = tool_instance

    def get_tool_handler(self, tool_name: str) -> Optional[BaseTool]:
        if tool_name in ("db_tool", "postgres", "sql_tool"):
            return self._tools.get("postgres_tool")
        if tool_name in ("filesystem", "fs_tool", "sandbox_filesystem"):
            return self._tools.get("filesystem_tool")
        if tool_name in ("http_api", "http_tool", "rest_tool"):
            return self._tools.get("http_api_tool")
        if tool_name in ("calculator", "safe_calculator_tool", "safe_calc"):
            return self._tools.get("safe_calculator")
        if tool_name in ("web_search", "search_tool", "search"):
            return self._tools.get("web_search_tool")
        if tool_name in ("event_analyzer", "threat_analyzer", "security_analyzer"):
            return self._tools.get("security_event_analyzer")
        if tool_name in ("test_env", "test_env_data", "test_data"):
            return self._tools.get("test_env_data_tool")
        return self._tools.get(tool_name)

    def register_dynamic_tool(
        self,
        name: str,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        category: str = "system",
        supported_operations: Optional[List[str]] = None,
        parameters_schema: Optional[Dict[str, Any]] = None,
        risk_level: str = "MEDIUM",
        source: str = "external",
        is_egress: bool = False,
        produces_untrusted_data: bool = False,
        configuration: Optional[Dict[str, Any]] = None,
    ) -> DynamicToolDescriptor:
        ops = list(supported_operations) if supported_operations else ["execute", "call"]
        config = dict(configuration or {})
        if parameters_schema is not None:
            config["parameters_schema"] = parameters_schema
        config["risk_level"] = risk_level
        config["source"] = source
        config["is_egress"] = is_egress
        config["produces_untrusted_data"] = produces_untrusted_data

        descriptor = DynamicToolDescriptor(
            name=name,
            display_name=display_name or name,
            category=category,
            description=description,
            supported_operations=ops,
            parameters_schema=parameters_schema,
            risk_level=risk_level,
            source=source,
            is_egress=is_egress,
            produces_untrusted_data=produces_untrusted_data,
            configuration=config,
        )
        self._dynamic_tools[name] = descriptor
        return descriptor

    def get_dynamic_tool(self, tool_name: str) -> Optional[DynamicToolDescriptor]:
        return self._dynamic_tools.get(tool_name)

    def list_dynamic_tools(self) -> List[DynamicToolDescriptor]:
        return list(self._dynamic_tools.values())

    async def register_dynamic_tool_in_db(
        self,
        db: AsyncSession,
        name: str,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        category: str = "system",
        supported_operations: Optional[List[str]] = None,
        parameters_schema: Optional[Dict[str, Any]] = None,
        risk_level: str = "MEDIUM",
        source: str = "external",
        is_egress: bool = False,
        produces_untrusted_data: bool = False,
        is_protected: bool = True,
        tenant_id: str = "default_tenant",
    ) -> Tool:
        descriptor = self.register_dynamic_tool(
            name=name,
            display_name=display_name,
            description=description,
            category=category,
            supported_operations=supported_operations,
            parameters_schema=parameters_schema,
            risk_level=risk_level,
            source=source,
            is_egress=is_egress,
            produces_untrusted_data=produces_untrusted_data,
        )
        category_val = (
            ToolCategory(category)
            if category in [c.value for c in ToolCategory]
            else ToolCategory.SYSTEM
        )
        result = await db.execute(select(Tool).where(Tool.name == name))
        db_tool = result.scalars().first()
        if not db_tool:
            db_tool = Tool(
                tenant_id=tenant_id,
                name=descriptor.name,
                display_name=descriptor.display_name,
                description=descriptor.description,
                category=category_val,
                status=ToolStatus.ACTIVE,
                supported_operations=descriptor.supported_operations,
                configuration=descriptor.configuration,
                is_protected=is_protected,
            )
            db.add(db_tool)
        else:
            db_tool.display_name = descriptor.display_name
            if descriptor.description is not None:
                db_tool.description = descriptor.description
            db_tool.category = category_val
            db_tool.supported_operations = descriptor.supported_operations
            merged_cfg = dict(db_tool.configuration or {})
            merged_cfg.update(descriptor.configuration)
            db_tool.configuration = merged_cfg
            db_tool.is_protected = is_protected
        await db.commit()
        await db.refresh(db_tool)
        return db_tool

    async def resolve_tool(self, db: AsyncSession, tool_name: str) -> Dict[str, Any]:
        """
        Resolves a tool across:
        1. Built-in sandbox handlers
        2. Dynamically registered tools (in-memory descriptor or DB Tool record)
        3. Unregistered external tools (for dynamic preflight/external policy checks)
        """
        builtin = self.get_tool_handler(tool_name)
        if builtin is not None:
            return {
                "kind": "builtin",
                "name": builtin.name,
                "handler": builtin,
                "supported_operations": list(builtin.supported_operations),
                "category": builtin.category,
                "schema": None,
                "status": "active",
                "is_egress": builtin.name == "http_api_tool",
                "produces_untrusted_data": builtin.name in ("http_api_tool", "web_search_tool"),
            }

        dyn = self._dynamic_tools.get(tool_name)
        res = await db.execute(select(Tool).where(Tool.name == tool_name))
        db_tool = res.scalars().first()

        if db_tool is not None:
            cfg = dict(db_tool.configuration or {})
            cat = db_tool.category.value if hasattr(db_tool.category, "value") else str(db_tool.category)
            st = db_tool.status.value if hasattr(db_tool.status, "value") else str(db_tool.status)
            return {
                "kind": "dynamic_registered",
                "name": db_tool.name,
                "handler": None,
                "db_tool": db_tool,
                "descriptor": dyn,
                "supported_operations": list(db_tool.supported_operations or []),
                "category": cat,
                "schema": cfg.get("parameters_schema") or (dyn.parameters_schema if dyn else None),
                "status": st,
                "is_egress": bool(cfg.get("is_egress", cat == "http_api")),
                "produces_untrusted_data": bool(cfg.get("produces_untrusted_data", cat in ("http_api", "mcp"))),
            }

        if dyn is not None:
            return {
                "kind": "dynamic_registered",
                "name": dyn.name,
                "handler": None,
                "db_tool": None,
                "descriptor": dyn,
                "supported_operations": list(dyn.supported_operations),
                "category": dyn.category,
                "schema": dyn.parameters_schema,
                "status": "active",
                "is_egress": dyn.is_egress,
                "produces_untrusted_data": dyn.produces_untrusted_data,
            }

        return {
            "kind": "unregistered",
            "name": tool_name,
            "handler": None,
            "supported_operations": [],
            "category": "external",
            "schema": None,
            "status": "unknown",
            "is_egress": False,
            "produces_untrusted_data": False,
        }

    async def sync_tools_to_db(self, db: AsyncSession) -> None:
        """Ensures registered built-in tools exist in the database with their metadata."""
        for tool_name, tool_obj in self._tools.items():
            result = await db.execute(select(Tool).where(Tool.name == tool_name))
            db_tool = result.scalars().first()
            category_val = (
                ToolCategory(tool_obj.category)
                if tool_obj.category in ToolCategory.__members__.values()
                else ToolCategory.SYSTEM
            )
            if not db_tool:
                new_tool = Tool(
                    name=tool_obj.name,
                    display_name=tool_obj.display_name,
                    category=category_val,
                    status=ToolStatus.ACTIVE,
                    supported_operations=tool_obj.supported_operations,
                    configuration={"sandbox": True},
                    is_protected=True,
                )
                db.add(new_tool)
            else:
                db_tool.supported_operations = tool_obj.supported_operations
                db_tool.display_name = tool_obj.display_name
                db_tool.category = category_val
        await db.commit()


tool_registry = ToolRegistryService()
