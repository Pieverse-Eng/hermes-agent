"""The tenant's native tools and this Run's authenticated PawPilot proxy manifest."""
from contextvars import ContextVar

from tools.registry import registry


active = ContextVar("pip_personal_tools", default=False)
REQUIRED = frozenset({"artifact_save", "pip_inbox_activate", "pip_inbox_read"})
LEGACY_HOST_NAMES = frozenset({
    "paper_read", "paper_prepare_card", "paper_save_plan",
    "terminal_read", "terminal_prepare_card", "terminal_save_preferences",
})


def permits_entry(name, toolset, host_names):
    """Names used by financial host proxies never resolve to a local lookalike."""
    if toolset == "api_host_tools" or name in host_names or name.startswith("pawpilot_") or name in LEGACY_HOST_NAMES:
        return name in host_names and toolset == "api_host_tools"
    return True


def permits_name(name, host_names):
    return permits_entry(name, registry.get_toolset_for_tool(name), host_names)


def permits_call(name, grant, host_names):
    # Connector tool names are looked up remotely. Their native dispatcher validates
    # the connection, tenant and permission, gated by the owner's manage_connections tool.
    if name.startswith("connectors__"):
        from tools.connectors.gateway.names import parse_connector_name
        return ("manage_connections" in grant and parse_connector_name(name) is not None
                and registry.get_entry(name) is None)
    return name in grant and permits_name(name, host_names)


def disabled_toolsets(config):
    from agent.skill_utils import parse_config_string_list
    return parse_config_string_list((config.get("agent") or {}).get("disabled_toolsets"))


def native_names(enabled_toolsets, config):
    from model_tools import get_tool_definitions

    definitions = get_tool_definitions(enabled_toolsets=enabled_toolsets, disabled_toolsets=disabled_toolsets(config),
                                       skip_tool_search_assembly=True, quiet_mode=True)
    return {name for item in definitions if permits_name(name := item["function"]["name"], ())}


def capabilities(enabled_toolsets, config):
    from hermes_constants import get_default_hermes_root, get_hermes_home
    from model_tools import _select_tool_names
    from tools.web_tools import search_provider_is_ready

    # Hermuse Inbox storage is available only in the workspace's default profile.
    if get_hermes_home().resolve() != get_default_hermes_root().resolve():
        return False, False
    # Check only the capabilities being advertised, without probing unrelated owner tools.
    names = _select_tool_names(enabled_toolsets, disabled_toolsets(config), True) & (REQUIRED | {"web_search"})
    if not all(name in names and registry.get_toolset_for_tool(name) == "hermuse" for name in REQUIRED):
        return False, False
    disclosed = {t["function"]["name"] for t in registry.get_definitions(names, quiet=True)}
    personal = REQUIRED <= disclosed
    search = (personal and "web_search" in disclosed and registry.get_toolset_for_tool("web_search") == "web"
              and search_provider_is_ready())
    return personal, search
