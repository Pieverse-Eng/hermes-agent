"""Qualify web search on the API server's configured model route."""
import logging
from types import SimpleNamespace

logger = logging.getLogger(__name__)


def api_server_search_ready(enabled, disabled) -> bool:
    from model_tools import _select_tool_names, get_tool_definitions
    from tools.registry import registry
    from tools.web_tools import _provider_is_ready, _resolve_search_provider

    try:
        if ("web_search" not in _select_tool_names(enabled, disabled, True)
                or registry.get_toolset_for_tool("web_search") != "web"
                or not registry.get_definitions({"web_search"}, quiet=True)):
            return False
        provider, _error = _resolve_search_provider()
        if not _provider_is_ready(provider):
            return False
        if provider.name != "openai-native":
            return True  # Client providers can also execute through the tool search bridge.

        from agent.codex_responses_adapter import classify_responses_route
        from agent.transports.codex import _openai_prefers_native_web_search
        from gateway.run import _resolve_runtime_agent_kwargs
        from tools.tool_search import is_deferrable_tool_name, load_config_readonly
        route = SimpleNamespace(**_resolve_runtime_agent_kwargs())
        if route.api_mode != "codex_responses" or not classify_responses_route(route).is_codex_backend:
            return False
        # The transport swaps only a direct web_search schema for its server-side tool.
        disclosure = load_config_readonly()
        if disclosure.enabled != "off" and is_deferrable_tool_name(
                "web_search", disclosure.effective_defer_tools, disclosure.always_visible_tools):
            tools = get_tool_definitions(enabled_toolsets=enabled, disabled_toolsets=disabled, quiet_mode=True)
            if not any(tool["function"]["name"] == "web_search" for tool in tools):
                return False
        return _openai_prefers_native_web_search()
    except Exception as exc:
        logger.debug("Web search readiness unavailable: %s", exc)
        return False
