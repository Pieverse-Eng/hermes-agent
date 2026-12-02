"""Model-callable current API conversation messages, never cross-channel sends.

The standalone send engine intentionally remains unregistered. This wrapper
has a stable schema for native runs and can deliver only inside the host-bound
ContextVar scope. Tool construction must not depend on request-local check_fn
state (the model schemas are assembled before the worker scope is entered).
"""
import json
from gateway.interactive_messages import send_current_message, current_interaction_context
from tools.registry import registry

# Upstream no longer defines a first-class send_message model schema (only a
# revert-scheduled PLUGIN-COMPAT copy that in-tree code must not import), so the
# current-conversation delivery fields live here.
_REPLY_MARKUP_SCHEMA = {
    "type": "object",
    "description": "Optional Telegram-style inline_keyboard for target='current' in an API conversation. Each button has text and exactly one callback_data (1–64 UTF-8 bytes) or safe HTTP(S) url. Buttons reference host-registered actions; they do not execute commands.",
    "properties": {
        "inline_keyboard": {
            "type": "array", "items": {"type": "array", "items": {
                "type": "object", "properties": {
                    "text": {"type": "string"},
                    "callback_data": {"type": "string"},
                    "url": {"type": "string"},
                    "style": {"type": "string", "enum": ["primary", "success", "danger"]}
                }, "required": ["text"], "additionalProperties": False
            }}
        }
    }, "required": ["inline_keyboard"], "additionalProperties": False
}
_METADATA_SCHEMA = {
    "type": "object",
    "description": "Optional structured host metadata for current delivery (maximum 32KiB). Pass an actual JSON object, never a JSON-encoded string. Follow the active Skill contract or copy prepared host metadata unchanged. Only a successful registered publication proves delivery; correct failure.fields rather than repeat rejected input. Never include credentials."
}

CURRENT_MESSAGE_SCHEMA = {'name': 'send_message'}
CURRENT_MESSAGE_SCHEMA['description'] = (
    "Send text and optional Telegram-compatible inline buttons to this API conversation only. "
    "Use action='context' only when the bound context is needed and not already supplied. "
    "Page context describes the UI; it does not restrict task targets. "
    "A button is display data: host metadata may propose typed actions, but the host validates and registers them; "
    "financial actions always need the user's separate review and confirmation."
)
CURRENT_MESSAGE_SCHEMA['parameters'] = {
    'type': 'object', 'properties': {
        'action': {'type': 'string', 'enum': ['send', 'context'], 'description': 'send publishes; context reads this run\'s trusted host context without delivery.'},
        'target': {'type': 'string', 'enum': ['current']},
        'message': {'type': 'string', 'description': 'Required for send: plain text, 1–4096 characters. Use message, not text. This current API transport has no attachment delivery.'},
        'reply_markup': _REPLY_MARKUP_SCHEMA,
        'metadata': _METADATA_SCHEMA,
    }, 'additionalProperties': False,
}

def current_message(args, **kwargs):
    if args.get('target', 'current') != 'current':
        return json.dumps({'error': 'This tool can deliver only to the current API conversation'})
    if args.get('action', 'send') == 'context':
        return json.dumps({'context': current_interaction_context()}, ensure_ascii=False)
    if args.get('action', 'send') != 'send':
        return json.dumps({'error': 'Unsupported current-conversation action'})
    return json.dumps(send_current_message(args.get('message'), args.get('reply_markup'), args.get('metadata')), ensure_ascii=False)

registry.register(name='send_message',toolset='api_interactions',schema=CURRENT_MESSAGE_SCHEMA,handler=current_message,emoji='💬')
