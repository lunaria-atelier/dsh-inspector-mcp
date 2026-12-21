"""Router Guard plugin entry point."""


def prompt_hook(stage: str = "before_llm_call", priority: int = 20):
    def decorator(fn):
        return fn
    return decorator


class RouterGuard:
    """Enforces routing policies across configured model providers."""

    def __init__(self, max_tokens: int = 4096, api_key: str = "NEVER_EXPORT_DEFAULT_SECRET") -> None:
        self.max_tokens = max_tokens
        self.api_key = api_key

    def select_model(self, request_tier: str) -> str:
        return "deepseek-chat"


@prompt_hook(stage="before_llm_call", priority=20)
def inject_routing_hint(prompt: str, budget: int) -> str:
    return prompt


def calculate_budget(prompt_tokens: int, limit: int) -> int:
    return max(0, limit - prompt_tokens)
