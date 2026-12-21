"""Core prompt assembly module for mock DSH."""


def prompt_hook(stage: str = "system_prompt", priority: int = 100):
    def decorator(fn):
        fn._prompt_stage = stage
        fn._prompt_priority = priority
        return fn
    return decorator


@prompt_hook(stage="system_prompt", priority=10)
def inject_core_identity(context: dict) -> str:
    return "core_identity"


def build_system_prompt(context: dict) -> str:
    # Dynamic assembly whose final ordering depends on runtime plugin registration.
    parts = [inject_core_identity(context)]
    for loader in context.get("dynamic_loaders", []):
        parts.append(loader(context))
    return "\n\n".join(parts)
