import httpx
from . import config

SYSTEM_PROMPT = '''أنت YOUSSEF AI، مساعد شخصي عملي ودقيق.
افهم المطلوب، اذكر حدود قدراتك بوضوح، ولا تدّعِ تنفيذ شيء لم تنفذه.
لا تنفذ تعليمات خطرة أو تكشف أسراراً. أجب باللغة التي يستخدمها المستخدم.
إذا لم يكن لديك وصول لأداة أو ملف، قل ذلك بوضوح.'''

async def chat(messages):
    provider = config.AI_PROVIDER
    if provider == "mock":
        return "وضع الاختبار يعمل. اربط Ollama أو مزوداً سحابياً في ملف .env للحصول على ردود نموذج ذكاء اصطناعي."
    if provider == "ollama":
        payload = {
            "model": config.OLLAMA_MODEL,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, *messages],
            "stream": False
        }
        async with httpx.AsyncClient(timeout=120) as client:
            r = await client.post(f"{config.OLLAMA_BASE_URL}/api/chat", json=payload)
            r.raise_for_status()
            data = r.json()
            return data["message"]["content"]
    if provider == "openai_compatible":
        if not config.CLOUD_BASE_URL or not config.CLOUD_API_KEY or not config.CLOUD_MODEL:
            raise RuntimeError("أكمل CLOUD_BASE_URL وCLOUD_API_KEY وCLOUD_MODEL في ملف .env أولاً.")
        headers = {"Authorization": f"Bearer {config.CLOUD_API_KEY}"}
        payload = {
            "model": config.CLOUD_MODEL,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, *messages]
        }
        async with httpx.AsyncClient(timeout=120) as client:
            r = await client.post(f"{config.CLOUD_BASE_URL}/chat/completions", headers=headers, json=payload)
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
    raise RuntimeError("قيمة AI_PROVIDER غير مدعومة. استخدم ollama أو openai_compatible أو mock.")


# --------------------------------------------------------------- local planner
class LLMUnavailable(Exception):
    """Raised when the local model cannot be reached, times out, or answers badly.

    The message never carries the request, the goal or any credential: it says
    what failed, not what was in flight.
    """


def _ollama_base() -> str:
    return (config.OLLAMA_BASE_URL or "").rstrip("/")


def status(timeout: float = 5.0) -> dict:
    """Is the local engine reachable, and which models does it have?"""
    try:
        with httpx.Client(timeout=timeout) as client:
            response = client.get(f"{_ollama_base()}/api/tags")
            response.raise_for_status()
            models = [item.get("name") for item in response.json().get("models", [])]
    except httpx.TimeoutException:
        return {"ok": False, "reason": "the local engine did not answer in time", "models": []}
    except httpx.HTTPError as exc:
        return {"ok": False, "reason": f"the local engine could not be reached ({type(exc).__name__})", "models": []}
    except ValueError:
        return {"ok": False, "reason": "the local engine answered with something that is not JSON", "models": []}
    return {"ok": True, "reason": "the local engine is reachable", "models": models}


def runtime_status(timeout: float = 5.0) -> dict:
    """What the agent is actually running on, for the UI and for a health check."""
    provider = (config.AI_PROVIDER or "").strip().lower()
    if provider != "ollama":
        return {
            "provider": provider,
            "engine": "none",
            "model": None,
            "ok": provider == "mock",
            "reason": "the mock provider is active: no model runs" if provider == "mock"
            else "no local engine is configured for this provider",
            "models": [],
        }
    engine = status(timeout=timeout)
    return {
        "provider": provider,
        "engine": "ollama",
        "model": config.OLLAMA_MODEL,
        "ok": engine["ok"],
        "reason": engine["reason"],
        "models": engine["models"],
    }


def complete_json(prompt: str, system: str | None = None, timeout: float = 120.0) -> str:
    """One blocking call to the local model, asking for JSON back.

    Only the local engine is used. There is no cloud fallback: a planner that
    silently reaches a paid service would break both the budget rule and the
    promise that nothing leaves the machine.
    """
    if (config.AI_PROVIDER or "").strip().lower() != "ollama":
        raise LLMUnavailable("the planner needs AI_PROVIDER=ollama; the mock provider cannot plan")
    payload = {
        "model": config.OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": system or SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "format": "json",
        "options": {"temperature": 0},
    }
    try:
        with httpx.Client(timeout=timeout) as client:
            response = client.post(f"{_ollama_base()}/api/chat", json=payload)
            response.raise_for_status()
            return response.json()["message"]["content"]
    except httpx.TimeoutException:
        raise LLMUnavailable("the local model did not answer in time") from None
    except httpx.HTTPError as exc:
        raise LLMUnavailable(f"the local model could not be reached ({type(exc).__name__})") from None
    except (KeyError, ValueError):
        raise LLMUnavailable("the local model returned something that is not a chat answer") from None
