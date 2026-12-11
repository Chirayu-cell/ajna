"""OpenAI client wrapper.

ALL LLM calls go through this module. No `openai.*` imports anywhere
else in the codebase. This is the single place where:
  - The API key is read (.env via python-dotenv)
  - Structured outputs are enforced (function calling, tool_choice
    pinned to the target schema — never free-form parse)
  - tenacity retries handle transient API errors
  - The cache is consulted (see cache.py) and updated
  - Audit records are emitted for every call (real or cache hit)
  - Cost is estimated per model and recorded

Prompt templates are loaded from agent/prompts/ — never inline.
"""
from __future__ import annotations

import os
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, TypeVar

from dotenv import load_dotenv
from openai import (
    APIConnectionError,
    BadRequestError,
    OpenAI,
    OpenAIError,
    RateLimitError,
)
from pydantic import BaseModel, ValidationError
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from ai_soc_agent.agent import cache as cache_mod
from ai_soc_agent.core import audit
from ai_soc_agent.core.errors import SocAgentError

T = TypeVar("T", bound=BaseModel)

_PROMPTS_DIR = Path(__file__).parent / "prompts"

# Approximate USD per 1M tokens (input, output). Update as needed; this
# is for cost telemetry only — not for billing decisions.
_MODEL_COSTS: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-2024-08-06": (2.50, 10.00),
    "gpt-4o-2024-11-20": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-6.2-sol": (2.00, 10.00),
    "gpt-6.2-astra": (8.00, 40.00),
}


class LLMConfigError(SocAgentError):
    """Raised when LLM configuration (API key, model) is missing or invalid."""


class LLMAPIError(SocAgentError):
    """Raised when an LLM API call failed (auth, network, server, etc.).

    Wraps the underlying openai exception so callers don't need to
    import openai. The original exception is chained via __cause__.
    """


class LLMResponseError(SocAgentError):
    """Raised when the model returned a structurally invalid tool call."""


@lru_cache(maxsize=8)
def load_prompt(name: str) -> str:
    """Load a prompt template by filename (cached)."""
    path = _PROMPTS_DIR / name
    if not path.exists():
        raise LLMConfigError(f"Prompt template not found: {path}")
    return path.read_text(encoding="utf-8")


def _estimate_cost(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    rates = _MODEL_COSTS.get(model, (0.0, 0.0))
    return (prompt_tokens * rates[0] + completion_tokens * rates[1]) / 1_000_000


class LLMClient:
    """Thin wrapper around the OpenAI client with caching, retries, audit."""

    def __init__(
        self,
        *,
        audit_path: Path,
        cache_dir: Path = cache_mod.DEFAULT_CACHE_DIR,
        use_cache: bool = True,
        model: str | None = None,
        openai_client: OpenAI | None = None,
        reasoning_effort: str | None = None,
        api: str = "auto",
    ) -> None:
        """reasoning_effort: passed through for reasoning models (e.g.
        "low", "medium", "high"); omitted when None.

        Newer reasoning models may reject `temperature` or a forced named
        `tool_choice`. The client detects either rejection once, retries
        without it, and remembers for the rest of its lifetime, so the same
        code runs against old and new models.

        api: "chat" (Chat Completions), "responses" (Responses API) or
        "auto" (start with Chat Completions; switch to Responses, and stay
        there, if the API says a model needs it, e.g. GPT-6.2 does not allow
        function tools together with reasoning on /v1/chat/completions).
        """
        if api not in ("auto", "chat", "responses"):
            raise LLMConfigError(f"api must be auto | chat | responses, got {api!r}")
        self._api = "chat" if api == "auto" else api
        self._api_auto = api == "auto"
        self._audit_path = audit_path
        self._reasoning_effort = reasoning_effort
        self._send_temperature = True
        self._force_named_tool = True
        self._cache_dir = cache_dir
        self._use_cache = use_cache

        if openai_client is None:
            load_dotenv()
            api_key = os.environ.get("OPENAI_API_KEY")
            if not api_key:
                raise LLMConfigError(
                    "OPENAI_API_KEY not set. Copy .env.example to .env and fill it in."
                )
            openai_client = OpenAI(api_key=api_key)
        self._client = openai_client

        env_model = os.environ.get("SOC_AGENT_MODEL")
        self._model = model or env_model or "gpt-4o-mini"

    @property
    def model(self) -> str:
        return self._model

    def call_structured(
        self,
        *,
        system: str,
        user: str,
        schema: type[T],
        purpose: str,
        temperature: float = 0.0,
    ) -> T:
        """Call the LLM, force a tool call matching `schema`, return a parsed instance.

        Caches by (model, messages, tools, temperature). On cache hit,
        records an audit entry with cache_hit=True and zero latency.
        """
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        tool_name = schema.__name__
        tools: list[dict[str, Any]] = [
            {
                "type": "function",
                "function": {
                    "name": tool_name,
                    "description": f"Submit a {tool_name} object.",
                    "parameters": schema.model_json_schema(),
                },
            }
        ]

        cache_key = cache_mod.make_key(
            model=self._model + (f"@{self._reasoning_effort}" if self._reasoning_effort else ""),
            messages=messages,
            tools=tools,
            temperature=temperature,
        )

        if self._use_cache:
            cached = cache_mod.get(cache_key, self._cache_dir)
            if cached is not None:
                parsed = schema.model_validate(cached["parsed"])
                audit.record_llm_call(
                    model=self._model,
                    purpose=purpose,
                    prompt_tokens=cached.get("prompt_tokens", 0),
                    completion_tokens=cached.get("completion_tokens", 0),
                    estimated_cost_usd=0.0,
                    latency_ms=0,
                    cache_hit=True,
                    audit_path=self._audit_path,
                )
                return parsed

        try:
            response, latency_ms = self._call_with_retry(
                messages=messages,
                tools=tools,
                tool_name=tool_name,
                temperature=temperature,
            )
        except OpenAIError as exc:
            # Wrap so callers don't need to import openai.
            raise LLMAPIError(f"OpenAI call failed for {purpose!r}: {exc}") from exc

        args_json, content, prompt_tokens, completion_tokens = response
        if args_json is None:
            raise LLMResponseError(
                f"Model returned no tool call for {tool_name}. "
                f"Response: {content!r}"
            )
        try:
            parsed = schema.model_validate_json(args_json)
        except ValidationError as exc:
            raise LLMResponseError(
                f"Model's {tool_name} arguments failed schema validation: {exc}\n"
                f"Raw arguments: {args_json}"
            ) from exc

        cost = _estimate_cost(self._model, prompt_tokens, completion_tokens)

        audit.record_llm_call(
            model=self._model,
            purpose=purpose,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            estimated_cost_usd=cost,
            latency_ms=latency_ms,
            cache_hit=False,
            audit_path=self._audit_path,
        )

        if self._use_cache:
            cache_mod.put(
                cache_key,
                {
                    "parsed": parsed.model_dump(),
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "model": self._model,
                },
                self._cache_dir,
            )

        return parsed

    # Targeted retry. Connection errors and rate-limits make sense to retry;
    # auth errors and bad requests do not (they will always fail again).
    @retry(
        retry=retry_if_exception_type((APIConnectionError, RateLimitError)),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        stop=stop_after_attempt(3),
        reraise=True,
    )
    def _call_with_retry(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        tool_name: str,
        temperature: float,
    ) -> tuple[Any, int]:
        t0 = time.monotonic()
        for _ in range(4):  # drop temperature, relax tool_choice, switch API
            try:
                if self._api == "responses":
                    response = self._create_responses(messages, tools, tool_name, temperature)
                else:
                    response = self._create_chat(messages, tools, tool_name, temperature)
                break
            except BadRequestError as exc:
                msg = str(exc).lower()
                if self._api_auto and self._api == "chat" and "/v1/responses" in msg:
                    self._api = "responses"
                    continue
                if self._send_temperature and "temperature" in msg:
                    self._send_temperature = False
                    continue
                if self._force_named_tool and "tool_choice" in msg:
                    self._force_named_tool = False  # one tool only, so "required" is equivalent
                    continue
                raise
        latency_ms = int((time.monotonic() - t0) * 1000)
        return response, latency_ms

    def _create_chat(self, messages, tools, tool_name, temperature):
        """Chat Completions. Returns (args_json|None, content, prompt_tokens, completion_tokens)."""
        kwargs: dict[str, Any] = {
            "model": self._model,
            "messages": messages,
            "tools": tools,
            "tool_choice": (
                {"type": "function", "function": {"name": tool_name}}
                if self._force_named_tool else "required"
            ),
        }
        if self._send_temperature:
            kwargs["temperature"] = temperature
        if self._reasoning_effort:
            kwargs["reasoning_effort"] = self._reasoning_effort
        r = self._client.chat.completions.create(**kwargs)
        msg = r.choices[0].message
        args = msg.tool_calls[0].function.arguments if msg.tool_calls else None
        u = r.usage
        return (args, msg.content,
                u.prompt_tokens if u else 0, u.completion_tokens if u else 0)

    def _create_responses(self, messages, tools, tool_name, temperature):
        """Responses API. Same return shape as _create_chat."""
        system = next((m["content"] for m in messages if m["role"] == "system"), None)
        user_msgs = [m for m in messages if m["role"] != "system"]
        flat_tools = [
            {
                "type": "function",
                "name": t["function"]["name"],
                "description": t["function"].get("description"),
                "parameters": t["function"]["parameters"],
                "strict": False,
            }
            for t in tools
        ]
        kwargs: dict[str, Any] = {
            "model": self._model,
            "input": [{"role": m["role"], "content": m["content"]} for m in user_msgs],
            "tools": flat_tools,
            "tool_choice": (
                {"type": "function", "name": tool_name}
                if self._force_named_tool else "required"
            ),
            "store": False,  # do not retain log content server-side
        }
        if system is not None:
            kwargs["instructions"] = system
        if self._send_temperature:
            kwargs["temperature"] = temperature
        if self._reasoning_effort:
            kwargs["reasoning"] = {"effort": self._reasoning_effort}
        r = self._client.responses.create(**kwargs)
        args, text = None, []
        for item in getattr(r, "output", None) or []:
            itype = getattr(item, "type", None)
            if itype == "function_call" and args is None:
                args = getattr(item, "arguments", None)
            elif itype == "message":
                for c in getattr(item, "content", None) or []:
                    t = getattr(c, "text", None)
                    if t:
                        text.append(t)
        u = getattr(r, "usage", None)
        return (args, " ".join(text) or None,
                getattr(u, "input_tokens", 0) if u else 0,
                getattr(u, "output_tokens", 0) if u else 0)
