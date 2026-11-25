#!/usr/bin/env python3
"""
Model backend factory for the MCP-forensics agent.

Lets the SAME agent run against local (Ollama) and commercial (OpenAI) backends by
switching environment variables only -- no change to the agent logic or the MCP wiring.
Backward compatible: if nothing new is set, it keeps using OLLAMA_MODEL as before.

Environment variables:
  MODEL_BACKEND      "ollama" (default) | "openai"
  MODEL_NAME         model id. Examples:
                       ollama:  qwen2.5 | llama3.1:8b | mistral:7b
                       openai:  gpt-4o-2024-08-06 | gpt-4o-mini-2024-07-18
                     (falls back to OLLAMA_MODEL for backward compatibility)
  MODEL_TEMPERATURE  float, default "0"  (0 = as deterministic as possible, for reproducibility)
  OLLAMA_BASE_URL    optional, only for ollama
  OPENAI_API_KEY     required for openai (read from the environment by langchain-openai)

Usage in agent.py -- replace the line that builds the model with:
    from model_factory import make_model
    model = make_model()

Reproducibility note: for OpenAI, pin a DATED snapshot id (e.g. gpt-4o-2024-08-06), not the
floating alias "gpt-4o", so the model version is fixed in the paper.
"""
from __future__ import annotations

import os


def make_model():
    backend = os.environ.get("MODEL_BACKEND", "ollama").lower()
    name = os.environ.get("MODEL_NAME") or os.environ.get("OLLAMA_MODEL", "qwen2.5")
    temperature = float(os.environ.get("MODEL_TEMPERATURE", "0"))

    if backend == "openai":
        from langchain_openai import ChatOpenAI  # pip install langchain-openai
        # OPENAI_API_KEY is read from the environment automatically.
        return ChatOpenAI(model=name, temperature=temperature, timeout=120, max_retries=2)

    if backend == "ollama":
        from langchain_ollama import ChatOllama
        kwargs = {"model": name, "temperature": temperature}
        base = os.environ.get("OLLAMA_BASE_URL")
        if base:
            kwargs["base_url"] = base
        return ChatOllama(**kwargs)

    raise SystemExit(f"model_factory: unknown MODEL_BACKEND={backend!r} (use 'ollama' or 'openai')")
