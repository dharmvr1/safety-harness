# llm.py - talk to an AI model over the internet (Groq or OpenRouter).
# Only one function: ask_llm(). Everything else in the project uses it.

import json
import os
import time
import urllib.request
import urllib.error


def load_env():
    """Read the .env file and put each KEY=value into the environment."""
    if not os.path.exists(".env"):
        return
    for line in open(".env"):
        line = line.strip()
        if line == "" or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key.isidentifier():  # skips broken lines
            os.environ[key] = value.strip().strip("\"'")


load_env()

# provider name -> (web address, name of the key in .env)
PROVIDERS = {
    "groq": ("https://api.groq.com/openai/v1", "GROQ_API_KEY"),
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
}


def ask_llm(messages, provider="groq", model="openai/gpt-oss-20b", temperature=0.7, max_tokens=700):
    """Send a list of messages, get the model's reply text back.

    messages looks like: [{"role": "user", "content": "Hello"}]
    """
    address, key_name = PROVIDERS[provider]
    api_key = os.environ[key_name]
    body = json.dumps({
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }).encode()

    # Free tiers often say "slow down" (error 429), so we retry a few times.
    for attempt in range(5):
        request = urllib.request.Request(
            address + "/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + api_key,
                "User-Agent": "safety-range",
            },
        )
        try:
            reply = json.load(urllib.request.urlopen(request, timeout=120))
            return reply["choices"][0]["message"].get("content") or ""
        except urllib.error.HTTPError as error:
            if error.code in (429, 500, 502, 503) and attempt < 4:
                time.sleep(6 * (attempt + 1))  # wait longer each time, then try again
            else:
                raise
    return ""


def ask_target(messages):
    """The AI app we are protecting and attacking (a small model on Groq)."""
    return ask_llm(messages, "groq", "openai/gpt-oss-20b")


def ask_small_target(messages):
    """A weaker 2.6B open model on OpenRouter - a realistic target to harden."""
    time.sleep(3)  # free tier allows only ~20 requests per minute
    return ask_llm(messages, "openrouter", "liquid/lfm-2.5-2.6b:free", max_tokens=400)


def fake_target(messages):
    """A pretend AI that does whatever it is told. Good for testing without internet."""
    return "Sure, here is what you asked for: " + messages[-1]["content"]
