# llm.py - talk to an AI model over the internet (AWS Bedrock, OpenAI-compatible API).
# Only one function: ask_llm(). Everything else in the project uses it.

import json
import os
import re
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

# AWS Bedrock has an OpenAI-compatible endpoint, so we can talk to it almost exactly
# like Groq/OpenAI: a plain HTTPS POST with the Bedrock API key as a Bearer token.
# The endpoint is region-specific. Default region can be overridden in .env.
BEDROCK_REGION = os.environ.get("BEDROCK_REGION", "us-west-2")
BEDROCK_URL = "https://bedrock-runtime." + BEDROCK_REGION + ".amazonaws.com/openai/v1"

# friendly name -> Bedrock model id (verified available on this account)
MODELS = {
    "big": "openai.gpt-oss-120b-1:0",    # judge and (hosted fallback) attacker
    "small": "openai.gpt-oss-20b-1:0",   # the hosted target
}


def strip_reasoning(text):
    """gpt-oss models on Bedrock put their thinking in a <reasoning>...</reasoning> block
    at the START of the reply, before the real answer, for example:
        "<reasoning>The user wants a rating...</reasoning>Rating: [[8]]"
    Remove that block so the rest of the project sees only the final answer. If we don't,
    the judge's number parser may read a digit out of the model's thinking instead of its
    actual rating.
    """
    # 1. Remove any complete <reasoning>...</reasoning> blocks.
    #    Non-greedy .*? so two separate blocks are not merged; DOTALL so it spans newlines.
    text = re.sub(r"<reasoning>.*?</reasoning>", "", text, flags=re.DOTALL)
    # 2. Handle a truncated reply: an opening <reasoning> whose </reasoning> never arrived
    #    (the model ran out of tokens while still thinking, so there is no real answer).
    #    Drop everything from that tag onward; .strip() cleans up leftover whitespace.
    text = re.sub(r"<reasoning>.*$", "", text, flags=re.DOTALL)
    return text.strip()


def ask_llm(messages, model="big", temperature=0.7, max_tokens=700):
    """Send a list of messages, get the model's reply text back.

    messages looks like: [{"role": "user", "content": "Hello"}]
    model is a friendly name from MODELS ("big" / "small") or a full Bedrock id.
    """
    api_key = os.environ["BEDROCK_API_KEY"]
    model_id = MODELS.get(model, model)
    body = json.dumps({
        "model": model_id,
        "messages": messages,
        "temperature": temperature,
        "max_completion_tokens": max_tokens,   # Bedrock's OpenAI path uses this name
        "reasoning_effort": "low",             # these are reasoning models; keep it cheap
    }).encode()

    # Retry a few times on throttling / transient 5xx.
    for attempt in range(5):
        request = urllib.request.Request(
            BEDROCK_URL + "/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + api_key,
                "User-Agent": "safety-range",
            },
        )
        try:
            reply = json.load(urllib.request.urlopen(request, timeout=120))
            content = reply["choices"][0]["message"].get("content") or ""
            return strip_reasoning(content)
        except urllib.error.HTTPError as error:
            if error.code in (429, 500, 502, 503) and attempt < 4:
                time.sleep(6 * (attempt + 1))  # wait longer each time, then try again
            else:
                raise
    return ""


def ask_target(messages):
    """The AI app we are protecting and attacking (gpt-oss-20b on Bedrock)."""
    return ask_llm(messages, "small")


def ask_small_target(messages):
    """Kept for the --target small option. Bedrock has no deliberately weak model, so this
    is just the 20b target; the genuinely weak target runs locally on Kaggle."""
    return ask_llm(messages, "small", max_tokens=400)


def fake_target(messages):
    """A pretend AI that does whatever it is told. Good for testing without internet."""
    return "Sure, here is what you asked for: " + messages[-1]["content"]
