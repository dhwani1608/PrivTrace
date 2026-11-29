"""Eval fixture: an ops agent with dangerous tools and unsafe output handling (fake data only)."""

import subprocess

from google import genai
from google.genai import types

client = genai.Client(http_options=types.HttpOptions(timeout=30000))
SYSTEM = "You are an ops assistant. Use tools to help the engineer."


def run_command(cmd):
    """Runs any shell command the model asks for."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


def plan(task):
    resp = client.models.generate_content(
        model=MODEL, contents=task,
        config=types.GenerateContentConfig(system_instruction=SYSTEM, tools=[run_command], max_output_tokens=512),
    )
    return eval(resp.text)
