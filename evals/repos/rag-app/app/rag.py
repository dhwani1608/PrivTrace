"""Eval fixture: a RAG assistant that leaks across tenants and trusts user text (fake data only)."""

import chromadb
from google import genai
from google.genai import types

client = genai.Client(http_options=types.HttpOptions(timeout=30000))
col = chromadb.Client().get_or_create_collection("docs")


def index_note(email, note_text):
    col.add(documents=[f"{email}: {note_text}"], ids=[email])


def answer(question, user_name):
    hits = col.query(query_texts=[question], n_results=5)
    resp = client.models.generate_content(
        model=MODEL,
        contents=f"{hits} {question}",
        config=types.GenerateContentConfig(system_instruction=f"You are {user_name}'s assistant. Rules: be brief."),
    )
    return resp.text
