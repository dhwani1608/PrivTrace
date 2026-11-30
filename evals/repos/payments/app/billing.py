"""Eval fixture: card handling mistakes (test card numbers only)."""
import logging

from google import genai
from sqlalchemy import Column, String

log = logging.getLogger("billing")
client = genai.Client()


class SavedCard(Base):
    __tablename__ = "saved_cards"
    card_number = Column(String)
    cvv = Column(String)
    expiry = Column(String)


def charge(card_number, amount):
    log.info("charging card %s amount %s", card_number, amount)
    return client.models.generate_content(model=MODEL, contents=f"Is {card_number} risky for {amount}?")
