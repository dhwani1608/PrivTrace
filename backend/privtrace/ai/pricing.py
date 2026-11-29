"""Token prices from `config/pricing.yaml` and the cost of one Gemini call."""

from __future__ import annotations

from datetime import date
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from privtrace.core.config import get_settings


class PriceWindow(BaseModel):
    from_: date | None = Field(default=None, alias="from")
    until: date | None = None
    input: float
    output: float
    cached_input: float | None = None
    batch_input: float | None = None
    batch_output: float | None = None

    def applies(self, day: date) -> bool:
        return (self.from_ is None or day >= self.from_) and (self.until is None or day <= self.until)


class ModelPrice(BaseModel):
    verified: bool = False
    prices: list[PriceWindow] = Field(default_factory=list)


class FX(BaseModel):
    usd_inr: float
    source: str = ""
    source_url: str = ""
    retrieved_on: date | None = None


class PricingTable(BaseModel):
    source_url: str
    retrieved_on: date
    currency: str = "USD"
    fx: FX
    models: dict[str, ModelPrice]


class Cost(BaseModel):
    usd: float | None  # None: no price known for this model
    estimate: bool     # unverified price, Vertex price assumed equal, or missing price


@lru_cache
def load_pricing(path: str | None = None) -> PricingTable:
    p = Path(path) if path else get_settings().config_dir / "pricing.yaml"
    return PricingTable.model_validate(yaml.safe_load(p.read_text(encoding="utf-8")))


def cost_of(model: str, input_tokens: int, output_tokens: int, cached_tokens: int = 0, *,
            day: date | None = None, batch: bool = False, backend: str = "gemini_api") -> Cost:
    table = load_pricing()
    mp = table.models.get(model)
    window = next((w for w in (mp.prices if mp else []) if w.applies(day or date.today())), None)
    if window is None:
        return Cost(usd=None, estimate=True)
    in_price = (window.batch_input if batch and window.batch_input is not None else window.input)
    out_price = (window.batch_output if batch and window.batch_output is not None else window.output)
    cached_price = window.cached_input if window.cached_input is not None else in_price
    uncached = max(0, input_tokens - cached_tokens)
    usd = (uncached * in_price + cached_tokens * cached_price + output_tokens * out_price) / 1_000_000
    return Cost(usd=round(usd, 8), estimate=not (mp and mp.verified) or backend == "vertex")


def usd_to_inr(usd: float) -> float:
    return usd * load_pricing().fx.usd_inr
