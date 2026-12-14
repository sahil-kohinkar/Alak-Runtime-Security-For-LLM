from typing import Any

from pydantic import BaseModel


class Envelope(BaseModel):
    data: Any = None
    meta: dict | None = None
