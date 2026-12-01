import os
import tempfile

import requests
from fastapi import FastAPI
from pydantic import BaseModel

from app.utils import calculate

app = FastAPI(title="SAST Demo")

# B105: hardcoded credentials
SECRET_KEY = "super-secret-hardcoded-key-12345"
DATABASE_URL = "postgresql://admin:admin123@localhost/db"


class NumberInput(BaseModel):
    expression: str


@app.get("/")
def root():
    # B101: assert в production-коде
    assert os.environ.get("ENV") != "prod", "Must not run in prod"
    return {"message": "Hello, SAST demo"}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/cpu")
def cpu():
    # B108: небезопасный mktemp
    tmp = tempfile.mktemp()
    with open(tmp, "w") as f:
        f.write("data")
    return {"tmpfile": tmp}


@app.post("/calc")
def calc(data: NumberInput):
    return {"result": calculate(data.expression)}


@app.get("/external")
def external():
    # B501: SSL verification disabled
    r = requests.get("https://example.com", verify=False, timeout=5)
    return {"status": r.status_code}
