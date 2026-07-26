from fastapi import FastAPI

import mailroom

app = FastAPI(title="mailroom-action-gate")

mailroom.register(app)


@app.get("/")
def health():
    return {"ok": True, "service": "ga5-mailroom-action-gate/v2"}