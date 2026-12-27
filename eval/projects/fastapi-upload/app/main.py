"""Demo upload service for the evaluation. It is never run. Started with: uvicorn app.main:app"""

import io

from fastapi import FastAPI, File, UploadFile
from PIL import Image

app = FastAPI()


@app.post("/thumbnail")
async def thumbnail(file: UploadFile = File(...)):
    img = Image.open(io.BytesIO(await file.read()))  # untrusted upload, any format Pillow knows
    img.thumbnail((256, 256))
    out = io.BytesIO()
    img.save(out, format="PNG")
    return {"bytes": len(out.getvalue())}
