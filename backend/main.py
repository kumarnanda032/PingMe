import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import bcrypt
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from pymongo import ASCENDING, MongoClient
from pymongo.errors import DuplicateKeyError

load_dotenv()

MONGODB_URI = os.environ["MONGODB_URI"]
DB_NAME = os.environ["DB_NAME"]
USERS_COLLECTION = os.getenv("USERS_COLLECTION", "users")
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",")]

client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=8000)
users = client[DB_NAME][USERS_COLLECTION]
users.create_index([("roll_no", ASCENDING)], unique=True)

UPLOAD_DIR = Path("uploads/profile")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Registration API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.mount("/uploads", StaticFiles(directory="uploads"), name="uploads")

ALLOWED_IMAGE_TYPES = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp"}
MAX_IMAGE_BYTES = 2 * 1024 * 1024  # 2 MB


@app.get("/health")
def health():
    client.admin.command("ping")
    return {"status": "ok"}


@app.post("/register", status_code=201)
async def register(
    roll_no: str = Form(...),
    password: str = Form(...),
    first_name: str = Form(...),
    gender: str = Form(...),
    designation: str = Form(...),
    mobile: str = Form(...),
    profile_pic: UploadFile | None = File(None),
):
    roll_no = roll_no.strip()
    first_name = first_name.strip()
    designation = designation.strip()
    mobile = mobile.strip()

    if not roll_no or not first_name or not designation:
        raise HTTPException(400, "Roll number, name and designation are required.")
    if gender not in ("Male", "Female", "Other"):
        raise HTTPException(400, "Choose a valid gender.")
    if not re.fullmatch(r"\d{10}", mobile):
        raise HTTPException(400, "Mobile number must be 10 digits.")
    if len(password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters.")
    if len(password.encode()) > 72:
        raise HTTPException(400, "Password must be at most 72 characters.")
    if users.find_one({"roll_no": roll_no}):
        raise HTTPException(409, "This roll number is already registered.")

    pic_path = ""
    if profile_pic and profile_pic.filename:
        ext = ALLOWED_IMAGE_TYPES.get(profile_pic.content_type)
        if not ext:
            raise HTTPException(400, "Profile picture must be PNG, JPG or WebP.")
        data = await profile_pic.read()
        if len(data) > MAX_IMAGE_BYTES:
            raise HTTPException(400, "Profile picture must be under 2 MB.")
        safe_roll = re.sub(r"[^A-Za-z0-9_-]", "", roll_no)
        filename = f"{safe_roll}_{int(time.time() * 1000)}{ext}"
        (UPLOAD_DIR / filename).write_bytes(data)
        pic_path = f"/uploads/profile/{filename}"

    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=10)).decode()
    now = datetime.now(timezone.utc)

    doc = {
        "roll_no": roll_no,
        "password": hashed,
        "first_name": first_name,
        "gender": gender,
        "designation": designation,
        "mobile": mobile,
        "role": "user",  # never taken from the client; promote admins in the database
        "blocked": False,
        "profile_pic": pic_path,
        "createdAt": now,
        "updatedAt": now,
        "__v": 0,
    }
    try:
        result = users.insert_one(doc)
    except DuplicateKeyError:
        raise HTTPException(409, "This roll number is already registered.")

    return {"message": "Registration successful.", "id": str(result.inserted_id)}


class LoginIn(BaseModel):
    roll_no: str
    password: str


@app.post("/login")
def login(body: LoginIn):
    user = users.find_one({"roll_no": body.roll_no.strip()})
    ok = False
    if user and user.get("password"):
        try:
            ok = bcrypt.checkpw(body.password.encode(), user["password"].encode())
        except ValueError:
            ok = False
    if not ok:
        raise HTTPException(401, "Invalid roll number or password.")
    if user.get("blocked"):
        raise HTTPException(403, "Your account is blocked. Contact the admin.")

    return {
        "message": "Login successful.",
        "user": {
            "id": str(user["_id"]),
            "roll_no": user["roll_no"],
            "first_name": user.get("first_name", ""),
            "gender": user.get("gender", ""),
            "designation": user.get("designation", ""),
            "mobile": user.get("mobile", ""),
            "role": user.get("role", "user"),
            "profile_pic": user.get("profile_pic", ""),
        },
    }
