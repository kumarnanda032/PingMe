import hmac
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import bcrypt
import firebase_admin
from firebase_admin import credentials, messaging
from bson import ObjectId
from bson.errors import InvalidId
from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import DuplicateKeyError

load_dotenv()

MONGODB_URI = os.environ["MONGODB_URI"]
DB_NAME = os.environ["DB_NAME"]
USERS_COLLECTION = os.getenv("USERS_COLLECTION", "users")
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",")]

client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=8000)
users = client[DB_NAME][USERS_COLLECTION]
users.create_index([("roll_no", ASCENDING)], unique=True)

notifications = client[DB_NAME]["notifications"]
notifications.create_index([("created_at", DESCENDING)])
ADMIN_KEY = os.getenv("ADMIN_KEY", "")

devices = client[DB_NAME]["devices"]
devices.create_index([("token", ASCENDING)], unique=True)
devices.create_index([("roll_no", ASCENDING)])


def _init_firebase() -> bool:
    """Load the Firebase service account key. Push is simply off if it is missing."""
    candidates = [
        os.getenv("FIREBASE_CREDENTIALS", ""),
        "/etc/secrets/serviceAccountKey.json",  # Render secret file
        str(Path(__file__).parent / "serviceAccountKey.json"),  # local
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            try:
                firebase_admin.initialize_app(credentials.Certificate(path))
                print(f"[push] Firebase ready ({path})")
                return True
            except Exception as exc:  # noqa: BLE001
                print(f"[push] Firebase init failed: {exc}")
                return False
    print("[push] No Firebase key found, push notifications are disabled.")
    return False


PUSH_ENABLED = _init_firebase()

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


# ---------------------------------------------------------------- notifications
# A notification with an empty "to" list goes to everyone; otherwise only to the
# roll numbers listed in "to". "read_by" holds the roll numbers that have read it.


def _visible(roll_no: str) -> dict:
    return {"$or": [{"to": {"$size": 0}}, {"to": roll_no}]}


def _check_user(roll_no: str) -> str:
    roll_no = roll_no.strip()
    if not roll_no or not users.find_one({"roll_no": roll_no}, {"_id": 1}):
        raise HTTPException(404, "User not found.")
    return roll_no


class NotificationIn(BaseModel):
    title: str
    body: str
    to: list[str] = []


@app.post("/notifications", status_code=201)
def create_notification(
    payload: NotificationIn,
    background_tasks: BackgroundTasks,
    x_admin_key: str | None = Header(default=None),
):
    if (
        not ADMIN_KEY
        or not x_admin_key
        or not hmac.compare_digest(x_admin_key.encode(), ADMIN_KEY.encode())
    ):
        raise HTTPException(403, "Not allowed.")
    title = payload.title.strip()
    body = payload.body.strip()
    if not title or not body:
        raise HTTPException(400, "Title and message are required.")
    if len(title) > 120 or len(body) > 1000:
        raise HTTPException(400, "Title max 120 and message max 1000 characters.")
    doc = {
        "title": title,
        "body": body,
        "to": [r.strip() for r in payload.to if r.strip()],
        "read_by": [],
        "created_at": datetime.now(timezone.utc),
    }
    result = notifications.insert_one(doc)
    background_tasks.add_task(_send_push, str(result.inserted_id), title, body, doc["to"])
    return {
        "message": "Notification created.",
        "id": str(result.inserted_id),
        "push": PUSH_ENABLED,
    }


@app.get("/notifications")
def list_notifications(
    roll_no: str = Query(...), limit: int = Query(50, ge=1, le=100)
):
    roll_no = _check_user(roll_no)
    items = []
    cursor = notifications.find(_visible(roll_no)).sort("created_at", -1).limit(limit)
    for d in cursor:
        items.append(
            {
                "id": str(d["_id"]),
                "title": d.get("title", ""),
                "body": d.get("body", ""),
                "created_at": d["created_at"].isoformat() + "Z",
                "read": roll_no in d.get("read_by", []),
            }
        )
    return {"items": items}


@app.get("/notifications/unread-count")
def unread_count(roll_no: str = Query(...)):
    roll_no = _check_user(roll_no)
    count = notifications.count_documents(
        {"$and": [_visible(roll_no), {"read_by": {"$ne": roll_no}}]}
    )
    return {"count": count}


@app.post("/notifications/read-all")
def read_all(roll_no: str = Query(...)):
    roll_no = _check_user(roll_no)
    result = notifications.update_many(
        {"$and": [_visible(roll_no), {"read_by": {"$ne": roll_no}}]},
        {"$addToSet": {"read_by": roll_no}},
    )
    return {"updated": result.modified_count}


@app.post("/notifications/{notification_id}/read")
def read_one(notification_id: str, roll_no: str = Query(...)):
    roll_no = _check_user(roll_no)
    try:
        oid = ObjectId(notification_id)
    except (InvalidId, TypeError):
        raise HTTPException(400, "Invalid notification id.")
    result = notifications.update_one(
        {"$and": [{"_id": oid}, _visible(roll_no)]},
        {"$addToSet": {"read_by": roll_no}},
    )
    if result.matched_count == 0:
        raise HTTPException(404, "Notification not found.")
    return {"message": "Marked as read."}


# ---------------------------------------------------------------- push (FCM)


class DeviceIn(BaseModel):
    roll_no: str
    token: str


class DeviceTokenIn(BaseModel):
    token: str


@app.post("/devices")
def register_device(body: DeviceIn):
    """Save the phone's FCM token. A token belongs to one user at a time."""
    roll_no = _check_user(body.roll_no)
    token = body.token.strip()
    if not token or len(token) > 4096:
        raise HTTPException(400, "Invalid device token.")
    devices.update_one(
        {"token": token},
        {"$set": {"roll_no": roll_no, "updated_at": datetime.now(timezone.utc)}},
        upsert=True,
    )
    return {"message": "Device registered."}


@app.post("/devices/unregister")
def unregister_device(body: DeviceTokenIn):
    devices.delete_one({"token": body.token.strip()})
    return {"message": "Device removed."}


def _send_push(notification_id: str, title: str, body: str, to: list[str]) -> None:
    if not PUSH_ENABLED:
        return
    query = {"roll_no": {"$in": to}} if to else {}
    tokens = [d["token"] for d in devices.find(query, {"token": 1})]
    if not tokens:
        print("[push] no registered devices for this notification")
        return
    for i in range(0, len(tokens), 500):  # FCM allows 500 tokens per call
        chunk = tokens[i : i + 500]
        message = messaging.MulticastMessage(
            tokens=chunk,
            notification=messaging.Notification(title=title, body=body),
            data={"type": "notification", "id": notification_id},
            android=messaging.AndroidConfig(priority="high"),
        )
        try:
            resp = messaging.send_each_for_multicast(message)
        except Exception as exc:  # noqa: BLE001
            print(f"[push] send failed: {exc}")
            continue
        dead = [
            chunk[j]
            for j, r in enumerate(resp.responses)
            if not r.success
            and isinstance(
                r.exception,
                (messaging.UnregisteredError, messaging.SenderIdMismatchError),
            )
        ]
        if dead:
            devices.delete_many({"token": {"$in": dead}})
        print(
            f"[push] sent={resp.success_count} failed={resp.failure_count} "
            f"removed={len(dead)}"
        )
