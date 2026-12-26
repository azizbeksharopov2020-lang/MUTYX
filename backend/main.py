"""YUKNOVA API (FastAPI)

Muhim sozlamalar Render'dagi Environment bo'limida turadi (kodga yozilmaydi):
  DATABASE_URL  - bazaga ulanish manzili (Supabase "Session pooler" manzili)
  SECRET_KEY    - uzun tasodifiy qator (kirish tokenlarini imzolash uchun)
Ular berilmasa, server sinov rejimida ishlaydi: SQLite fayl va vaqtinchalik kalit.
Render'ning bepul tarifida SQLite fayl har deploy'da o'chadi, shuning uchun
haqiqiy foydalanish uchun DATABASE_URL shart.
"""

import hashlib
import logging
import hmac
import os
import re
import secrets
import time
import json
import threading
import urllib.request
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import List, Optional

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, StringConstraints
from typing_extensions import Annotated
from openai import AsyncOpenAI

logger = logging.getLogger('mutx.ai')
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    create_engine,
    func,
    or_,
    select,
    update,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

# ----------------------------------------------------------------------------
# Sozlamalar
# ----------------------------------------------------------------------------

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./mutx.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

IS_SQLITE = DATABASE_URL.startswith("sqlite")

SECRET_KEY = os.getenv("SECRET_KEY", "")
if not SECRET_KEY:
    if os.getenv("RENDER"):
        raise RuntimeError("Render Environment'da SECRET_KEY majburiy. Kamida 64 ta tasodifiy belgi kiriting.")
    SECRET_KEY = secrets.token_urlsafe(48)
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY kamida 32 belgidan iborat bo'lishi kerak.")
TOKEN_DAYS = 1
JWT_ISSUER = "mutx-api"
JWT_AUDIENCE = "mutx-users"

FEE_PER_TONNA = 10000  # har bir tomon uchun so'm / tonna

# Frontend domenlari: Render Environment'da YUKNOVA_FRONTEND_ORIGINS orqali
# vergul bilan ajratib qo'shish mumkin (masalan https://yuknova.uz,https://www.yuknova.uz).
_default_origins = [
    "https://azizbeksharopov2020-lang.github.io",
    "https://yuknova.uz",
    "https://www.yuknova.uz",
]
# Local manzillar faqat Render bo'lmagan ishlab chiqish muhitida ruxsat etiladi.
if not os.getenv("RENDER"):
    _default_origins.extend([
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ])
_custom_origins = [
    origin.strip().rstrip("/")
    for origin in os.getenv("YUKNOVA_FRONTEND_ORIGINS", os.getenv("MUTX_FRONTEND_ORIGINS", "")).split(",")
    if origin.strip()
]
ALLOWED_ORIGINS = list(dict.fromkeys(_default_origins + _custom_origins))

PHONE_RE = re.compile(r"^\+998[0-9]{9}$")

ROLE_ALIASES = {
    "driver": "driver",
    "haydovchi": "driver",
    "owner": "owner",
    "yuk_egasi": "owner",
    "cargo_owner": "owner",
}

TRANSPORTS = {"Yuk mashinasi", "Gazel", "Fura / Tirkama", "Refrijerator", "Boshqa"}

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    connect_args={"check_same_thread": False} if IS_SQLITE else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ----------------------------------------------------------------------------
# Jadvallar
# ----------------------------------------------------------------------------

class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "mutx_users"

    id: Mapped[int] = mapped_column(primary_key=True)
    full_name: Mapped[str] = mapped_column(String(80))
    phone: Mapped[str] = mapped_column(String(20), unique=True, index=True)
    email: Mapped[Optional[str]] = mapped_column(String(254), unique=True, index=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    roles: Mapped[str] = mapped_column(String(40))  # "driver", "owner" yoki "driver,owner"
    verified: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TelegramRegistration(Base):
    __tablename__ = "mutx_telegram_registrations"
    challenge_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    phone: Mapped[str] = mapped_column(String(20), index=True)
    code_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    chat_id: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    verified_token_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    verified_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class EmailOTP(Base):
    __tablename__ = "mutx_email_otps"
    challenge_id: Mapped[str] = mapped_column(String(48), primary_key=True)
    phone: Mapped[str] = mapped_column(String(20), index=True)
    email: Mapped[str] = mapped_column(String(254), index=True)
    purpose: Mapped[str] = mapped_column(String(12))
    full_name: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    roles: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    attempts: Mapped[int] = mapped_column(Integer, default=0)


class Load(Base):
    __tablename__ = "mutx_loads"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"), index=True)
    driver_id: Mapped[Optional[int]] = mapped_column(ForeignKey("mutx_users.id"), index=True)
    cargo: Mapped[str] = mapped_column(String(60))
    tonna: Mapped[float] = mapped_column(Float)
    from_city: Mapped[str] = mapped_column(String(60))
    to_city: Mapped[str] = mapped_column(String(60))
    transport: Mapped[str] = mapped_column(String(30))
    price: Mapped[int] = mapped_column(Integer, default=0)
    note: Mapped[Optional[str]] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(12), default="new", index=True)  # new/accepted/done/cancelled
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    accepted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    pickup_lat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    pickup_lng: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    dropoff_lat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    dropoff_lng: Mapped[Optional[float]] = mapped_column(Float, nullable=True)


class AdminAccess(Base):
    __tablename__ = "mutx_admin_access"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"), unique=True, index=True)
    role: Mapped[str] = mapped_column(String(20))  # admin yoki superadmin
    permissions: Mapped[str] = mapped_column(String(1000), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("mutx_users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AdminInvite(Base):
    __tablename__ = "mutx_admin_invites"

    id: Mapped[int] = mapped_column(primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"))
    target_phone: Mapped[str] = mapped_column(String(20), index=True, default="")
    target_email: Mapped[str] = mapped_column(String(254), index=True, default="")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_by: Mapped[Optional[int]] = mapped_column(ForeignKey("mutx_users.id"), nullable=True)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AdminAudit(Base):
    __tablename__ = "mutx_admin_audit"

    id: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"), index=True)
    action: Mapped[str] = mapped_column(String(80))
    target_user_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    details: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Complaint(Base):
    __tablename__ = "mutx_complaints"

    id: Mapped[int] = mapped_column(primary_key=True)
    load_id: Mapped[int] = mapped_column(ForeignKey("mutx_loads.id"), index=True)
    reporter_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"), index=True)
    reason: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    admin_id: Mapped[Optional[int]] = mapped_column(ForeignKey("mutx_users.id"), nullable=True)
    decision: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    penalty_amount: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Rating(Base):
    __tablename__ = "mutx_ratings"
    __table_args__ = (UniqueConstraint("load_id", "rater_id", name="uq_rating_once"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    load_id: Mapped[int] = mapped_column(ForeignKey("mutx_loads.id"), index=True)
    rater_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"))
    rated_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"), index=True)
    rated_role: Mapped[str] = mapped_column(String(10))  # "driver" yoki "owner"
    score: Mapped[int] = mapped_column(Integer)
    comment: Mapped[Optional[str]] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


Base.metadata.create_all(engine)

# Mavjud bazaga lokatsiya ustunlarini qo‘shish.
def migrate_load_location_columns():
    from sqlalchemy import inspect, text
    existing = {c["name"] for c in inspect(engine).get_columns("mutx_loads")}
    with engine.begin() as connection:
        for name in ("pickup_lat", "pickup_lng", "dropoff_lat", "dropoff_lng"):
            if name not in existing:
                connection.execute(text(f"ALTER TABLE mutx_loads ADD COLUMN {name} FLOAT"))

migrate_load_location_columns()

def migrate_user_email_column():
    from sqlalchemy import inspect, text
    columns = {c["name"] for c in inspect(engine).get_columns("mutx_users")}
    with engine.begin() as connection:
        if "email" not in columns:
            connection.execute(text("ALTER TABLE mutx_users ADD COLUMN email VARCHAR(254)"))
        connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_mutx_users_email ON mutx_users (email)"))

migrate_user_email_column()

def migrate_admin_invite_target_columns():
    from sqlalchemy import inspect, text
    columns = {c["name"] for c in inspect(engine).get_columns("mutx_admin_invites")}
    with engine.begin() as connection:
        if "target_phone" not in columns:
            connection.execute(text("ALTER TABLE mutx_admin_invites ADD COLUMN target_phone VARCHAR(20) NOT NULL DEFAULT ''"))
        if "target_email" not in columns:
            connection.execute(text("ALTER TABLE mutx_admin_invites ADD COLUMN target_email VARCHAR(254) NOT NULL DEFAULT ''"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_mutx_admin_invites_target_phone ON mutx_admin_invites (target_phone)"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_mutx_admin_invites_target_email ON mutx_admin_invites (target_email)"))

migrate_admin_invite_target_columns()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ----------------------------------------------------------------------------
# Parol va token
# ----------------------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$" + salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_hex, hash_hex = stored.split("$")
        digest = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2 ** 14, r=8, p=1, dklen=32
        )
        return hmac.compare_digest(digest.hex(), hash_hex)
    except Exception:
        return False


DUMMY_HASH = hash_password("mutx-dummy-password")


def make_token(user_id: int) -> str:
    payload = {
        "sub": str(user_id), "iat": utcnow(),
        "exp": utcnow() + timedelta(days=TOKEN_DAYS),
        "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
        "jti": secrets.token_urlsafe(16),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


bearer = HTTPBearer(auto_error=False)


def current_user(
    cred: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if cred is None:
        raise HTTPException(status_code=401, detail="Avval tizimga kiring")
    try:
        data = jwt.decode(
            cred.credentials, SECRET_KEY, algorithms=["HS256"],
            issuer=JWT_ISSUER, audience=JWT_AUDIENCE,
            options={"require": ["sub", "iat", "exp", "iss", "aud", "jti"]},
        )
        user = db.get(User, int(data["sub"]))
    except Exception:
        raise HTTPException(status_code=401, detail="Sessiya tugagan, qayta kiring")
    if user is None:
        raise HTTPException(status_code=401, detail="Foydalanuvchi topilmadi")
    # Faol bloklangan akkauntlar barcha mavjud tokenlarda ham ishlaydi.
    block_model = globals().get("UserBlock")
    if block_model is not None:
        active_block = db.scalar(
            select(block_model).where(
                block_model.user_id == user.id,
                block_model.active.is_(True),
                or_(block_model.expires_at.is_(None), block_model.expires_at > utcnow()),
            )
        )
        if active_block is not None:
            raise HTTPException(status_code=403, detail="Akkauntingiz vaqtincha yoki doimiy bloklangan. Sabab: " + active_block.reason)
    return user


# Kirishda ketma-ket xato urinishlarini cheklash (xotirada)
FAILED_LOGINS = {}
MAX_FAILS = 5
WINDOW_SECONDS = 15 * 60


def check_throttle(phone: str) -> None:
    now = time.time()
    recent = [t for t in FAILED_LOGINS.get(phone, []) if now - t < WINDOW_SECONDS]
    FAILED_LOGINS[phone] = recent
    if len(recent) >= MAX_FAILS:
        raise HTTPException(
            status_code=429,
            detail="Juda ko'p xato urinish. 15 daqiqadan keyin qayta urinib ko'ring.",
        )


def record_fail(phone: str) -> None:
    FAILED_LOGINS.setdefault(phone, []).append(time.time())


# ----------------------------------------------------------------------------
# Yordamchi funksiyalar
# ----------------------------------------------------------------------------

def role_list(user: User) -> List[str]:
    return [r for r in user.roles.split(",") if r]


def require_role(user: User, role: str) -> None:
    if role not in role_list(user):
        nom = "haydovchi" if role == "driver" else "yuk egasi"
        raise HTTPException(status_code=403, detail="Bu amal faqat " + nom + " uchun.")


def admin_access(user: User, db: Session) -> Optional[AdminAccess]:
    return db.scalar(
        select(AdminAccess).where(AdminAccess.user_id == user.id, AdminAccess.active.is_(True))
    )


def require_admin(user: User, db: Session, permission: Optional[str] = None) -> AdminAccess:
    access = admin_access(user, db)
    if access is None:
        raise HTTPException(status_code=403, detail="Admin ruxsati talab qilinadi")
    if access.role == "superadmin":
        return access
    permissions = [p for p in access.permissions.split(",") if p]
    if permission and permission not in permissions:
        raise HTTPException(status_code=403, detail="Bu amal uchun ruxsatingiz yo'q")
    return access


def user_public(user: User) -> dict:
    return {
        "id": user.id,
        "full_name": user.full_name,
        "phone": user.phone,
        "email": user.email,
        "roles": role_list(user),
        "verified": user.verified,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }
def load_public(load: Load, viewer_id: int) -> dict:
    fee_each = round(load.tonna * FEE_PER_TONNA)
    if load.owner_id == viewer_id:
        my_role = "owner"
    elif load.driver_id == viewer_id:
        my_role = "driver"
    else:
        my_role = None
    can_view_location = (
        load.owner_id == viewer_id
        or (load.driver_id == viewer_id and load.status in ("accepted", "done"))
    )
    return {
        "id": load.id,
        "cargo": load.cargo,
        "tonna": load.tonna,
        "from_city": load.from_city,
        "to_city": load.to_city,
        "transport": load.transport,
        "price": load.price,
        "note": load.note,
        "status": load.status,
        "created_at": load.created_at.isoformat() if load.created_at else None,
        "accepted_at": load.accepted_at.isoformat() if load.accepted_at else None,
        "confirmation_deadline": (
            (load.accepted_at + timedelta(minutes=60)).isoformat()
            if load.accepted_at and load.status == "pending" else None
        ),
        "fee_each": fee_each,
        "fee_total": fee_each * 2,
        "my_role": my_role,
        "pickup_lat": load.pickup_lat if can_view_location else None,
        "pickup_lng": load.pickup_lng if can_view_location else None,
        "dropoff_lat": load.dropoff_lat if can_view_location else None,
        "dropoff_lng": load.dropoff_lng if can_view_location else None,
    }


# ----------------------------------------------------------------------------
# Ilova
# ----------------------------------------------------------------------------

# Ishlab chiqarish muhitida interaktiv API hujjatlarini ommaga ko'rsatmaymiz.
# Lokal ishlab chiqishda /docs va /openapi.json saqlanadi.
IS_PRODUCTION = bool(os.getenv("RENDER"))
app = FastAPI(
    title="YUKNOVA API",
    docs_url=None if IS_PRODUCTION else "/docs",
    redoc_url=None if IS_PRODUCTION else "/redoc",
    openapi_url=None if IS_PRODUCTION else "/openapi.json",
)

if os.getenv("RENDER"):
    app.add_middleware(HTTPSRedirectMiddleware)

@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(self)"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    # Faqat frontend/API ishlatadigan HTTP metodlari va sarlavhalari.
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.get("/admin/me")
def admin_me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    access = require_admin(user, db)
    return {
        "role": access.role,
        "permissions": (["*"] if access.role == "superadmin" else [p for p in access.permissions.split(",") if p]),
        "active": access.active,
    }

@app.get("/admin/overview")
def admin_overview(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db)
    expire_pending_loads(db)
    day_start = datetime.now(timezone(timedelta(hours=5))).replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
    return {
        "users_today": db.scalar(select(func.count()).select_from(User).where(User.created_at >= day_start)) or 0,
        "loads_pending": db.scalar(select(func.count()).select_from(Load).where(Load.status == "pending")) or 0,
        "users_total": db.scalar(select(func.count()).select_from(User)) or 0,
        "loads_total": db.scalar(select(func.count()).select_from(Load)) or 0,
        "loads_new": db.scalar(select(func.count()).select_from(Load).where(Load.status == "new")) or 0,
        "loads_active": db.scalar(select(func.count()).select_from(Load).where(Load.status == "accepted")) or 0,
        "complaints_open": db.scalar(select(func.count()).select_from(Complaint).where(Complaint.status == "open")) or 0,
    }


@app.get("/admin/loads")
def admin_loads(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db, "loads.read")
    expire_pending_loads(db)
    rows = db.scalars(select(Load).order_by(Load.id.desc()).limit(200))
    result = []
    for item in rows:
        owner = db.get(User, item.owner_id)
        driver = db.get(User, item.driver_id) if item.driver_id else None
        result.append({
            "id": item.id, "cargo": item.cargo, "tonna": item.tonna,
            "from_city": item.from_city, "to_city": item.to_city,
            "transport": item.transport, "price": item.price, "status": item.status,
            "owner_id": item.owner_id, "driver_id": item.driver_id, "note": item.note,
            "accepted_at": item.accepted_at.isoformat() if item.accepted_at else None,
            "owner": owner.full_name if owner else "Noma'lum",
            "driver": driver.full_name if driver else None,
            "created_at": item.created_at.isoformat() if item.created_at else None,
        })
    return result


class AdminSetupIn(BaseModel):
    setup_key: str


@app.post("/setup/admin")
def setup_admin(
    data: AdminSetupIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    # Birinchi oddiy admin faqat server Environment'dagi maxfiy kalit
    # va ADMIN_PHONE bilan mos akkauntga beriladi. Ochiq ro'yxatdan o'tish yo'q.
    expected_key = os.getenv("ADMIN_SETUP_KEY", "").strip()
    expected_phone = os.getenv("ADMIN_PHONE", "").strip()
    if not expected_key or not expected_phone:
        raise HTTPException(status_code=503, detail="Admin sozlamalari serverda hali kiritilmagan")
    if not hmac.compare_digest(data.setup_key, expected_key):
        raise HTTPException(status_code=403, detail="Sozlash kaliti noto'g'ri")
    if user.phone != expected_phone:
        raise HTTPException(status_code=403, detail="Bu akkaunt admin uchun belgilangan emas")
    if db.scalar(select(AdminAccess).where(AdminAccess.active.is_(True))):
        raise HTTPException(status_code=409, detail="Admin allaqachon sozlangan")
    permissions = ",".join(sorted(ALLOWED_ADMIN_PERMISSIONS))
    access = AdminAccess(
        user_id=user.id,
        role="superadmin",
        permissions="*",
        active=True,
        created_by=user.id,
    )
    db.add(access)
    db.add(AdminAudit(actor_id=user.id, action="admin_bootstrap", target_user_id=user.id))
    db.commit()
    return {"success": True, "role": "superadmin", "permissions": ["*"]}


@app.get("/admin/users")
def admin_users(
    q: Optional[str] = None,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    access = require_admin(user, db, "users.read")
    stmt = select(User)
    if q and q.strip():
        term = "%" + q.strip().lower() + "%"
        stmt = stmt.where(or_(func.lower(User.full_name).like(term), User.phone.like("%" + q.strip() + "%"), User.id == (int(q) if q.isdigit() else -1)))
    users = list(db.scalars(stmt.order_by(User.id.desc()).limit(200)))
    ratings = {uid: (round(float(avg), 1), count) for uid, avg, count in db.execute(
        select(Rating.rated_id, func.avg(Rating.score), func.count(Rating.id)).group_by(Rating.rated_id))}
    blocked = set(db.scalars(select(UserBlock.user_id).where(
        UserBlock.active.is_(True), or_(UserBlock.expires_at.is_(None), UserBlock.expires_at > utcnow()))))
    return [
        {
            "id": item.id,
            "full_name": item.full_name,
            "phone": item.phone if access.role == "superadmin" else item.phone[:4] + "****" + item.phone[-2:],
            "roles": role_list(item),
            "verified": item.verified,
            "rating": ratings.get(item.id, (None, 0))[0],
            "rating_count": ratings.get(item.id, (None, 0))[1],
            "blocked": item.id in blocked,
            "created_at": item.created_at.isoformat() if item.created_at else None,
            "admin_role": (
                admin_access(item, db).role if admin_access(item, db) else None
            ),
        }
        for item in users
    ]


ALLOWED_ADMIN_PERMISSIONS = {
    "users.read", "users.manage", "loads.read", "loads.manage",
    "complaints.manage", "finance.read",
}


class AdminInviteCreateIn(BaseModel):
    phone: str = Field(min_length=13, max_length=13)
    email: str = Field(min_length=6, max_length=254)


class AdminInviteRedeemIn(BaseModel):
    code: str = Field(min_length=16, max_length=16)


def invite_hash(code: str) -> str:
    return hashlib.sha256(("YUKNOVA_ADMIN_INVITE:" + code.upper() + SECRET_KEY).encode()).hexdigest()


@app.post("/admin/invites")
def create_admin_invite(
    data: AdminInviteCreateIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    access = require_admin(user, db)
    if access.role != "superadmin":
        raise HTTPException(status_code=403, detail="Admin kodini faqat asosiy Admin yaratadi")
    phone = data.phone.strip()
    email = data.email.strip().lower()
    if not PHONE_RE.fullmatch(phone):
        raise HTTPException(status_code=422, detail="Telefon +998XXXXXXXXX formatida bo‘lishi kerak")
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise HTTPException(status_code=422, detail="Gmail manzili noto‘g‘ri")
    if not email.endswith("@gmail.com"):
        raise HTTPException(status_code=422, detail="Faqat Gmail manzilini kiriting")
    existing_user = db.scalar(select(User).where(or_(User.phone == phone, func.lower(User.email) == email)))
    if existing_user:
        if existing_user.phone != phone or (existing_user.email or "").lower() != email:
            raise HTTPException(status_code=409, detail="Bu telefon yoki Gmail boshqa akkauntga biriktirilgan")
        existing_access = admin_access(existing_user, db)
        if existing_access and existing_access.active:
            raise HTTPException(status_code=409, detail="Bu foydalanuvchi allaqachon Admin")
    pending = db.scalar(select(AdminInvite).where(
        AdminInvite.active.is_(True),
        AdminInvite.used_by.is_(None),
        AdminInvite.target_phone == phone,
        AdminInvite.target_email == email,
    ))
    if pending:
        raise HTTPException(status_code=409, detail="Bu odam uchun hali faol taklif kodi mavjud")
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(16))
    invite = AdminInvite(
        code_hash=invite_hash(code),
        created_by=user.id,
        target_phone=phone,
        target_email=email,
        expires_at=utcnow() + timedelta(hours=1),
        active=True,
    )
    db.add(invite)
    db.add(AdminAudit(actor_id=user.id, action="admin_invite_created", details="1 soatlik taklif kodi"))
    db.commit()
    db.refresh(invite)
    return {"success": True, "id": invite.id, "code": code, "expires_at": invite.expires_at.isoformat()}


@app.get("/admin/invites")
def list_admin_invites(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    access = require_admin(user, db)
    if access.role != "superadmin":
        raise HTTPException(status_code=403, detail="Faqat asosiy Admin kodlarni boshqaradi")
    rows = db.scalars(select(AdminInvite).order_by(AdminInvite.id.desc()).limit(100))
    now = utcnow()
    result = []
    for item in rows:
        expiry = item.expires_at if item.expires_at.tzinfo else item.expires_at.replace(tzinfo=timezone.utc)
        state = "ishlatilgan" if item.used_by else ("bekor qilingan" if not item.active else ("muddati tugagan" if expiry < now else "faol"))
        result.append({"id": item.id, "phone": item.target_phone, "email": item.target_email, "status": state, "expires_at": item.expires_at.isoformat(), "used_by": item.used_by})
    return result


@app.delete("/admin/invites/{invite_id}")
def revoke_admin_invite(
    invite_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    access = require_admin(user, db)
    if access.role != "superadmin":
        raise HTTPException(status_code=403, detail="Faqat asosiy Admin kodni bekor qiladi")
    invite = db.get(AdminInvite, invite_id)
    if invite is None:
        raise HTTPException(status_code=404, detail="Taklif kodi topilmadi")
    invite.active = False
    db.add(AdminAudit(actor_id=user.id, action="admin_invite_revoked", details=f"Taklif #{invite.id}"))
    db.commit()
    return {"success": True, "message": "Kod bekor qilindi"}


@app.post("/admin/invites/redeem")
def redeem_admin_invite(
    data: AdminInviteRedeemIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    existing = admin_access(user, db)
    if existing and existing.active:
        raise HTTPException(status_code=409, detail="Sizda Admin huquqi allaqachon mavjud")
    code = data.code.strip().upper()
    invite = db.scalar(select(AdminInvite).where(AdminInvite.code_hash == invite_hash(code)))
    if invite is None or not invite.active or invite.used_by is not None:
        raise HTTPException(status_code=403, detail="Kod noto'g'ri yoki ishlatilgan")
    expiry = invite.expires_at if invite.expires_at.tzinfo else invite.expires_at.replace(tzinfo=timezone.utc)
    if expiry < utcnow():
        invite.active = False
        db.commit()
        raise HTTPException(status_code=410, detail="Kodning amal qilish muddati tugagan")
    if user.phone != invite.target_phone or (user.email or "").strip().lower() != invite.target_email:
        raise HTTPException(status_code=403, detail="Bu kod boshqa telefon va Gmail manzili uchun yaratilgan")
    invite.active = False
    invite.used_by = user.id
    invite.used_at = utcnow()
    granted = ALLOWED_ADMIN_PERMISSIONS - {"finance.read"}  # moliya faqat Super Admin uchun
    permissions = ",".join(sorted(granted))
    if existing is None:
        existing = AdminAccess(user_id=user.id, role="admin", permissions=permissions, active=True, created_by=invite.created_by)
        db.add(existing)
    else:
        existing.role = "admin"
        existing.permissions = permissions
        existing.active = True
        existing.created_by = invite.created_by
    db.add(AdminAudit(actor_id=invite.created_by, action="admin_invite_used", target_user_id=user.id, details=f"Taklif #{invite.id}"))
    db.commit()
    return {"success": True, "role": "admin", "permissions": sorted(granted)}


@app.get("/admin/managed-admins")
def managed_admins(user: User = Depends(current_user), db: Session = Depends(get_db)):
    access = require_admin(user, db)
    if access.role != "superadmin":
        raise HTTPException(status_code=403, detail="Faqat asosiy Admin boshqaradi")
    rows = db.scalars(select(AdminAccess).where(AdminAccess.active.is_(True), AdminAccess.role == "admin").order_by(AdminAccess.id.desc()))
    result = []
    for item in rows:
        target = db.get(User, item.user_id)
        if target:
            result.append({"user_id": target.id, "full_name": target.full_name, "phone": target.phone, "email": target.email or ""})
    return result


@app.delete("/admin/managed-admins/{target_user_id}")
def revoke_managed_admin(target_user_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    access = require_admin(user, db)
    if access.role != "superadmin":
        raise HTTPException(status_code=403, detail="Faqat asosiy Admin vakolatni bekor qiladi")
    target_access = db.scalar(select(AdminAccess).where(AdminAccess.user_id == target_user_id, AdminAccess.role == "admin"))
    if target_access is None:
        raise HTTPException(status_code=404, detail="Admin topilmadi")
    target_access.active = False
    db.add(AdminAudit(actor_id=user.id, action="admin_revoked", target_user_id=target_user_id))
    db.commit()
    return {"success": True, "message": "Admin huquqi bekor qilindi"}


class ComplaintIn(BaseModel):
    load_id: int
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=500)]


class ComplaintDecisionIn(BaseModel):
    decision: Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=500)]
    penalty_amount: int = Field(default=0, ge=0, le=100_000_000)
    status: str = "resolved"


@app.post("/complaints")
def create_complaint(
    data: ComplaintIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    load = db.get(Load, data.load_id)
    reason = data.reason.strip()
    if load is None or user.id not in (load.owner_id, load.driver_id):
        raise HTTPException(status_code=404, detail="Buyurtma topilmadi")
    if load.status not in ("accepted", "done", "cancelled"):
        raise HTTPException(status_code=409, detail="Shikoyat faqat boshlangan buyurtma bo'yicha yuboriladi")
    if not 5 <= len(reason) <= 500:
        raise HTTPException(status_code=400, detail="Sabab 5 dan 500 belgigacha bo'lsin")
    existing = db.scalar(select(Complaint).where(
        Complaint.load_id == load.id,
        Complaint.reporter_id == user.id,
        Complaint.status == "open",
    ))
    if existing:
        raise HTTPException(status_code=409, detail="Bu buyurtma bo'yicha ochiq shikoyatingiz bor")
    complaint = Complaint(load_id=load.id, reporter_id=user.id, reason=reason)
    db.add(complaint)
    db.commit()
    db.refresh(complaint)
    return {"success": True, "complaint_id": complaint.id, "status": complaint.status}


@app.get("/admin/complaints")
def admin_complaints(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    require_admin(user, db, "complaints.manage")
    rows = db.scalars(select(Complaint).order_by(Complaint.id.desc()).limit(200))
    return [{
        "id": c.id, "load_id": c.load_id, "reporter_id": c.reporter_id,
        "reason": c.reason, "status": c.status, "admin_id": c.admin_id,
        "decision": c.decision, "penalty_amount": c.penalty_amount,
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "resolved_at": c.resolved_at.isoformat() if c.resolved_at else None,
    } for c in rows]


@app.post("/admin/complaints/{complaint_id}/decision")
def decide_complaint(
    complaint_id: int,
    data: ComplaintDecisionIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    require_admin(user, db, "complaints.manage")
    complaint = db.get(Complaint, complaint_id)
    if complaint is None:
        raise HTTPException(status_code=404, detail="Shikoyat topilmadi")
    decision = data.decision.strip()
    if not 5 <= len(decision) <= 500:
        raise HTTPException(status_code=400, detail="Qaror 5 dan 500 belgigacha bo'lsin")
    if data.penalty_amount < 0 or data.penalty_amount > 100_000_000:
        raise HTTPException(status_code=400, detail="Jarima miqdori noto'g'ri")
    if data.status not in ("resolved", "rejected"):
        raise HTTPException(status_code=400, detail="Holat resolved yoki rejected bo'lishi kerak")
    if complaint.status != "open":
        raise HTTPException(status_code=409, detail="Bu shikoyat avval ko'rib chiqilgan")
    complaint.status = data.status
    complaint.admin_id = user.id
    complaint.decision = decision
    complaint.penalty_amount = data.penalty_amount
    complaint.resolved_at = utcnow()
    db.add(AdminAudit(
        actor_id=user.id, action="complaint_decided",
        target_user_id=complaint.reporter_id,
        details=f"complaint={complaint.id}; status={data.status}; penalty={data.penalty_amount}",
    ))
    db.commit()
    return {"success": True, "complaint_id": complaint.id, "status": complaint.status,
            "penalty_amount": complaint.penalty_amount}


# ---------------------------- YUKNOVA AI yordamchisi ---------------------------
AI_SYSTEM_PROMPT = """
Siz YUKNOVA logistika platformasining rasmiy AI yordamchisisiz.
Faqat YUKNOVA xizmatlari: ro'yxatdan o'tish, haydovchi/yuk egasi, yuk joylash,
buyurtma qabul qilish, tariflar, admin va shikoyatlar haqida o'zbek tilida
aniq va xushmuomala javob bering. YUKNOVA qoidalarida noma'lum bo'lgan narsani
to'qib chiqarmang; "bu masalani admin tasdiqlashi kerak" deb ayting.
Har bir tomon uchun xizmat haqi 1 tonnaga 10 000 so'm deb tushuntiring.
Parol, SMS-kod, karta raqami, CVV, API kalit yoki pasport ma'lumotlarini
so'ramang. To'lovni bajarmang, jarima tayinlamang, admin vakolatini bermang.
Huquqiy, moliyaviy yoki xavfsizlik bo'yicha yakuniy qaror chiqarmang.
AI ekaningizni yashirmang. Kerak bo'lsa admin/operatorga murojaat qilishni tavsiya qiling.
"""


class AIChatIn(BaseModel):
    message: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


@app.post("/ai/chat")
async def ai_chat(data: AIChatIn, user: User = Depends(current_user)):
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise HTTPException(
            status_code=503,
            detail="AI hozircha ulanmagan. Render Environment bo'limiga OPENAI_API_KEY qo'shilishi kerak.",
        )
    try:
        client = AsyncOpenAI(api_key=api_key, timeout=25.0, max_retries=1)
        response = await client.responses.create(
            model=os.getenv("OPENAI_MODEL", "gpt-5.5"),
            instructions=AI_SYSTEM_PROMPT,
            input=f"Foydalanuvchi roli: {','.join(role_list(user))}. Savol: {data.message}",
            max_output_tokens=500,
            store=False,
        )
        answer = (response.output_text or "").strip()
        if not answer:
            raise HTTPException(status_code=502, detail="AI javobi bo'sh qaytdi. Qayta urinib ko'ring.")
        return {"answer": answer, "assistant": "YUKNOVA AI"}
    except HTTPException:
        raise
    except Exception as exc:
        # Render Logs'da xato turi va OpenAI statusi ko'rinadi; maxfiy kalit logga yozilmaydi.
        logger.exception(
            "YUKNOVA AI request failed (type=%s, status=%s, code=%s)",
            type(exc).__name__,
            getattr(exc, "status_code", None),
            getattr(exc, "code", None),
        )
        raise HTTPException(status_code=502, detail="AI xizmatida vaqtinchalik xatolik. Render Logs orqali tekshirilmoqda.")


@app.get("/health")
def health():
    try:
        with engine.connect() as connection:
            connection.execute(select(1))
        return {"status": "ok", "database": "sqlite" if IS_SQLITE else "postgresql"}
    except Exception:
        logger.exception("YUKNOVA database health check failed")
        raise HTTPException(status_code=503, detail="Ma'lumotlar bazasiga ulanishda xatolik")


# ---------------------------- Ro'yxatdan o'tish / kirish --------------------

class RegisterIn(BaseModel):
    full_name: str
    phone: str
    password: str
    roles: List[str]
    verification_token: Optional[str] = None


class LoginIn(BaseModel):
    phone: str
    password: str




# Telegram OTP polling; bot token is read only from server environment.
TELEGRAM_BOT_ENABLED = os.getenv("TELEGRAM_BOT_ENABLED", "false").strip().lower() == "true"
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_BOT_USERNAME = os.getenv("TELEGRAM_BOT_USERNAME", "YUKNOVA_verify_bot").strip().lstrip("@")
_telegram_offset = 0
_telegram_thread_started = False

def _tg_call(method: str, payload: dict, timeout: int = 35):
    if not TELEGRAM_BOT_TOKEN:
        raise RuntimeError("Telegram bot token is not configured")
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/{method}"
    body = urllib.parse.urlencode({k: json.dumps(v) if isinstance(v, (dict, list)) else str(v) for k, v in payload.items()}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    if not data.get("ok"):
        raise RuntimeError("Telegram API request failed")
    return data.get("result")

def _phone_digits(value: str) -> str:
    digits = re.sub(r"\D", "", value or "")
    if len(digits) == 9:
        digits = "998" + digits
    return digits

def _telegram_send(chat_id: str, text: str, reply_markup=None):
    payload = {"chat_id": chat_id, "text": text}
    if reply_markup:
        payload["reply_markup"] = reply_markup
    _tg_call("sendMessage", payload, timeout=15)

def _handle_telegram_update(update: dict):
    message = update.get("message") or {}
    chat_id = str((message.get("chat") or {}).get("id", ""))
    sender = message.get("from") or {}
    if not chat_id:
        return
    text = (message.get("text") or "").strip()
    if text.startswith("/start"):
        parts = text.split(maxsplit=1)
        if len(parts) != 2 or not re.fullmatch(r"[A-Za-z0-9_-]{20,40}", parts[1]):
            _telegram_send(chat_id, "YUKNOVA tasdiqlashini saytdan boshlang. Saytdagi Telegram tugmasini bosing.")
            return
        db = SessionLocal()
        try:
            pending = db.get(TelegramRegistration, parts[1])
            expiry = pending.expires_at if pending and pending.expires_at.tzinfo else (pending.expires_at.replace(tzinfo=timezone.utc) if pending else None)
            if not pending or expiry < utcnow():
                _telegram_send(chat_id, "Tasdiqlash havolasi eskirgan. Saytga qaytib, qayta urinib ko'ring.")
                return
            pending.chat_id = chat_id
            pending.code_hash = None
            pending.verified_token_hash = None
            db.commit()
            markup = {"keyboard": [[{"text": "📱 Telefon raqamimni ulashish", "request_contact": True}]], "resize_keyboard": True, "one_time_keyboard": True}
            _telegram_send(chat_id, "YUKNOVA ro'yxatdan o'tishini tasdiqlash uchun pastdagi tugmani bosing. Telegram kontakt raqamingiz saytdagi raqam bilan mos bo'lishi kerak.", markup)
        finally:
            db.close()
        return
    contact = message.get("contact")
    if contact:
        if str(contact.get("user_id", "")) != str(sender.get("id", "")):
            _telegram_send(chat_id, "Iltimos, faqat o'zingizning telefon kontaktingizni ulashing.")
            return
        db = SessionLocal()
        try:
            pending = db.scalar(select(TelegramRegistration).where(TelegramRegistration.chat_id == chat_id).order_by(TelegramRegistration.expires_at.desc()))
            expiry = pending.expires_at if pending and pending.expires_at.tzinfo else (pending.expires_at.replace(tzinfo=timezone.utc) if pending else None)
            if not pending or expiry < utcnow():
                _telegram_send(chat_id, "Faol tasdiqlash so'rovi topilmadi. Saytdan qayta boshlang.")
                return
            if _phone_digits(contact.get("phone_number", "")) != _phone_digits(pending.phone):
                _telegram_send(chat_id, "Telegram kontakt raqami saytdagi raqam bilan mos emas. To'g'ri raqam bilan qayta urinib ko'ring.")
                return
            code = f"{secrets.randbelow(1000000):06d}"
            pending.code_hash = hashlib.sha256((pending.challenge_id + code + SECRET_KEY).encode()).hexdigest()
            pending.expires_at = utcnow() + timedelta(minutes=5)
            pending.attempts = 0
            db.commit()
            _telegram_send(chat_id, f"YUKNOVA tasdiqlash kodingiz: {code}\nKod 5 daqiqa amal qiladi. Uni hech kimga bermang.", {"remove_keyboard": True})
        finally:
            db.close()

def _telegram_poll_loop():
    global _telegram_offset
    while True:
        try:
            updates = _tg_call("getUpdates", {"offset": _telegram_offset, "timeout": 25, "allowed_updates": ["message"]}, timeout=35) or []
            for item in updates:
                _telegram_offset = max(_telegram_offset, int(item.get("update_id", 0)) + 1)
                try:
                    _handle_telegram_update(item)
                except Exception:
                    logger.exception("Telegram update handling failed")
        except Exception:
            logger.exception("Telegram polling failed; retrying")
            time.sleep(5)

@app.on_event("startup")
def start_telegram_polling():
    global _telegram_thread_started
    if TELEGRAM_BOT_ENABLED and TELEGRAM_BOT_TOKEN and not _telegram_thread_started:
        try:
            _tg_call("deleteWebhook", {"drop_pending_updates": False}, timeout=10)
        except Exception:
            logger.exception("Could not prepare Telegram polling")
        threading.Thread(target=_telegram_poll_loop, daemon=True, name="yuknova-telegram-poll").start()
        _telegram_thread_started = True

class TelegramStartIn(BaseModel):
    phone: str

class TelegramVerifyIn(BaseModel):
    challenge_id: str
    phone: str
    code: str

@app.post("/telegram/register/start")
def telegram_register_start(data: TelegramStartIn, db: Session = Depends(get_db)):
    phone = data.phone.strip()
    if not PHONE_RE.fullmatch(phone):
        raise HTTPException(status_code=400, detail="Telefon raqam +998 formatida bo'lishi kerak")
    if not TELEGRAM_BOT_ENABLED or not TELEGRAM_BOT_TOKEN:
        raise HTTPException(status_code=503, detail="Telegram tasdiqlashi hozircha vaqtincha o‘chirilgan")
    if db.scalar(select(User).where(User.phone == phone)):
        raise HTTPException(status_code=409, detail="Bu telefon raqam allaqachon ro'yxatdan o'tgan")
    for item in db.scalars(select(TelegramRegistration).where(TelegramRegistration.phone == phone)):
        db.delete(item)
    challenge = secrets.token_urlsafe(18)
    db.add(TelegramRegistration(challenge_id=challenge, phone=phone, expires_at=utcnow()+timedelta(minutes=10), attempts=0))
    db.commit()
    return {"challenge_id": challenge, "telegram_url": f"https://t.me/{TELEGRAM_BOT_USERNAME}?start={challenge}", "expires_in": 600}

@app.post("/telegram/register/verify")
def telegram_register_verify(data: TelegramVerifyIn, db: Session = Depends(get_db)):
    pending = db.get(TelegramRegistration, data.challenge_id)
    if not pending or pending.phone != data.phone:
        raise HTTPException(status_code=400, detail="Tasdiqlash so'rovi topilmadi. Qayta boshlang.")
    expiry = pending.expires_at if pending.expires_at.tzinfo else pending.expires_at.replace(tzinfo=timezone.utc)
    if expiry < utcnow() or not pending.code_hash:
        raise HTTPException(status_code=400, detail="Kod hali yuborilmadi yoki muddati tugadi")
    if pending.attempts >= 5:
        raise HTTPException(status_code=429, detail="Urinishlar soni tugadi. Qayta kod oling.")
    expected = hashlib.sha256((pending.challenge_id + data.code + SECRET_KEY).encode()).hexdigest()
    if not re.fullmatch(r"[0-9]{6}", data.code) or not hmac.compare_digest(expected, pending.code_hash):
        pending.attempts += 1
        db.commit()
        raise HTTPException(status_code=400, detail="Tasdiqlash kodi noto'g'ri")
    ticket = secrets.token_urlsafe(32)
    pending.verified_token_hash = hashlib.sha256(ticket.encode()).hexdigest()
    pending.verified_until = utcnow() + timedelta(minutes=10)
    db.commit()
    return {"verified": True, "verification_token": ticket}



# Email OTP delivery via Resend API (HTTPS)
RESEND_API_KEY = os.getenv("RESEND_API_KEY", "").strip()
RESEND_FROM_EMAIL = os.getenv("RESEND_FROM_EMAIL", "YUKNOVA <onboarding@resend.dev>").strip()
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")

class EmailOTPStartIn(BaseModel):
    phone: str
    email: str
    purpose: str
    full_name: Optional[str] = None
    roles: Optional[List[str]] = None

class EmailOTPVerifyIn(BaseModel):
    challenge_id: str
    code: str

def send_yuknova_email_code(recipient: str, code: str):
    if not RESEND_API_KEY:
        raise HTTPException(status_code=503, detail="Email yuborish sozlanmagan. Render Environment'da RESEND_API_KEY ni kiriting.")
    payload = {
        "from": RESEND_FROM_EMAIL,
        "to": [recipient],
        "subject": "YUKNOVA tasdiqlash kodi",
        "text": (
            f"YUKNOVA tasdiqlash kodingiz: {code}\\n\\n"
            "Kod 5 daqiqa amal qiladi. Uni hech kimga bermang. "
            "Agar bu so‘rovni Siz boshlamagan bo‘lsangiz, xatni e’tiborsiz qoldiring."
        ),
    }
    request = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {RESEND_API_KEY}",
            "Content-Type": "application/json",
            "User-Agent": "YUKNOVA-API",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            result = json.loads(response.read().decode("utf-8"))
        if not result.get("id"):
            logger.error("Resend API returned no email id: %s", result)
            raise HTTPException(status_code=502, detail="Email xizmati xat yuborganini tasdiqlamadi.")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:1000]
        logger.error("YUKNOVA Resend API error %s: %s", exc.code, detail)
        raise HTTPException(status_code=502, detail="Resend email yuborishni rad etdi. Domen va API kalitini tekshiring.")
    except HTTPException:
        raise
    except Exception:
        logger.exception("YUKNOVA Resend email delivery failed")
        raise HTTPException(status_code=502, detail="Email xizmatiga ulanib bo‘lmadi. Render Logs ni tekshiring.")


@app.post("/email/otp/start")
def email_otp_start(data: EmailOTPStartIn, db: Session = Depends(get_db)):
    phone, email, purpose = data.phone.strip(), data.email.strip().lower(), data.purpose.strip().lower()
    if not PHONE_RE.fullmatch(phone):
        raise HTTPException(status_code=400, detail="Telefon raqam +998 formatida bo‘lishi kerak")
    if not EMAIL_RE.fullmatch(email) or len(email) > 254 or not email.endswith(("@gmail.com", "@googlemail.com")):
        raise HTTPException(status_code=400, detail="Faqat to‘g‘ri Gmail manzilini kiriting")
    if purpose not in {"register", "login"}:
        raise HTTPException(status_code=400, detail="Noto‘g‘ri amal turi")
    user = db.scalar(select(User).where(User.phone == phone))
    if purpose == "register":
        if user:
            raise HTTPException(status_code=409, detail="Bu telefon raqam allaqachon ro‘yxatdan o‘tgan")
        if db.scalar(select(User).where(User.email == email)):
            raise HTTPException(status_code=409, detail="Bu Gmail boshqa akkauntga ulangan")
        full_name = (data.full_name or "").strip()
        if not 2 <= len(full_name) <= 80:
            raise HTTPException(status_code=400, detail="Ism va familiyani to‘g‘ri kiriting")
        roles = []
        for role in data.roles or []:
            normalized = ROLE_ALIASES.get(role.strip().lower())
            if normalized and normalized not in roles:
                roles.append(normalized)
        if not roles:
            raise HTTPException(status_code=400, detail="Haydovchi yoki yuk egasi rolini tanlang")
    else:
        if not user or not user.email:
            raise HTTPException(status_code=409, detail="Bu akkauntga Gmail hali biriktirilmagan. Yordam xizmatiga murojaat qiling.")
        if user.email.lower() != email:
            raise HTTPException(status_code=401, detail="Telefon raqam va Gmail mos kelmadi")
        full_name, roles = None, []
    recent = db.scalar(select(EmailOTP).where(EmailOTP.email == email).order_by(EmailOTP.created_at.desc()))
    if recent:
        created = recent.created_at if recent.created_at.tzinfo else recent.created_at.replace(tzinfo=timezone.utc)
        if (utcnow() - created).total_seconds() < 60:
            raise HTTPException(status_code=429, detail="Yangi kod yuborishdan oldin 60 soniya kuting")
    for old in db.scalars(select(EmailOTP).where(EmailOTP.email == email)):
        db.delete(old)
    challenge_id = secrets.token_urlsafe(24)
    code = f"{secrets.randbelow(1000000):06d}"
    code_hash = hashlib.sha256((challenge_id + code + SECRET_KEY).encode()).hexdigest()
    challenge = EmailOTP(
        challenge_id=challenge_id, phone=phone, email=email, purpose=purpose,
        full_name=full_name, roles=",".join(roles) if roles else None,
        code_hash=code_hash, expires_at=utcnow() + timedelta(minutes=5), attempts=0,
    )
    db.add(challenge)
    db.commit()
    try:
        send_yuknova_email_code(email, code)
    except HTTPException:
        db.delete(challenge)
        db.commit()
        raise
    return {"success": True, "challenge_id": challenge_id, "expires_in": 300, "message": "Tasdiqlash kodi emailingizga yuborildi"}

@app.post("/email/otp/verify")
def email_otp_verify(data: EmailOTPVerifyIn, db: Session = Depends(get_db)):
    challenge = db.get(EmailOTP, data.challenge_id)
    if not challenge:
        raise HTTPException(status_code=400, detail="Tasdiqlash so‘rovi topilmadi. Qayta kod oling.")
    expiry = challenge.expires_at if challenge.expires_at.tzinfo else challenge.expires_at.replace(tzinfo=timezone.utc)
    if expiry < utcnow():
        db.delete(challenge)
        db.commit()
        raise HTTPException(status_code=400, detail="Kod muddati tugadi. Qayta kod oling.")
    if challenge.attempts >= 5:
        raise HTTPException(status_code=429, detail="Urinishlar soni tugadi. Yangi kod oling.")
    expected = hashlib.sha256((challenge.challenge_id + data.code + SECRET_KEY).encode()).hexdigest()
    if not re.fullmatch(r"[0-9]{6}", data.code or "") or not hmac.compare_digest(expected, challenge.code_hash):
        challenge.attempts += 1
        db.commit()
        raise HTTPException(status_code=400, detail="Tasdiqlash kodi noto‘g‘ri")
    if challenge.purpose == "register":
        if db.scalar(select(User).where(or_(User.phone == challenge.phone, User.email == challenge.email))):
            raise HTTPException(status_code=409, detail="Telefon yoki Gmail avval ro‘yxatdan o‘tgan")
        user = User(
            full_name=challenge.full_name or "YUKNOVA foydalanuvchisi",
            phone=challenge.phone, email=challenge.email,
            password_hash=hash_password(secrets.token_urlsafe(48)),
            roles=challenge.roles or "driver", verified=True,
        )
        db.add(user)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail="Telefon yoki Gmail avval ro‘yxatdan o‘tgan")
        db.refresh(user)
    else:
        user = db.scalar(select(User).where(User.phone == challenge.phone, User.email == challenge.email))
        if not user:
            raise HTTPException(status_code=401, detail="Akkaunt topilmadi yoki Gmail mos emas")
    # Challenge qoldiriladi, lekin urinishlar limiti to‘ldiriladi: kod qayta ishlatilmaydi
    # va 60 soniyalik qayta yuborish cheklovi saqlanadi.
    challenge.attempts = 5
    db.commit()
    return {"success": True, "token": make_token(user.id), "user": user_public(user), "message": "Tasdiqlandi"}

@app.post("/register")
def register(data: RegisterIn, db: Session = Depends(get_db)):
    raise HTTPException(status_code=410, detail="Parol orqali ro‘yxatdan o‘tish o‘chirilgan. Gmail kodi orqali davom eting.")
    full_name = data.full_name.strip()
    phone = data.phone.strip()

    if not 2 <= len(full_name) <= 80:
        raise HTTPException(status_code=400, detail="Ism va familiya 2 dan 80 gacha belgi bo'lsin")
    if not PHONE_RE.match(phone):
        raise HTTPException(
            status_code=400,
            detail="Telefon raqam +998 formatida bo'lishi kerak (masalan +998901234567)",
        )
    if not 8 <= len(data.password) <= 128:
        raise HTTPException(status_code=400, detail="Parol kamida 8 ta belgidan iborat bo'lsin")

    roles = []
    for r in data.roles:
        norm = ROLE_ALIASES.get(r.strip().lower())
        if norm is None:
            raise HTTPException(status_code=400, detail="Noma'lum rol: " + r)
        if norm not in roles:
            roles.append(norm)
    if not roles:
        raise HTTPException(status_code=400, detail="Kamida bitta rolni tanlang")

    if db.scalar(select(User).where(User.phone == phone)):
        raise HTTPException(status_code=409, detail="Bu telefon raqam allaqachon ro'yxatdan o'tgan")
    pending = None
    phone_verified = False
    if data.verification_token:
        ticket_hash = hashlib.sha256(data.verification_token.encode()).hexdigest()
        pending = db.scalar(select(TelegramRegistration).where(
            TelegramRegistration.phone == phone,
            TelegramRegistration.verified_token_hash == ticket_hash,
        ))
        if not pending or not pending.verified_until:
            raise HTTPException(status_code=403, detail="Telegram tasdiqlashi topilmadi. Qayta tasdiqlang")
        verified_until = pending.verified_until if pending.verified_until.tzinfo else pending.verified_until.replace(tzinfo=timezone.utc)
        if verified_until < utcnow():
            raise HTTPException(status_code=403, detail="Telegram tasdiqlash muddati tugadi. Qayta tasdiqlang")
        phone_verified = True

    user = User(
        full_name=full_name,
        phone=phone,
        password_hash=hash_password(data.password),
        roles=",".join(roles),
        verified=phone_verified,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Bu telefon raqam allaqachon ro'yxatdan o'tgan")

    if pending is not None:
        db.delete(pending)
        db.commit()
    return {
        "success": True,
        "message": "YUKNOVA hisobingiz yaratildi",
        "user_id": user.id,
        "verified": user.verified,
        "token": make_token(user.id),
    }


@app.post("/login")
def login(data: LoginIn, db: Session = Depends(get_db)):
    raise HTTPException(status_code=410, detail="Parol orqali kirish o‘chirilgan. Gmail kodi orqali davom eting.")
    phone = data.phone.strip()
    check_throttle(phone)

    user = db.scalar(select(User).where(User.phone == phone))
    stored = user.password_hash if user else DUMMY_HASH
    ok = verify_password(data.password, stored)

    if not user or not ok:
        record_fail(phone)
        raise HTTPException(status_code=401, detail="Telefon raqam yoki parol noto'g'ri")

    FAILED_LOGINS.pop(phone, None)
    return {"token": make_token(user.id), "user": user_public(user)}


class ProfileUpdateIn(BaseModel):
    full_name: str


class PasswordChangeIn(BaseModel):
    current_password: str
    new_password: str


@app.put("/me")
def update_me(data: ProfileUpdateIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    full_name = data.full_name.strip()
    if not 2 <= len(full_name) <= 80:
        raise HTTPException(status_code=400, detail="Ism va familiya 2 dan 80 gacha belgi bo'lsin")
    user.full_name = full_name
    db.commit()
    db.refresh(user)
    return user_public(user)


@app.post("/me/password")
def change_password(data: PasswordChangeIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not verify_password(data.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Amaldagi parol noto'g'ri")
    if not 8 <= len(data.new_password) <= 128:
        raise HTTPException(status_code=400, detail="Yangi parol 8 dan 128 belgigacha bo'lsin")
    if data.current_password == data.new_password:
        raise HTTPException(status_code=400, detail="Yangi parol avvalgisidan farq qilishi kerak")
    user.password_hash = hash_password(data.new_password)
    db.commit()
    return {"success": True, "message": "Parol muvaffaqiyatli almashtirildi. Xavfsizlik uchun qayta kiring."}


@app.get("/me")
def me(user: User = Depends(current_user)):
    return user_public(user)


@app.get("/users/{user_id}")
def get_user(user_id: int, user: User = Depends(current_user)):
    # Faqat o'z ma'lumotini ko'ra oladi (boshqalarning telefoni yopiq)
    if user_id != user.id:
        raise HTTPException(status_code=403, detail="Boshqa foydalanuvchi ma'lumotini ko'rib bo'lmaydi")
    return user_public(user)


# ---------------------------- Yuklar ----------------------------------------

class LoadIn(BaseModel):
    cargo: str
    tonna: float
    from_city: str
    to_city: str
    transport: str
    price: int = 0
    note: Optional[str] = None
    pickup_lat: Optional[float] = None
    pickup_lng: Optional[float] = None
    dropoff_lat: Optional[float] = None
    dropoff_lng: Optional[float] = None


@app.post("/loads")
def create_load(data: LoadIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    # Yukni faqat yuk egasi roliga ega foydalanuvchi joylashtira oladi.
    require_role(user, "owner")

    cargo = data.cargo.strip()
    from_city = data.from_city.strip()
    to_city = data.to_city.strip()
    note = (data.note or "").strip() or None

    if not 2 <= len(cargo) <= 60:
        raise HTTPException(status_code=400, detail="Yuk turi 2 dan 60 gacha belgi bo'lsin")
    if not 0.1 <= data.tonna <= 100:
        raise HTTPException(status_code=400, detail="Og'irlik 0.1 dan 100 tonnagacha bo'lsin")
    if not (2 <= len(from_city) <= 60 and 2 <= len(to_city) <= 60):
        raise HTTPException(status_code=400, detail="Manzil nomi 2 dan 60 gacha belgi bo'lsin")
    if from_city.lower() == to_city.lower():
        raise HTTPException(status_code=400, detail="Jo'natish va yetkazish joyi bir xil bo'lmasin")
    transport = data.transport.strip()
    if transport.lower() == "fura / tirkama":
        transport = "Fura / Tirkama"
    if transport not in TRANSPORTS:
        raise HTTPException(status_code=400, detail="Transport turi noto'g'ri")
    if not 0 <= data.price <= 2_000_000_000:
        raise HTTPException(status_code=400, detail="Narx 0 dan 2 000 000 000 so'mgacha bo'lsin")
    coords = (data.pickup_lat, data.pickup_lng, data.dropoff_lat, data.dropoff_lng)
    if any(v is None for v in coords):
        raise HTTPException(status_code=400, detail="Yuk olish va yetkazish joylarini xaritada belgilang")
    if not (-90 <= data.pickup_lat <= 90 and -180 <= data.pickup_lng <= 180 and -90 <= data.dropoff_lat <= 90 and -180 <= data.dropoff_lng <= 180):
        raise HTTPException(status_code=400, detail="Xarita koordinatalari noto‘g‘ri")
    if note and len(note) > 300:
        raise HTTPException(status_code=400, detail="Izoh 300 belgidan oshmasin")

    load = Load(
        owner_id=user.id,
        cargo=cargo,
        tonna=round(data.tonna, 1),
        from_city=from_city,
        to_city=to_city,
        transport=transport,
        price=data.price,
        note=note,
        pickup_lat=data.pickup_lat,
        pickup_lng=data.pickup_lng,
        dropoff_lat=data.dropoff_lat,
        dropoff_lng=data.dropoff_lng,
        status="new",
    )
    db.add(load)
    db.commit()
    db.refresh(load)
    return load_public(load, user.id)


def expire_pending_loads(db: Session) -> None:
    """60 daqiqada egasi tasdiqlamagan haydovchi so'rovlarini qayta ochadi."""
    cutoff = utcnow() - timedelta(minutes=60)
    db.execute(
        update(Load)
        .where(
            Load.status == "pending",
            Load.accepted_at.is_not(None),
            Load.accepted_at <= cutoff,
        )
        .values(status="new", driver_id=None, accepted_at=None)
    )
    db.commit()


@app.get("/loads")
def list_loads(
    scope: str = Query("available", pattern="^(available|mine)$"),
    q: Optional[str] = None,
    transport: Optional[str] = None,
    max_tonna: Optional[float] = Query(None, gt=0, le=100),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    expire_pending_loads(db)
    stmt = select(Load)

    if scope == "available":
        # Barcha ro‘yxatdan o‘tgan foydalanuvchilar ochiq yuklarni ko‘ra oladi.
        stmt = stmt.where(Load.status == "new", Load.owner_id != user.id)
        if transport:
            stmt = stmt.where(Load.transport == transport)
        if max_tonna is not None:
            stmt = stmt.where(Load.tonna <= max_tonna)
        if q:
            like = "%" + q.strip().lower() + "%"
            stmt = stmt.where(
                or_(func.lower(Load.from_city).like(like), func.lower(Load.to_city).like(like))
            )
    else:
        stmt = stmt.where(or_(Load.owner_id == user.id, Load.driver_id == user.id))

    stmt = stmt.order_by(Load.id.desc()).limit(100)
    return [load_public(item, user.id) for item in db.scalars(stmt)]


@app.post("/loads/{load_id}/accept")
def accept_load(load_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_role(user, "driver")
    result = db.execute(
        update(Load)
        .where(Load.id == load_id, Load.status == "new", Load.owner_id != user.id)
        .values(status="pending", driver_id=user.id, accepted_at=utcnow())
    )
    db.commit()
    if result.rowcount == 0:
        raise HTTPException(status_code=409, detail="Bu yuk allaqachon qabul qilingan yoki mavjud emas")
    return load_public(db.get(Load, load_id), user.id)


@app.post("/loads/{load_id}/confirm")
def confirm_load(load_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Yuk egasi haydovchi so'rovini 60 daqiqa ichida tasdiqlaydi."""
    expire_pending_loads(db)
    result = db.execute(
        update(Load)
        .where(
            Load.id == load_id,
            Load.owner_id == user.id,
            Load.status == "pending",
            Load.accepted_at.is_not(None),
            Load.accepted_at > utcnow() - timedelta(minutes=60),
        )
        .values(status="accepted")
    )
    db.commit()
    if result.rowcount == 0:
        raise HTTPException(
            status_code=409,
            detail="Tasdiqlash so'rovi topilmadi yoki 60 daqiqalik muddat tugagan",
        )
    return load_public(db.get(Load, load_id), user.id)


@app.post("/loads/{load_id}/reject")
def reject_load(load_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Yuk egasi haydovchi so'rovini rad etib, yukni qayta ochadi."""
    result = db.execute(
        update(Load)
        .where(
            Load.id == load_id,
            Load.owner_id == user.id,
            Load.status == "pending",
        )
        .values(status="new", driver_id=None, accepted_at=None)
    )
    db.commit()
    if result.rowcount == 0:
        raise HTTPException(status_code=409, detail="Rad etiladigan haydovchi so'rovi topilmadi")
    return load_public(db.get(Load, load_id), user.id)


@app.post("/loads/{load_id}/complete")
def complete_load(load_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    result = db.execute(
        update(Load)
        .where(Load.id == load_id, Load.status == "accepted", Load.driver_id == user.id)
        .values(status="done")
    )
    db.commit()
    if result.rowcount == 0:
        raise HTTPException(status_code=409, detail="Yukni yakunlab bo'lmaydi")
    return load_public(db.get(Load, load_id), user.id)


@app.post("/loads/{load_id}/cancel")
def cancel_load(load_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    result = db.execute(
        update(Load)
        .where(Load.id == load_id, Load.status == "new", Load.owner_id == user.id)
        .values(status="cancelled")
    )
    db.commit()
    if result.rowcount == 0:
        raise HTTPException(
            status_code=409,
            detail="Faqat yangi buyurtmani bekor qilish mumkin. Qabul qilinganini admin orqali.",
        )
    return load_public(db.get(Load, load_id), user.id)


@app.get("/loads/{load_id}/contact")
def load_contact(load_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    load = db.get(Load, load_id)
    if load is None or user.id not in (load.owner_id, load.driver_id):
        raise HTTPException(status_code=404, detail="Buyurtma topilmadi")
    if load.status not in ("accepted", "done") or load.driver_id is None:
        raise HTTPException(status_code=409, detail="Aloqa ma'lumoti yuk qabul qilingach ochiladi")
    owner = db.get(User, load.owner_id)
    driver = db.get(User, load.driver_id)
    return {
        "owner_name": owner.full_name,
        "owner_phone": owner.phone,
        "driver_name": driver.full_name,
        "driver_phone": driver.phone,
    }


# ---------------------------- Baholash --------------------------------------

class RatingIn(BaseModel):
    score: int
    comment: Optional[str] = None


@app.post("/loads/{load_id}/rate")
def rate_load(
    load_id: int, data: RatingIn, user: User = Depends(current_user), db: Session = Depends(get_db)
):
    load = db.get(Load, load_id)
    if load is None or user.id not in (load.owner_id, load.driver_id):
        raise HTTPException(status_code=404, detail="Buyurtma topilmadi")
    if load.status != "done" or load.driver_id is None:
        raise HTTPException(status_code=409, detail="Baholash faqat yakunlangan buyurtma uchun mumkin")
    if not 1 <= data.score <= 5:
        raise HTTPException(status_code=400, detail="Baho 1 dan 5 gacha bo'lsin")

    comment = (data.comment or "").strip() or None
    if comment and len(comment) > 300:
        raise HTTPException(status_code=400, detail="Izoh 300 belgidan oshmasin")

    if user.id == load.owner_id:
        rated_id, rated_role = load.driver_id, "driver"
    else:
        rated_id, rated_role = load.owner_id, "owner"

    db.add(
        Rating(
            load_id=load.id,
            rater_id=user.id,
            rated_id=rated_id,
            rated_role=rated_role,
            score=data.score,
            comment=comment,
        )
    )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Siz bu buyurtmani allaqachon baholagansiz")
    return {"success": True, "message": "Rahmat! Bahoyingiz qabul qilindi"}


@app.get("/loads/{load_id}/my-rating")
def my_load_rating(load_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    load = db.get(Load, load_id)
    if load is None or user.id not in (load.owner_id, load.driver_id):
        raise HTTPException(status_code=404, detail="Buyurtma topilmadi")
    rating = db.scalar(select(Rating).where(Rating.load_id == load_id, Rating.rater_id == user.id))
    return {"has_rated": rating is not None, "score": rating.score if rating else None, "comment": rating.comment if rating else None}


@app.get("/me/rating")
def my_rating(user: User = Depends(current_user), db: Session = Depends(get_db)):
    result = {"as_driver": {"avg": None, "count": 0}, "as_owner": {"avg": None, "count": 0}}
    rows = db.execute(
        select(Rating.rated_role, func.avg(Rating.score), func.count(Rating.id))
        .where(Rating.rated_id == user.id)
        .group_by(Rating.rated_role)
    )
    for role, avg, count in rows:
        key = "as_driver" if role == "driver" else "as_owner"
        result[key] = {"avg": round(float(avg), 1), "count": count}
    return result


class AdminProposal(Base):
    __tablename__ = "mutx_admin_proposals"
    id: Mapped[int] = mapped_column(primary_key=True)
    proposer_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"))
    action_type: Mapped[str] = mapped_column(String(24))
    target_user_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    amount: Mapped[int] = mapped_column(Integer, default=0)
    reason: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class AdminProposalVote(Base):
    __tablename__ = "mutx_admin_proposal_votes"
    id: Mapped[int] = mapped_column(primary_key=True)
    proposal_id: Mapped[int] = mapped_column(ForeignKey("mutx_admin_proposals.id"))
    admin_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"))
    decision: Mapped[str] = mapped_column(String(12))

Base.metadata.create_all(engine)

class AdminProposalIn(BaseModel):
    action_type: str
    target_user_id: Optional[int] = None
    amount: int = Field(default=0, ge=0, le=2000000000)
    reason: str = Field(min_length=5, max_length=500)

class AdminVoteIn(BaseModel):
    decision: str

@app.post("/admin/proposals")
def create_admin_proposal(data: AdminProposalIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db)
    if data.action_type not in {"fine", "refund", "permanent_block", "expense"}:
        raise HTTPException(status_code=400, detail="Amal turi noto'g'ri")
    if data.action_type in {"fine", "refund", "expense"} and data.amount < 1:
        raise HTTPException(status_code=400, detail="Miqdor kiritilishi shart")
    if data.action_type == "permanent_block" and (not data.target_user_id or not db.get(User, data.target_user_id)):
        raise HTTPException(status_code=404, detail="Foydalanuvchi topilmadi")
    p = AdminProposal(proposer_id=user.id, action_type=data.action_type, target_user_id=data.target_user_id, amount=data.amount, reason=data.reason)
    db.add(p); db.commit(); db.refresh(p)
    return {"success": True, "proposal_id": p.id, "status": p.status}

@app.get("/admin/proposals")
def get_admin_proposals(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db)
    rows = db.scalars(select(AdminProposal).order_by(AdminProposal.id.desc()).limit(200))
    result = []
    for p in rows:
        votes = list(db.scalars(select(AdminProposalVote).where(AdminProposalVote.proposal_id == p.id)))
        result.append({"id":p.id,"proposer_id":p.proposer_id,"type":p.action_type,"target_user_id":p.target_user_id,"amount":p.amount,"reason":p.reason,"status":p.status,"approvals":sum(v.decision == "approve" for v in votes)})
    return result

@app.post("/admin/proposals/{proposal_id}/vote")
def vote_admin_proposal(proposal_id: int, data: AdminVoteIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db)
    if data.decision not in {"approve", "reject"}:
        raise HTTPException(status_code=400, detail="Ovoz noto'g'ri")
    p = db.get(AdminProposal, proposal_id)
    if not p or p.status != "pending":
        raise HTTPException(status_code=404, detail="Qaror topilmadi")
    if p.proposer_id == user.id:
        raise HTTPException(status_code=403, detail="Taklif egasi o'z taklifini tasdiqlay olmaydi")
    if db.scalar(select(AdminProposalVote).where(AdminProposalVote.proposal_id == p.id, AdminProposalVote.admin_id == user.id)):
        raise HTTPException(status_code=409, detail="Siz allaqachon ovoz bergansiz")
    db.add(AdminProposalVote(proposal_id=p.id, admin_id=user.id, decision=data.decision))
    if data.decision == "reject":
        p.status = "rejected"
    else:
        count = db.scalar(select(func.count()).select_from(AdminProposalVote).where(AdminProposalVote.proposal_id == p.id, AdminProposalVote.decision == "approve")) or 0
        if count + 1 >= 1:  # autoflush=False: joriy ovoz +1; taklifchi ovoz bermaydi
            p.status = "approved"
            # Ikki tomonlama nazorat: taklif egasi + boshqa admin tasdiqlagach amal bajariladi.
            if p.action_type == "permanent_block":
                target = db.get(User, p.target_user_id) if p.target_user_id else None
                if target is None:
                    raise HTTPException(status_code=404, detail="Bloklanadigan foydalanuvchi topilmadi")
                target_admin = admin_access(target, db)
                if target.id == p.proposer_id or (target_admin and target_admin.role == "superadmin"):
                    raise HTTPException(status_code=403, detail="Bu foydalanuvchini doimiy bloklab bo'lmaydi")
                db.add(UserBlock(user_id=target.id, blocked_by=user.id, reason=p.reason, expires_at=None))
            elif p.action_type in {"fine", "refund", "expense"}:
                entry_type = {"fine": "fine", "refund": "refund", "expense": "expense"}[p.action_type]
                db.add(FinanceEntry(entry_type=entry_type, amount=p.amount, note=p.reason,
                                    related_user_id=p.target_user_id, created_by=user.id))
            db.add(AdminAudit(actor_id=user.id, action="proposal_approved", target_user_id=p.target_user_id, details="proposal=" + str(p.id)))
    db.commit()
    return {"success": True, "status": p.status}


# -------------------- YUKNOVA: moliya, bloklash va mijozlar bilan aloqa --------------------

class FinanceEntry(Base):
    __tablename__ = "mutx_finance_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    entry_type: Mapped[str] = mapped_column(String(20), index=True)  # income/expense/commission/fine/refund
    amount: Mapped[int] = mapped_column(Integer)
    note: Mapped[str] = mapped_column(String(500))
    related_user_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class UserBlock(Base):
    __tablename__ = "mutx_user_blocks"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"), index=True)
    blocked_by: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"))
    reason: Mapped[str] = mapped_column(String(500))
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class SupportThread(Base):
    __tablename__ = "mutx_support_threads"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"), index=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    subject: Mapped[str] = mapped_column(String(120), default="Yordam so'rovi")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class SupportMessage(Base):
    __tablename__ = "mutx_support_messages"
    id: Mapped[int] = mapped_column(primary_key=True)
    thread_id: Mapped[int] = mapped_column(ForeignKey("mutx_support_threads.id"), index=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"))
    body: Mapped[str] = mapped_column(String(2000))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

Base.metadata.create_all(engine)

class FinanceEntryIn(BaseModel):
    entry_type: str
    amount: int = Field(gt=0, le=2000000000)
    note: str = Field(min_length=3, max_length=500)
    related_user_id: Optional[int] = None

class UserBlockIn(BaseModel):
    reason: str = Field(min_length=3, max_length=500)
    hours: int = Field(default=24, ge=1, le=8760)

class SupportThreadIn(BaseModel):
    subject: str = Field(default="Yordam so'rovi", min_length=3, max_length=120)
    message: str = Field(min_length=1, max_length=2000)

class SupportMessageIn(BaseModel):
    body: str = Field(min_length=1, max_length=2000)

def finance_public(x):
    return {"id": x.id, "type": x.entry_type, "amount": x.amount, "note": x.note,
            "related_user_id": x.related_user_id, "created_by": x.created_by,
            "created_at": x.created_at.isoformat() if x.created_at else None}

@app.get("/admin/finance")
def admin_finance(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db, "finance.read")
    rows = list(db.scalars(select(FinanceEntry).order_by(FinanceEntry.id.desc()).limit(500)))
    totals = {k: sum(x.amount for x in rows if x.entry_type == k) for k in ("income", "expense", "commission", "fine", "refund")}
    totals["net"] = totals["income"] + totals["commission"] + totals["fine"] - totals["expense"] - totals["refund"]
    return {"totals": totals, "entries": [finance_public(x) for x in rows]}

@app.post("/admin/finance")
def create_finance_entry(data: FinanceEntryIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    access = require_admin(user, db)
    if access.role != "superadmin":
        raise HTTPException(status_code=403, detail="Moliyaviy yozuvlarni faqat Super Admin o'zgartira oladi")
    if data.entry_type not in {"income", "expense", "commission", "fine", "refund"}:
        raise HTTPException(status_code=400, detail="Moliya turi noto'g'ri")
    if data.related_user_id is not None and db.get(User, data.related_user_id) is None:
        raise HTTPException(status_code=404, detail="Foydalanuvchi topilmadi")
    row = FinanceEntry(entry_type=data.entry_type, amount=data.amount, note=data.note,
                       related_user_id=data.related_user_id, created_by=user.id)
    db.add(row)
    db.add(AdminAudit(actor_id=user.id, action="finance_created", target_user_id=data.related_user_id,
                      details=f"type={data.entry_type}; amount={data.amount}; note={data.note[:200]}"))
    db.commit(); db.refresh(row)
    return finance_public(row)

@app.get("/admin/blocks")
def admin_blocks(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db, "users.manage")
    rows = list(db.scalars(select(UserBlock).where(UserBlock.active.is_(True)).order_by(UserBlock.id.desc())))
    return [{"id":x.id,"user_id":x.user_id,"reason":x.reason,
             "expires_at":x.expires_at.isoformat() if x.expires_at else None,
             "created_at":x.created_at.isoformat() if x.created_at else None} for x in rows]

@app.post("/admin/users/{target_user_id}/block")
def admin_block_user(target_user_id: int, data: UserBlockIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db, "users.manage")
    target = db.get(User, target_user_id)
    if target is None: raise HTTPException(status_code=404, detail="Foydalanuvchi topilmadi")
    if target.id == user.id: raise HTTPException(status_code=400, detail="O'zingizni bloklay olmaysiz")
    target_admin = admin_access(target, db)
    if target_admin and (target_admin.role == "superadmin" or admin_access(user, db).role != "superadmin"):
        raise HTTPException(status_code=403, detail="Adminni faqat Super Admin bloklaydi, Super Adminni bloklab bo'lmaydi")
    expires = utcnow() + timedelta(hours=data.hours)
    row = UserBlock(user_id=target.id, blocked_by=user.id, reason=data.reason, expires_at=expires)
    db.add(row)
    db.add(AdminAudit(actor_id=user.id, action="user_blocked", target_user_id=target.id,
                      details=f"hours={data.hours}; reason={data.reason[:200]}"))
    db.commit()
    return {"success": True, "block_id": row.id, "expires_at": expires.isoformat()}

@app.delete("/admin/blocks/{block_id}")
def admin_unblock_user(block_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db, "users.manage")
    row = db.get(UserBlock, block_id)
    if row is None or not row.active: raise HTTPException(status_code=404, detail="Faol blok topilmadi")
    row.active = False
    db.add(AdminAudit(actor_id=user.id, action="user_unblocked", target_user_id=row.user_id, details=f"block={row.id}"))
    db.commit()
    return {"success": True}

@app.post("/support/threads")
def create_support_thread(data: SupportThreadIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    thread = SupportThread(user_id=user.id, subject=data.subject)
    db.add(thread); db.flush()
    db.add(SupportMessage(thread_id=thread.id, sender_id=user.id, body=data.message))
    db.commit(); db.refresh(thread)
    return {"id": thread.id, "status": thread.status, "subject": thread.subject}

@app.get("/support/threads")
def my_support_threads(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = list(db.scalars(select(SupportThread).where(SupportThread.user_id == user.id).order_by(SupportThread.id.desc())))
    return [{"id":x.id,"subject":x.subject,"status":x.status,"updated_at":x.updated_at.isoformat()} for x in rows]

@app.get("/support/threads/{thread_id}/messages")
def my_support_messages(thread_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    thread = db.get(SupportThread, thread_id)
    access = admin_access(user, db)
    if thread is None or (thread.user_id != user.id and access is None):
        raise HTTPException(status_code=404, detail="Murojaat topilmadi")
    rows = list(db.scalars(select(SupportMessage).where(SupportMessage.thread_id == thread_id).order_by(SupportMessage.id.asc())))
    return [{"id":x.id,"sender_id":x.sender_id,"body":x.body,"created_at":x.created_at.isoformat()} for x in rows]

@app.post("/support/threads/{thread_id}/messages")
def send_support_message(thread_id: int, data: SupportMessageIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    thread = db.get(SupportThread, thread_id)
    access = admin_access(user, db)
    if thread is None or (thread.user_id != user.id and access is None):
        raise HTTPException(status_code=404, detail="Murojaat topilmadi")
    if thread.status != "open": raise HTTPException(status_code=409, detail="Murojaat yopilgan")
    row = SupportMessage(thread_id=thread.id, sender_id=user.id, body=data.body)
    thread.updated_at = utcnow()
    db.add(row); db.commit(); db.refresh(row)
    return {"id":row.id,"sender_id":row.sender_id,"body":row.body,"created_at":row.created_at.isoformat()}

@app.get("/admin/support/threads")
def admin_support_threads(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db)
    rows = list(db.scalars(select(SupportThread).order_by(SupportThread.updated_at.desc()).limit(300)))
    result = []
    for x in rows:
        owner = db.get(User, x.user_id)
        last = db.scalar(select(SupportMessage).where(SupportMessage.thread_id == x.id).order_by(SupportMessage.id.desc()).limit(1))
        result.append({"id": x.id, "user_id": x.user_id, "user_name": owner.full_name if owner else "Noma'lum",
                       "subject": x.subject, "status": x.status, "updated_at": x.updated_at.isoformat(),
                       "needs_reply": bool(x.status == "open" and last and last.sender_id == x.user_id)})
    return result

@app.get("/admin/audit")
def admin_audit(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if require_admin(user, db).role != "superadmin":
        raise HTTPException(status_code=403, detail="Jurnal faqat Super Admin uchun")
    rows = db.scalars(select(AdminAudit).order_by(AdminAudit.id.desc()).limit(100))
    result = []
    for x in rows:
        actor = db.get(User, x.actor_id)
        result.append({"id": x.id, "actor": actor.full_name if actor else "Noma'lum", "action": x.action,
                       "target_user_id": x.target_user_id, "details": x.details,
                       "created_at": x.created_at.isoformat() if x.created_at else None})
    return result

@app.post("/admin/support/threads/{thread_id}/close")
def close_support_thread(thread_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db)
    thread = db.get(SupportThread, thread_id)
    if thread is None: raise HTTPException(status_code=404, detail="Murojaat topilmadi")
    thread.status = "closed"; thread.updated_at = utcnow()
    db.commit()
    return {"success":True}


# -------------------- YUKNOVA: alohida 100 ta sinov moliyaviy yozuvi --------------------
class TestFinanceEntry(Base):
    __tablename__ = "mutx_test_finance_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    entry_type: Mapped[str] = mapped_column(String(20), index=True)
    amount: Mapped[int] = mapped_column(Integer)
    note: Mapped[str] = mapped_column(String(500))
    created_by: Mapped[int] = mapped_column(ForeignKey("mutx_users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

Base.metadata.create_all(engine)

@app.get("/admin/finance/test")
def get_test_finance(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_admin(user, db, "finance.read")
    rows = list(db.scalars(select(TestFinanceEntry).order_by(TestFinanceEntry.id.asc()).limit(200)))
    totals = {k: sum(x.amount for x in rows if x.entry_type == k)
              for k in ("income", "expense", "commission", "fine", "refund")}
    totals["net"] = totals["income"] + totals["commission"] + totals["fine"] - totals["expense"] - totals["refund"]
    return {"is_test": True, "count": len(rows), "totals": totals,
            "entries": [{"id": x.id, "type": x.entry_type, "amount": x.amount,
                         "note": x.note, "created_by": x.created_by,
                         "created_at": x.created_at.isoformat() if x.created_at else None,
                         "is_test": True} for x in rows]}

@app.post("/admin/finance/test-seed")
def seed_test_finance(user: User = Depends(current_user), db: Session = Depends(get_db)):
    access = require_admin(user, db)
    if access.role != "superadmin":
        raise HTTPException(status_code=403, detail="Sinov yozuvlarini yaratish faqat Super Adminga ruxsat")
    existing = list(db.scalars(select(TestFinanceEntry).order_by(TestFinanceEntry.id.asc())))
    if len(existing) >= 100:
        return {"success": True, "created": 0, "count": len(existing), "message": "100 ta sinov yozuvi avvaldan mavjud"}
    types = ("income", "expense", "commission", "fine", "refund")
    labels = {"income": "Sinov daromadi", "expense": "Sinov xarajati",
              "commission": "Sinov komissiyasi", "fine": "Sinov jarimasi",
              "refund": "Sinov qaytarimi"}
    created = 0
    for i in range(len(existing), 100):
        kind = types[i % len(types)]
        amount = (i + 1) * 10000
        db.add(TestFinanceEntry(entry_type=kind, amount=amount,
                                note=f"TEST · {labels[kind]} #{i + 1} · Haqiqiy to'lov emas",
                                created_by=user.id,
                                created_at=utcnow() - timedelta(days=(99 - i))))
        created += 1
    db.commit()
    return {"success": True, "created": created, "count": 100,
            "message": "100 ta alohida sinov moliyaviy yozuvi yaratildi"}
