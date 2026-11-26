import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import requests
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from zoneinfo import ZoneInfo

from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, jsonify, redirect, render_template, request, session
from google_auth_oauthlib.flow import Flow
from sqlalchemy import DateTime, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

app = Flask(__name__)

# ============================================================
# TAMPI VOICE 1.3 — Smart Calendar Operations
# Single-business pilot with per-business credential records.
# The SaaS authentication / tenant-routing layer is a later phase.
# ============================================================

TZ = ZoneInfo(os.getenv("TIMEZONE", "America/Guayaquil"))
BUSINESS_ID = os.getenv("BUSINESS_ID", "demo-business")
BUSINESS_NAME = os.getenv("BUSINESS_NAME", "TAMPI VOICE")
BUSINESS_PHONE = os.getenv("BUSINESS_PHONE", "")
BUSINESS_ADDRESS = os.getenv("BUSINESS_ADDRESS", "")
DEFAULT_CALENDAR_ID = os.getenv("GOOGLE_CALENDAR_ID", "primary")

GOOGLE_SCOPES = [
    "https://www.googleapis.com/auth/calendar.events",
    "https://www.googleapis.com/auth/calendar.events.freebusy",
]

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
GOOGLE_REDIRECT_URI = os.getenv(
    "GOOGLE_REDIRECT_URI",
    "https://tampi-voice.onrender.com/oauth2/callback",
).strip()

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
TAMPI_ADMIN_TOKEN = os.getenv("TAMPI_ADMIN_TOKEN", "")
TAMPI_MASTER_KEY = os.getenv("TAMPI_MASTER_KEY", "")

# WhatsApp Cloud API / TAMPI SAAS
WHATSAPP_VERIFY_TOKEN = os.getenv("WHATSAPP_VERIFY_TOKEN", "").strip()
WHATSAPP_ACCESS_TOKEN = os.getenv("WHATSAPP_ACCESS_TOKEN", "").strip()
WHATSAPP_PHONE_NUMBER_ID = os.getenv("WHATSAPP_PHONE_NUMBER_ID", "").strip()
WHATSAPP_BUSINESS_ACCOUNT_ID = os.getenv("WHATSAPP_BUSINESS_ACCOUNT_ID", "").strip()
WHATSAPP_API_VERSION = os.getenv("WHATSAPP_API_VERSION", "v27.0").strip()
WHATSAPP_APP_SECRET = os.getenv("WHATSAPP_APP_SECRET", "").strip()

# Text AI for WhatsApp. Groq uses an OpenAI-compatible Chat Completions API.
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b").strip()

# Derive separate keys from one high-entropy master secret.
# This avoids storing OAuth refresh tokens in Render's ephemeral filesystem.
def _derive_key(label: bytes) -> bytes:
    material = hashlib.sha256(label + b":" + TAMPI_MASTER_KEY.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(material)

if TAMPI_MASTER_KEY:
    app.secret_key = _derive_key(b"tampi-session-v1")
else:
    # This is only a local fallback. Configure TAMPI_MASTER_KEY on Render
    # so sessions survive deploys/restarts.
    app.secret_key = secrets.token_bytes(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)


def get_fernet() -> Fernet:
    if not TAMPI_MASTER_KEY:
        raise RuntimeError("Falta configurar TAMPI_MASTER_KEY en Render.")
    return Fernet(_derive_key(b"tampi-oauth-encryption-v1"))


class Base(DeclarativeBase):
    pass


class CalendarConnection(Base):
    __tablename__ = "tampi_google_calendar_connections"

    business_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    calendar_id: Mapped[str] = mapped_column(String(255), nullable=False, default="primary")
    encrypted_credentials: Mapped[str] = mapped_column(Text, nullable=False)
    connected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class WhatsAppMessage(Base):
    __tablename__ = "tampi_whatsapp_messages"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    business_id: Mapped[str] = mapped_column(String(100), index=True)
    wa_message_id: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    customer_phone: Mapped[str] = mapped_column(String(50), index=True)
    direction: Mapped[str] = mapped_column(String(20))
    message_type: Mapped[str] = mapped_column(String(50), default="text")
    content: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class WhatsAppConversation(Base):
    __tablename__ = "tampi_whatsapp_conversations"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    business_id: Mapped[str] = mapped_column(String(100), index=True)
    customer_phone: Mapped[str] = mapped_column(String(50), index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


@lru_cache(maxsize=1)
def get_engine():
    if not DATABASE_URL:
        raise RuntimeError("Falta DATABASE_URL. Se necesita PostgreSQL para guardar los tokens de Google.")

    url = DATABASE_URL
    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql+psycopg://", 1)
    elif url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)

    return create_engine(url, pool_pre_ping=True, pool_recycle=300)


@lru_cache(maxsize=1)
def get_session_factory():
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def init_database():
    Base.metadata.create_all(get_engine())


def database_ready() -> bool:
    if not DATABASE_URL:
        return False
    try:
        init_database()
        return True
    except Exception:
        app.logger.exception("No se pudo inicializar la base de datos.")
        return False


def validate_business_id(value: str) -> str:
    business_id = (value or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", business_id):
        raise ValueError("El ID del negocio solo puede contener letras, números, guion y guion bajo.")
    return business_id


def get_connection_row(business_id: str):
    if not DATABASE_URL:
        return None
    init_database()
    factory = get_session_factory()
    with factory() as db:
        return db.get(CalendarConnection, business_id)


def encrypt_credentials(credentials_json: str) -> str:
    return get_fernet().encrypt(credentials_json.encode("utf-8")).decode("utf-8")


def decrypt_credentials(encrypted_value: str) -> str:
    try:
        return get_fernet().decrypt(encrypted_value.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise RuntimeError("No se pudieron descifrar las credenciales guardadas. Verifica TAMPI_MASTER_KEY.") from exc


def save_connection(business_id: str, calendar_id: str, credentials_json: str):
    init_database()
    encrypted = encrypt_credentials(credentials_json)
    factory = get_session_factory()
    with factory() as db:
        row = db.get(CalendarConnection, business_id)
        if row is None:
            row = CalendarConnection(
                business_id=business_id,
                calendar_id=calendar_id or "primary",
                encrypted_credentials=encrypted,
                connected_at=datetime.now(timezone.utc),
            )
            db.add(row)
        else:
            row.calendar_id = calendar_id or "primary"
            row.encrypted_credentials = encrypted
            row.connected_at = datetime.now(timezone.utc)
        db.commit()


def remove_session_admin_state():
    for key in ("tampi_admin", "oauth_business_id", "oauth_calendar_id", "oauth_state"):
        session.pop(key, None)


def google_oauth_configured() -> bool:
    return bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI)


def make_oauth_flow(state=None) -> Flow:
    if not google_oauth_configured():
        raise RuntimeError("Faltan GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET o GOOGLE_REDIRECT_URI en Render.")

    client_config = {
        "web": {
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": [GOOGLE_REDIRECT_URI],
        }
    }
    flow = Flow.from_client_config(
        client_config,
        scopes=GOOGLE_SCOPES,
        state=state,
        redirect_uri=GOOGLE_REDIRECT_URI,
    )
    return flow


def calendar_status(business_id: str) -> dict:
    try:
        row = get_connection_row(business_id)
        return {
            "connected": row is not None,
            "calendar_id": row.calendar_id if row else None,
            "connected_at": row.connected_at.isoformat() if row and row.connected_at else None,
        }
    except Exception as exc:
        app.logger.warning("No se pudo consultar estado del calendario: %s", exc)
        return {"connected": False, "database_error": True}


def get_calendar_service(business_id: str):
    """Load a business OAuth connection and refresh its access token when needed."""
    row = get_connection_row(business_id)
    if row is None:
        return None, None

    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build

    info = json.loads(decrypt_credentials(row.encrypted_credentials))
    credentials = Credentials.from_authorized_user_info(info, scopes=GOOGLE_SCOPES)

    if credentials.expired and credentials.refresh_token:
        credentials.refresh(Request())
        # Persist the refreshed access token; keep the refresh token encrypted.
        save_connection(business_id, row.calendar_id, credentials.to_json())

    if not credentials.valid:
        raise RuntimeError(
            "La autorización de Google Calendar venció o fue revocada. "
            "Vuelve a conectar el calendario desde /admin/google-connect."
        )

    service = build("calendar", "v3", credentials=credentials, cache_discovery=False)
    return service, row.calendar_id


def parse_dt(value: str):
    """Accept ISO-8601 date/time; assume business timezone if no timezone supplied."""
    if not value:
        raise ValueError("Falta fecha/hora.")
    value = str(value).strip()
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=TZ)
    return dt.astimezone(TZ)


def parse_date_time(date_value=None, time_value=None, start_value=None):
    """Accept Vapi date + time or the legacy ISO-8601 start parameter."""
    if start_value:
        return parse_dt(start_value)
    if not date_value or not time_value:
        raise ValueError("Faltan date y time para la cita.")

    date_value = str(date_value).strip()
    time_value = str(time_value).strip()
    if len(time_value) == 5:
        time_value += ":00"
    return parse_dt(f"{date_value}T{time_value}")


def normalize_duration(value):
    if value in (None, "", False):
        return 60
    duration = int(float(value))
    if duration <= 0 or duration > 1440:
        raise ValueError("La duración debe estar entre 1 y 1440 minutos.")
    return duration


WEEKDAY_NAMES = {
    "lunes": 0,
    "martes": 1,
    "miercoles": 2,
    "miércoles": 2,
    "jueves": 3,
    "viernes": 4,
    "sabado": 5,
    "sábado": 5,
    "domingo": 6,
}


def validate_requested_weekday(start_dt, requested_weekday=""):
    """Reject date/day combinations that contradict what the caller said."""
    raw = str(requested_weekday or "").strip().lower()
    if not raw or raw in {"none", "ninguno", "no indicado", "n/a"}:
        return
    # Accept phrases such as "el viernes" or "viernes 27", but reject
    # contradictory strings containing more than one distinct weekday.
    found = re.findall(
        r"\b(lunes|martes|miércoles|miercoles|jueves|viernes|sábado|sabado|domingo)\b",
        raw,
    )
    normalized_days = []
    for day in found:
        normalized_days.append({"miércoles": "miercoles", "sábado": "sabado"}.get(day, day))
    unique_days = set(normalized_days)
    if not unique_days:
        raise ValueError(
            "No pude validar el día de la semana indicado. Aclara el día con el cliente antes de continuar."
        )
    if len(unique_days) > 1:
        raise ValueError(
            "El cliente mencionó más de un día de la semana. Aclara qué fecha desea antes de continuar."
        )
    expected_day = next(iter(unique_days))
    expected = WEEKDAY_NAMES[expected_day]
    actual = start_dt.weekday()
    if actual != expected:
        actual_name = ["lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"][actual]
        expected_name = ["lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"][expected]
        raise ValueError(
            f"Día y fecha no coinciden: la fecha indicada corresponde a {actual_name}, "
            f"pero el cliente dijo {expected_name}. No consultes ni reserves; aclara la fecha con el cliente."
        )


def validate_future_start(start_dt):
    if start_dt <= datetime.now(TZ):
        raise ValueError("La fecha y hora indicadas ya pasaron. Solicita al cliente una fecha futura.")


def normalize_phone(value):
    """Normalize Ecuador +593 numbers to their local 0-prefixed form."""
    digits = re.sub(r"\D", "", str(value or ""))
    if digits.startswith("00593"):
        digits = digits[5:]
        if len(digits) == 9:
            digits = "0" + digits
    elif digits.startswith("593") and len(digits) == 12:
        digits = "0" + digits[3:]
    return digits


def validate_customer_phone(value):
    phone = normalize_phone(value)
    if not 9 <= len(phone) <= 15:
        raise ValueError(
            "El teléfono parece incompleto. Solicita al cliente que repita el número completo antes de continuar."
        )
    return phone


def validate_lookup_phone(value):
    phone = normalize_phone(value)
    if not 7 <= len(phone) <= 15:
        raise ValueError("Indica el teléfono asociado a la cita para poder localizarla.")
    return phone


def _event_datetime(event, key="start"):
    data = event.get(key) or {}
    value = data.get("dateTime") or data.get("date")
    if not value:
        return None
    # All-day calendar events are interpreted at local midnight.
    if len(value) == 10:
        value += "T00:00:00"
    return parse_dt(value)


def _description_field(description, label):
    prefix = label.lower() + ":"
    for line in str(description or "").splitlines():
        if line.strip().lower().startswith(prefix):
            return line.split(":", 1)[1].strip()
    return ""


def _phone_matches_event(event, phone):
    stored = _description_field(event.get("description", ""), "Teléfono")
    if not stored:
        return False
    return normalize_phone(stored) == normalize_phone(phone)


def _get_customer_event(service, calendar_id, event_id, customer_phone):
    if not event_id:
        raise ValueError("Falta event_id de la cita.")
    event = service.events().get(calendarId=calendar_id, eventId=event_id).execute()
    if event.get("status") == "cancelled":
        raise ValueError("La cita ya está cancelada.")
    if not _phone_matches_event(event, customer_phone):
        raise ValueError("No pude verificar que esa cita pertenezca al teléfono indicado. No se realizaron cambios.")
    return event


def _event_overlaps(start_dt, end_dt, event):
    if event.get("status") == "cancelled" or event.get("transparency") == "transparent":
        return False
    event_start = _event_datetime(event, "start")
    event_end = _event_datetime(event, "end")
    if not event_start or not event_end:
        return False
    return event_start < end_dt and event_end > start_dt


def find_appointments(customer_phone, business_id=None, limit=10):
    """Find future/recent TAMPI appointments by the phone stored in the event."""
    normalized_phone = normalize_phone(customer_phone)
    if len(normalized_phone) < 7 or len(normalized_phone) > 15:
        raise ValueError("Indica el teléfono utilizado al reservar la cita.")

    business_id = validate_business_id(business_id or BUSINESS_ID)
    service, calendar_id = get_calendar_service(business_id)
    if service is None:
        return {
            "status": "calendar_not_connected",
            "appointments": [],
            "message": "Google Calendar no está conectado para este negocio.",
        }

    now = datetime.now(TZ)
    time_min = (now - timedelta(days=30)).isoformat()
    time_max = (now + timedelta(days=730)).isoformat()
    matches = []
    page_token = None
    while True:
        response = service.events().list(
            calendarId=calendar_id,
            timeMin=time_min,
            timeMax=time_max,
            singleEvents=True,
            orderBy="startTime",
            maxResults=2500,
            showDeleted=False,
            pageToken=page_token,
        ).execute()
        for event in response.get("items", []):
            if event.get("status") == "cancelled" or not _phone_matches_event(event, normalized_phone):
                continue
            start_dt = _event_datetime(event, "start")
            end_dt = _event_datetime(event, "end")
            if start_dt is None or end_dt is None:
                continue
            description = event.get("description", "")
            matches.append({
                "event_id": event.get("id"),
                "customer_name": _description_field(description, "Cliente"),
                "service_name": _description_field(description, "Servicio") or event.get("summary", "Cita"),
                "summary": event.get("summary", "Cita"),
                "date": start_dt.strftime("%Y-%m-%d"),
                "time": start_dt.strftime("%H:%M"),
                "end_time": end_dt.strftime("%H:%M"),
                "duration_minutes": max(1, int((end_dt - start_dt).total_seconds() // 60)),
                "timezone": str(TZ),
            })
        page_token = response.get("nextPageToken")
        if not page_token:
            break

    matches.sort(key=lambda item: (item["date"], item["time"]))
    return {
        "status": "found" if matches else "not_found",
        "business_id": business_id,
        "count": len(matches),
        "appointments": matches[:max(1, min(int(limit), 20))],
        "message": "Se encontraron citas asociadas a ese teléfono." if matches else "No encontré citas futuras o recientes con ese teléfono.",
    }


def cancel_appointment(event_id, customer_phone, confirmed, business_id=None):
    if confirmed is not True:
        raise ValueError("La cancelación requiere confirmación explícita del cliente.")
    phone = validate_lookup_phone(customer_phone)
    business_id = validate_business_id(business_id or BUSINESS_ID)
    service, calendar_id = get_calendar_service(business_id)
    if service is None:
        return {"status": "calendar_not_connected", "message": "Google Calendar no está conectado. No se canceló la cita."}

    event = _get_customer_event(service, calendar_id, event_id, phone)
    start_dt = _event_datetime(event, "start")
    summary = event.get("summary", "Cita")
    service.events().delete(calendarId=calendar_id, eventId=event_id).execute()
    return {
        "status": "cancelled",
        "business_id": business_id,
        "event_id": event_id,
        "summary": summary,
        "date": start_dt.strftime("%Y-%m-%d") if start_dt else None,
        "time": start_dt.strftime("%H:%M") if start_dt else None,
        "message": "La cita fue cancelada correctamente en Google Calendar.",
    }


def reschedule_appointment(
    event_id, customer_phone, new_date, new_time, duration_minutes,
    confirmed, requested_weekday="", business_id=None,
):
    if confirmed is not True:
        raise ValueError("El cambio de horario requiere confirmación explícita del cliente.")
    phone = validate_lookup_phone(customer_phone)
    new_start = parse_date_time(new_date, new_time)
    validate_future_start(new_start)
    validate_requested_weekday(new_start, requested_weekday)
    duration = normalize_duration(duration_minutes)

    business_id = validate_business_id(business_id or BUSINESS_ID)
    service, calendar_id = get_calendar_service(business_id)
    if service is None:
        return {"status": "calendar_not_connected", "message": "Google Calendar no está conectado. No se modificó la cita."}

    event = _get_customer_event(service, calendar_id, event_id, phone)
    new_end = new_start + timedelta(minutes=duration)

    # Check overlapping events while excluding the appointment being moved.
    response = service.events().list(
        calendarId=calendar_id,
        timeMin=new_start.isoformat(),
        timeMax=new_end.isoformat(),
        singleEvents=True,
        orderBy="startTime",
        maxResults=250,
        showDeleted=False,
    ).execute()
    conflicts = [
        item for item in response.get("items", [])
        if item.get("id") != event_id and _event_overlaps(new_start, new_end, item)
    ]
    if conflicts:
        return {
            "status": "not_available",
            "event_id": event_id,
            "date": new_start.strftime("%Y-%m-%d"),
            "time": new_start.strftime("%H:%M"),
            "message": "El nuevo horario está ocupado. La cita original se mantiene sin cambios.",
        }

    previous_start = _event_datetime(event, "start")
    event_resource = {
        "start": {"dateTime": new_start.isoformat(), "timeZone": str(TZ)},
        "end": {"dateTime": new_end.isoformat(), "timeZone": str(TZ)},
    }
    updated = service.events().patch(
        calendarId=calendar_id,
        eventId=event_id,
        body=event_resource,
    ).execute()
    return {
        "status": "rescheduled",
        "business_id": business_id,
        "event_id": event_id,
        "previous_date": previous_start.strftime("%Y-%m-%d") if previous_start else None,
        "previous_time": previous_start.strftime("%H:%M") if previous_start else None,
        "date": new_start.strftime("%Y-%m-%d"),
        "time": new_start.strftime("%H:%M"),
        "message": "La cita fue reprogramada correctamente en Google Calendar.",
    }


def business_datetime():
    now = datetime.now(TZ)
    weekdays = ["lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"]
    return {
        "now": now.isoformat(),
        "date": now.strftime("%Y-%m-%d"),
        "time": now.strftime("%H:%M:%S"),
        "weekday": weekdays[now.weekday()],
        "timezone": str(TZ),
        "tomorrow_date": (now + timedelta(days=1)).strftime("%Y-%m-%d"),
        "tomorrow_weekday": weekdays[(now + timedelta(days=1)).weekday()],
        "message": "Usa esta fecha y hora local para interpretar expresiones como hoy, mañana y los días de la semana.",
    }


def check_availability(start_dt, duration_minutes=60, business_id=None, requested_weekday=""):
    validate_future_start(start_dt)
    validate_requested_weekday(start_dt, requested_weekday)
    business_id = validate_business_id(business_id or BUSINESS_ID)
    service, calendar_id = get_calendar_service(business_id)

    if service is None:
        return {
            "available": False,
            "calendar_connected": False,
            "code": "calendar_not_connected",
            "business_id": business_id,
            "message": "Google Calendar todavía no está conectado para este negocio. No se puede confirmar disponibilidad.",
        }

    end_dt = start_dt + timedelta(minutes=duration_minutes)
    body = {
        "timeMin": start_dt.isoformat(),
        "timeMax": end_dt.isoformat(),
        "timeZone": str(TZ),
        "items": [{"id": calendar_id}],
    }
    result = service.freebusy().query(body=body).execute()
    calendar_data = result.get("calendars", {}).get(calendar_id)

    if calendar_data is None:
        raise RuntimeError("Google Calendar no devolvió información del calendario autorizado.")
    if calendar_data.get("errors"):
        raise RuntimeError("Google Calendar rechazó la consulta de disponibilidad. Revisa el acceso al calendario.")

    busy = calendar_data.get("busy", [])
    return {
        "available": len(busy) == 0,
        "calendar_connected": True,
        "code": "available" if len(busy) == 0 else "busy",
        "business_id": business_id,
        "busy": busy,
        "start": start_dt.isoformat(),
        "end": end_dt.isoformat(),
        "date": start_dt.strftime("%Y-%m-%d"),
        "time": start_dt.strftime("%H:%M"),
        "message": "El horario está disponible." if len(busy) == 0 else "El horario no está disponible.",
    }


def book_appointment(
    start_dt,
    duration_minutes,
    customer_name,
    customer_phone,
    service_name,
    notes="",
    business_id=None,
    requested_weekday="",
):
    validate_future_start(start_dt)
    validate_requested_weekday(start_dt, requested_weekday)
    business_id = validate_business_id(business_id or BUSINESS_ID)
    service, calendar_id = get_calendar_service(business_id)

    if service is None:
        return {
            "status": "calendar_not_connected",
            "calendar_connected": False,
            "business_id": business_id,
            "message": "Google Calendar todavía no está conectado. La cita no fue creada.",
        }

    customer_name = (customer_name or "").strip()
    customer_phone = (customer_phone or "").strip()
    service_name = (service_name or "").strip()
    notes = (notes or "").strip()

    if not customer_name:
        raise ValueError("Falta el nombre del cliente.")
    if not service_name:
        raise ValueError("Falta el servicio.")
    customer_phone = validate_customer_phone(customer_phone)

    availability = check_availability(start_dt, duration_minutes, business_id, requested_weekday)
    if not availability.get("available"):
        return {
            "status": "not_available" if availability.get("calendar_connected") else "calendar_not_connected",
            "message": "Ese horario no está disponible o no se pudo verificar. La cita no fue creada.",
            "availability": availability,
        }

    end_dt = start_dt + timedelta(minutes=duration_minutes)
    event = {
        "summary": f"{service_name} - {customer_name}",
        "description": (
            f"Negocio: {BUSINESS_NAME}\n"
            f"Business ID: {business_id}\n"
            f"Cliente: {customer_name}\n"
            f"Teléfono: {customer_phone}\n"
            f"Servicio: {service_name}\n"
            f"Notas: {notes}"
        ),
        "start": {"dateTime": start_dt.isoformat(), "timeZone": str(TZ)},
        "end": {"dateTime": end_dt.isoformat(), "timeZone": str(TZ)},
    }
    created = service.events().insert(calendarId=calendar_id, body=event).execute()
    return {
        "status": "booked",
        "calendar_connected": True,
        "business_id": business_id,
        "event_id": created.get("id"),
        "date": start_dt.strftime("%Y-%m-%d"),
        "time": start_dt.strftime("%H:%M"),
        "message": "Cita creada correctamente en Google Calendar.",
    }


def business_info(business_id=None):
    business_id = validate_business_id(business_id or BUSINESS_ID)
    status = calendar_status(business_id)
    return {
        "business_id": business_id,
        "business_name": BUSINESS_NAME,
        "phone": BUSINESS_PHONE,
        "address": BUSINESS_ADDRESS,
        "timezone": str(TZ),
        "calendar_connected": status.get("connected", False),
        "message": "Información del negocio.",
    }


def product_catalog():
    raw = os.getenv("PRODUCTS_JSON", "[]").strip()
    try:
        products = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("PRODUCTS_JSON no contiene JSON válido.") from exc
    if not isinstance(products, list):
        raise ValueError("PRODUCTS_JSON debe ser una lista.")
    return {"business_id": BUSINESS_ID, "products": products, "count": len(products)}


def find_product(args):
    catalog = product_catalog()["products"]
    query = str(args.get("query", "")).strip().lower()
    if not query:
        raise ValueError("Falta query del producto.")
    matches = [p for p in catalog if query in json.dumps(p, ensure_ascii=False).lower()]
    return {"business_id": BUSINESS_ID, "query": query, "matches": matches, "count": len(matches)}


def create_order(args):
    """Validate an order draft; persistent sales/inventory is not enabled yet."""
    items = args.get("items", [])
    customer_name = str(args.get("customer_name", "")).strip()
    customer_phone = str(args.get("customer_phone", "")).strip()
    if not isinstance(items, list) or not items:
        raise ValueError("El pedido debe contener al menos un producto.")
    if not customer_name:
        raise ValueError("Falta el nombre del cliente.")
    return {
        "status": "order_ready",
        "business_id": BUSINESS_ID,
        "customer_name": customer_name,
        "customer_phone": customer_phone,
        "items": items,
        "message": "Pedido preparado como borrador. Todavía no se guardó ni se cobró.",
    }


def handle_tool(name, args):
    args = args or {}
    business_id = args.get("business_id") or BUSINESS_ID

    if name == "business_info":
        return business_info(business_id)

    if name == "check_availability":
        start = parse_date_time(args.get("date"), args.get("time"), args.get("start"))
        duration = normalize_duration(args.get("duration_minutes", 60))
        return check_availability(start, duration, business_id, args.get("requested_weekday", ""))

    if name == "book_appointment":
        start = parse_date_time(args.get("date"), args.get("time"), args.get("start"))
        duration = normalize_duration(args.get("duration_minutes", 60))
        return book_appointment(
            start_dt=start,
            duration_minutes=duration,
            customer_name=args.get("customer_name", ""),
            customer_phone=args.get("customer_phone", ""),
            service_name=args.get("service_name", ""),
            notes=args.get("notes", ""),
            business_id=business_id,
            requested_weekday=args.get("requested_weekday", ""),
        )

    if name == "business_datetime":
        return business_datetime()

    if name == "find_appointments":
        return find_appointments(args.get("customer_phone", ""), business_id)

    if name == "cancel_appointment":
        return cancel_appointment(
            event_id=args.get("event_id", ""),
            customer_phone=args.get("customer_phone", ""),
            confirmed=args.get("confirmed", False),
            business_id=business_id,
        )

    if name == "reschedule_appointment":
        return reschedule_appointment(
            event_id=args.get("event_id", ""),
            customer_phone=args.get("customer_phone", ""),
            new_date=args.get("new_date", ""),
            new_time=args.get("new_time", ""),
            duration_minutes=args.get("duration_minutes", 60),
            confirmed=args.get("confirmed", False),
            requested_weekday=args.get("requested_weekday", ""),
            business_id=business_id,
        )

    if name == "product_catalog":
        return product_catalog()
    if name == "find_product":
        return find_product(args)
    if name == "create_order":
        return create_order(args)

    return {"status": "error", "code": "unknown_tool", "message": f"Herramienta desconocida: {name}"}



# ============================================================
# TAMPI SAAS 1.4 — WhatsApp + Text AI
# ============================================================

WHATSAPP_SYSTEM_PROMPT = os.getenv(
    "TAMPI_WHATSAPP_SYSTEM_PROMPT",
    """Eres TAMPI, el asistente virtual del negocio.
Habla en español latinoamericano de forma natural, breve y amable.
Haz una sola pregunta a la vez.
No inventes disponibilidad, fechas, precios ni datos.
La fecha y hora del negocio se encuentran en America/Guayaquil.

Para citas:
1) Identifica servicio, fecha concreta y hora.
2) Usa business_datetime para interpretar hoy, mañana, pasado mañana y días de semana.
3) Usa check_availability antes de reservar o reprogramar.
4) Para reservar pide nombre y utiliza como teléfono del cliente el número de WhatsApp que recibiste.
5) Resume la cita y pide confirmación explícita antes de book_appointment.
6) Para cancelar o reprogramar primero usa find_appointments.
7) Nunca canceles ni reprogrames sin identificar la cita correcta y obtener confirmación explícita.
8) Si una herramienta devuelve un error, explica el problema y no inventes un resultado.
"""
)

WHATSAPP_TOOL_NAMES = {
    "business_info",
    "business_datetime",
    "check_availability",
    "book_appointment",
    "find_appointments",
    "cancel_appointment",
    "reschedule_appointment",
    "product_catalog",
    "find_product",
    "create_order",
}


def _whatsapp_tool_schema(name, description, properties, required):
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        },
    }


def whatsapp_ai_tools():
    return [
        _whatsapp_tool_schema(
            "business_datetime",
            "Obtiene la fecha y hora actuales del negocio.",
            {}, []
        ),
        _whatsapp_tool_schema(
            "business_info",
            "Obtiene información básica del negocio.",
            {}, []
        ),
        _whatsapp_tool_schema(
            "check_availability",
            "Consulta disponibilidad real en Google Calendar.",
            {
                "date": {"type": "string"},
                "time": {"type": "string"},
                "duration_minutes": {"type": "number"},
                "requested_weekday": {"type": "string"},
            },
            ["date", "time", "duration_minutes", "requested_weekday"],
        ),
        _whatsapp_tool_schema(
            "book_appointment",
            "Crea una cita real en Google Calendar después de disponibilidad y confirmación.",
            {
                "date": {"type": "string"},
                "time": {"type": "string"},
                "duration_minutes": {"type": "number"},
                "customer_name": {"type": "string"},
                "customer_phone": {"type": "string"},
                "service_name": {"type": "string"},
                "notes": {"type": "string"},
                "requested_weekday": {"type": "string"},
            },
            ["date", "time", "duration_minutes", "customer_name", "customer_phone",
             "service_name", "notes", "requested_weekday"],
        ),
        _whatsapp_tool_schema(
            "find_appointments",
            "Busca citas del cliente por teléfono.",
            {"customer_phone": {"type": "string"}},
            ["customer_phone"],
        ),
        _whatsapp_tool_schema(
            "cancel_appointment",
            "Cancela una cita solo con identificación y confirmación explícita.",
            {
                "event_id": {"type": "string"},
                "customer_phone": {"type": "string"},
                "confirmed": {"type": "boolean"},
            },
            ["event_id", "customer_phone", "confirmed"],
        ),
        _whatsapp_tool_schema(
            "reschedule_appointment",
            "Reprograma una cita solo con identificación, disponibilidad y confirmación.",
            {
                "event_id": {"type": "string"},
                "customer_phone": {"type": "string"},
                "new_date": {"type": "string"},
                "new_time": {"type": "string"},
                "duration_minutes": {"type": "number"},
                "confirmed": {"type": "boolean"},
                "requested_weekday": {"type": "string"},
            },
            ["event_id", "customer_phone", "new_date", "new_time",
             "duration_minutes", "confirmed", "requested_weekday"],
        ),
        _whatsapp_tool_schema(
            "product_catalog",
            "Obtiene el catálogo de productos configurado.",
            {}, []
        ),
        _whatsapp_tool_schema(
            "find_product",
            "Busca productos por nombre, código o texto.",
            {"query": {"type": "string"}},
            ["query"],
        ),
        _whatsapp_tool_schema(
            "create_order",
            "Prepara un pedido como borrador; no procesa pagos.",
            {
                "customer_name": {"type": "string"},
                "customer_phone": {"type": "string"},
                "items": {"type": "array"},
            },
            ["customer_name", "customer_phone", "items"],
        ),
    ]


def _whatsapp_db_history(customer_phone, business_id, limit=16):
    if not DATABASE_URL:
        return []
    init_database()
    factory = get_session_factory()
    with factory() as db:
        rows = db.scalars(
            select(WhatsAppMessage)
            .where(
                WhatsAppMessage.business_id == business_id,
                WhatsAppMessage.customer_phone == customer_phone,
            )
            .order_by(WhatsAppMessage.created_at.desc())
            .limit(limit)
        ).all()
    rows.reverse()
    result = []
    for row in rows:
        role = "user" if row.direction == "inbound" else "assistant"
        result.append({"role": role, "content": row.content})
    return result


def _save_whatsapp_message(business_id, wa_message_id, customer_phone, direction, content, message_type="text"):
    if not DATABASE_URL:
        return
    init_database()
    factory = get_session_factory()
    with factory() as db:
        if wa_message_id:
            existing = db.scalar(
                select(WhatsAppMessage).where(WhatsAppMessage.wa_message_id == wa_message_id)
            )
            if existing:
                return
        db.add(WhatsAppMessage(
            business_id=business_id,
            wa_message_id=wa_message_id or secrets.token_hex(16),
            customer_phone=customer_phone,
            direction=direction,
            message_type=message_type,
            content=content or "",
            created_at=datetime.now(timezone.utc),
        ))
        db.commit()


def _whatsapp_send_text(to, body):
    if not WHATSAPP_ACCESS_TOKEN or not WHATSAPP_PHONE_NUMBER_ID:
        raise RuntimeError(
            "WhatsApp no está configurado: faltan WHATSAPP_ACCESS_TOKEN o WHATSAPP_PHONE_NUMBER_ID."
        )
    url = f"https://graph.facebook.com/{WHATSAPP_API_VERSION}/{WHATSAPP_PHONE_NUMBER_ID}/messages"
    headers = {
        "Authorization": f"Bearer {WHATSAPP_ACCESS_TOKEN}",
        "Content-Type": "application/json",
    }
    payload = {
        "messaging_product": "whatsapp",
        "to": str(to),
        "type": "text",
        "text": {"preview_url": False, "body": str(body)[:4096]},
    }
    response = requests.post(url, headers=headers, json=payload, timeout=30)
    if response.status_code >= 400:
        raise RuntimeError(f"WhatsApp API {response.status_code}: {response.text[:1000]}")
    return response.json()


def _verify_whatsapp_signature(raw_body):
    if not WHATSAPP_APP_SECRET:
        return True
    signature = request.headers.get("X-Hub-Signature-256", "")
    if not signature.startswith("sha256="):
        return False
    expected = hmac.new(
        WHATSAPP_APP_SECRET.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(signature[7:], expected)


def _whatsapp_ai_reply(customer_phone, user_text, business_id):
    if not GROQ_API_KEY:
        raise RuntimeError("Falta GROQ_API_KEY en Render para responder mensajes de WhatsApp.")

    messages = [{"role": "system", "content": WHATSAPP_SYSTEM_PROMPT}]
    messages.extend(_whatsapp_db_history(customer_phone, business_id))
    messages.append({
        "role": "user",
        "content": user_text,
    })

    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type": "application/json",
    }

    for _ in range(6):
        payload = {
            "model": GROQ_MODEL,
            "messages": messages,
            "tools": whatsapp_ai_tools(),
            "tool_choice": "auto",
            "parallel_tool_calls": False,
            "temperature": 0.2,
            "max_completion_tokens": 1200,
        }
        response = requests.post(url, headers=headers, json=payload, timeout=60)
        if response.status_code >= 400:
            raise RuntimeError(f"Groq API {response.status_code}: {response.text[:1000]}")
        data = response.json()
        message = data["choices"][0]["message"]
        tool_calls = message.get("tool_calls") or []

        assistant_message = {
            "role": "assistant",
            "content": message.get("content") or "",
        }
        if tool_calls:
            assistant_message["tool_calls"] = tool_calls
        messages.append(assistant_message)

        if not tool_calls:
            return (message.get("content") or "¿En qué puedo ayudarte?").strip()

        for tool_call in tool_calls:
            fn = tool_call.get("function", {})
            name = fn.get("name")
            raw_args = fn.get("arguments", "{}")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                if not isinstance(args, dict):
                    raise ValueError("Argumentos inválidos.")
                # WhatsApp owns the phone identity; do not let the model switch it.
                if name in {"book_appointment", "find_appointments", "cancel_appointment", "reschedule_appointment"}:
                    args["customer_phone"] = normalize_phone(customer_phone)
                result = handle_tool(name, args)
            except Exception as exc:
                result = {"status": "error", "message": str(exc)}

            messages.append({
                "role": "tool",
                "tool_call_id": tool_call.get("id"),
                "name": name,
                "content": json.dumps(result, ensure_ascii=False),
            })

    raise RuntimeError("La conversación de WhatsApp superó el límite de pasos de herramientas.")


def _process_whatsapp_text(customer_phone, text, wa_message_id, business_id):
    # Idempotency: Meta can retry webhooks. If this message already exists, do nothing.
    if DATABASE_URL:
        init_database()
        factory = get_session_factory()
        with factory() as db:
            existing = db.scalar(
                select(WhatsAppMessage).where(WhatsAppMessage.wa_message_id == wa_message_id)
            )
            if existing:
                return {"duplicate": True}

    _save_whatsapp_message(
        business_id, wa_message_id, customer_phone, "inbound", text, "text"
    )

    reply = _whatsapp_ai_reply(customer_phone, text, business_id)
    api_result = _whatsapp_send_text(customer_phone, reply)

    sent_id = ""
    try:
        sent_id = api_result["messages"][0]["id"]
    except Exception:
        sent_id = secrets.token_hex(16)

    _save_whatsapp_message(
        business_id, sent_id, customer_phone, "outbound", reply, "text"
    )
    return {"duplicate": False, "reply": reply, "meta": api_result}



def vapi_result(tool_id, result=None, error=None):
    item = {"toolCallId": tool_id}
    payload = result if error is None else {
        "status": "error",
        "code": "tool_error",
        "message": str(error).replace("\n", " "),
    }
    item["result"] = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return item


def _admin_page(message="", error=False):
    if not session.get("tampi_admin"):
        return render_template(
            "admin_google_login.html",
            error=message if error else "",
            config_business_id=BUSINESS_ID,
        )

    business_id = session.get("oauth_business_id", BUSINESS_ID)
    state = calendar_status(business_id)
    return render_template(
        "admin_google_connect.html",
        business_id=business_id,
        calendar_id=session.get("oauth_calendar_id", DEFAULT_CALENDAR_ID),
        connected=state.get("connected", False),
        connected_at=state.get("connected_at"),
        message=message,
        error=error,
    )


@app.get("/")
def index():
    status = calendar_status(BUSINESS_ID)
    return render_template(
        "index.html",
        business_name=BUSINESS_NAME,
        calendar_enabled=status.get("connected", False),
        business_id=BUSINESS_ID,
    )


@app.get("/health")
def health():
    db_ok = database_ready()
    status = calendar_status(BUSINESS_ID) if db_ok else {"connected": False}
    return jsonify({
        "ok": True,
        "service": "TAMPI SAAS 1.4",
        "business_id": BUSINESS_ID,
        "database_configured": bool(DATABASE_URL),
        "database_ok": db_ok,
        "google_oauth_configured": google_oauth_configured(),
        "calendar_connected": status.get("connected", False),
        "master_key_configured": bool(TAMPI_MASTER_KEY),
        "timezone": str(TZ),
        "channels": {"voice": True, "whatsapp": bool(WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID), "web": True},
        "whatsapp_configured": bool(WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID and WHATSAPP_VERIFY_TOKEN),
        "groq_configured": bool(GROQ_API_KEY),
        "saas_foundation": True,
    })


@app.route("/admin/google-connect", methods=["GET", "POST"])
def admin_google_connect():
    if request.method == "GET":
        if not session.get("tampi_admin"):
            return _admin_page()
        return _admin_page()

    # First step: authenticate the business administrator before starting OAuth.
    submitted_token = request.form.get("admin_token", "")
    if not TAMPI_ADMIN_TOKEN or not hmac.compare_digest(submitted_token, TAMPI_ADMIN_TOKEN):
        return _admin_page("Clave de administración incorrecta.", error=True), 401

    if not TAMPI_MASTER_KEY:
        return _admin_page("Falta TAMPI_MASTER_KEY en Render.", error=True), 503
    if not DATABASE_URL or not database_ready():
        return _admin_page("Falta DATABASE_URL o la base de datos no está disponible.", error=True), 503
    if not google_oauth_configured():
        return _admin_page("Faltan las variables de configuración OAuth de Google en Render.", error=True), 503

    try:
        business_id = validate_business_id(request.form.get("business_id", BUSINESS_ID))
    except ValueError as exc:
        return _admin_page(str(exc), error=True), 400

    calendar_id = (request.form.get("calendar_id") or DEFAULT_CALENDAR_ID).strip() or "primary"
    session.clear()
    session.permanent = True
    session["tampi_admin"] = True
    session["oauth_business_id"] = business_id
    session["oauth_calendar_id"] = calendar_id
    return redirect("/admin/google-connect")


@app.post("/admin/google-logout")
def admin_google_logout():
    session.clear()
    return redirect("/admin/google-connect")


@app.get("/oauth2/start")
def oauth_start():
    if not session.get("tampi_admin"):
        return redirect("/admin/google-connect")
    if not TAMPI_MASTER_KEY or not database_ready():
        return _admin_page("La base de datos o TAMPI_MASTER_KEY no está configurada.", error=True), 503

    try:
        flow = make_oauth_flow()
        authorization_url, state = flow.authorization_url(
            access_type="offline",
            include_granted_scopes="true",
            prompt="consent",
        )
        session["oauth_state"] = state
        return redirect(authorization_url)
    except Exception as exc:
        app.logger.exception("No se pudo iniciar OAuth.")
        return _admin_page(f"No se pudo iniciar la autorización: {exc}", error=True), 500


@app.get("/oauth2/callback")
def oauth_callback():
    if not session.get("tampi_admin"):
        return redirect("/admin/google-connect")

    if request.args.get("error"):
        return _admin_page("Google canceló o rechazó la autorización.", error=True), 400

    expected_state = session.get("oauth_state", "")
    received_state = request.args.get("state", "")
    if not expected_state or not received_state or not hmac.compare_digest(expected_state, received_state):
        return _admin_page("La validación de seguridad OAuth no coincidió. Vuelve a iniciar la conexión.", error=True), 400

    code = request.args.get("code", "")
    if not code:
        return _admin_page("Google no devolvió el código de autorización.", error=True), 400

    try:
        flow = make_oauth_flow(state=expected_state)
        flow.fetch_token(code=code)
        credentials = flow.credentials

        business_id = validate_business_id(session.get("oauth_business_id", BUSINESS_ID))
        calendar_id = session.get("oauth_calendar_id", DEFAULT_CALENDAR_ID)

        # prompt=consent should return a refresh token. Refuse to claim success
        # if a durable offline authorization was not granted.
        if not credentials.refresh_token:
            raise RuntimeError(
                "Google no devolvió un refresh token. Vuelve a conectar y acepta todos los permisos solicitados."
            )

        save_connection(business_id, calendar_id, credentials.to_json())
        session.pop("oauth_state", None)
        return _admin_page("Google Calendar quedó conectado correctamente.", error=False)
    except Exception as exc:
        app.logger.exception("Falló el callback OAuth de Google.")
        safe_message = str(exc)
        return _admin_page(f"No se pudo guardar la conexión: {safe_message}", error=True), 500


@app.post("/admin/google-disconnect")
def admin_google_disconnect():
    if not session.get("tampi_admin"):
        return redirect("/admin/google-connect")
    business_id = validate_business_id(session.get("oauth_business_id", BUSINESS_ID))
    if DATABASE_URL:
        init_database()
        factory = get_session_factory()
        with factory() as db:
            row = db.get(CalendarConnection, business_id)
            if row:
                db.delete(row)
                db.commit()
    return _admin_page("El calendario quedó desconectado.", error=False)


@app.post("/webhook/vapi")
def vapi_webhook():
    payload = request.get_json(silent=True) or {}
    message = payload.get("message", {})
    if message.get("type") != "tool-calls":
        return jsonify({"received": True})

    results = []
    tool_calls = message.get("toolCallList", [])
    for call in tool_calls:
        tool_id = call.get("id") or call.get("toolCallId")
        function = call.get("function", {})
        name = function.get("name")
        args = function.get("arguments", {})
        try:
            if isinstance(args, str):
                args = json.loads(args)
            if not isinstance(args, dict):
                raise ValueError("Los argumentos de la herramienta deben ser un objeto JSON.")
            result = handle_tool(name, args)
            results.append(vapi_result(tool_id, result=result))
        except Exception as exc:
            app.logger.exception("Error procesando herramienta Vapi %s", name)
            results.append(vapi_result(tool_id, error=exc))

    return jsonify({"results": results})


@app.get("/webhook/whatsapp")
def whatsapp_verify():
    mode = request.args.get("hub.mode")
    token = request.args.get("hub.verify_token")
    challenge = request.args.get("hub.challenge")
    expected = WHATSAPP_VERIFY_TOKEN
    if mode == "subscribe" and token and expected and hmac.compare_digest(token, expected):
        return challenge, 200
    return "Verification failed", 403


@app.post("/webhook/whatsapp")
def whatsapp_webhook():
    raw_body = request.get_data(cache=True)
    if not _verify_whatsapp_signature(raw_body):
        return jsonify({"ok": False, "error": "invalid_signature"}), 403

    payload = request.get_json(silent=True) or {}
    if payload.get("object") != "whatsapp_business_account":
        return jsonify({"ok": True, "ignored": True})

    processed = 0
    ignored = 0
    errors = 0

    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            metadata = value.get("metadata", {})
            incoming_phone_number_id = str(metadata.get("phone_number_id") or "").strip()

            # For the first SaaS pilot, route the configured WhatsApp number
            # to BUSINESS_ID. Later, phone_number_id -> business_id can live in DB.
            if WHATSAPP_PHONE_NUMBER_ID and incoming_phone_number_id and incoming_phone_number_id != WHATSAPP_PHONE_NUMBER_ID:
                ignored += 1
                continue

            for msg in value.get("messages", []):
                msg_id = msg.get("id", "")
                from_phone = normalize_phone(msg.get("from", ""))
                msg_type = msg.get("type", "")

                if not msg_id or not from_phone:
                    ignored += 1
                    continue

                if msg_type != "text":
                    ignored += 1
                    try:
                        _whatsapp_send_text(
                            from_phone,
                            "Por ahora puedo atender mensajes de texto. Escríbeme tu consulta y te ayudo."
                        )
                    except Exception:
                        app.logger.exception("No se pudo responder mensaje WhatsApp no textual.")
                    continue

                text_body = ((msg.get("text") or {}).get("body") or "").strip()
                if not text_body:
                    ignored += 1
                    continue

                try:
                    result = _process_whatsapp_text(
                        customer_phone=from_phone,
                        text=text_body,
                        wa_message_id=msg_id,
                        business_id=BUSINESS_ID,
                    )
                    if result.get("duplicate"):
                        ignored += 1
                    else:
                        processed += 1
                except Exception:
                    errors += 1
                    app.logger.exception("Error procesando mensaje de WhatsApp.")
                    try:
                        _whatsapp_send_text(
                            from_phone,
                            "Disculpa, tuve un problema momentáneo. Intenta nuevamente en unos segundos."
                        )
                    except Exception:
                        app.logger.exception("No se pudo enviar el mensaje de error a WhatsApp.")

    return jsonify({
        "ok": True,
        "channel": "whatsapp",
        "business_id": BUSINESS_ID,
        "processed": processed,
        "ignored": ignored,
        "errors": errors,
    }), 200


if __name__ == "__main__":
    port = int(os.getenv("PORT", "10000"))
    app.run(host="0.0.0.0", port=port)
