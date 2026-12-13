from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
import re
import secrets
from typing import Protocol
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from workers import asgi, env as worker_env

app = FastAPI(title="Exposure Intelligence", version="0.6.0")
RESULT_TTL = timedelta(hours=4)
PROFILE_TTL = RESULT_TTL
STALE_JOB_AFTER = timedelta(hours=1)
TOMBSTONE_TTL = timedelta(hours=24)
MAX_CODE_ATTEMPTS = 5
LOGIN_CODE_TTL = timedelta(minutes=10)
LOGIN_CHALLENGES_PER_HOUR = 3
SESSION_IDLE = timedelta(minutes=30)
SESSION_ABSOLUTE = timedelta(hours=8)
SESSION_COOKIE = "__Host-ei_session"
ALLOWED_KINDS = {"email", "phone", "username", "name"}
MAX_IDENTIFIERS = 10
