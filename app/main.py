from fastapi import FastAPI, HTTPException, Security
from fastapi.security.api_key import APIKeyHeader
from pydantic import BaseModel
import uuid

app = FastAPI(title="RBAC Chatbot Backend")

# --- Users & Roles ---
USERS = {
    "alice": {"password": "alice123", "role": "intern"},
    "bob": {"password": "bob123", "role": "finance"},
    "carol": {"password": "carol123", "role": "admin"},
}

# --- Token storage ---
valid_access_tokens = {}
refresh_tokens = {}

# --- Permissions ---
PERMISSIONS = {
    "intern": ["search"],
    "finance": ["search", "finance_report"],
    "admin": ["search", "finance_report", "manage_users"]
}

# --- Security header ---
api_key_header = APIKeyHeader(name="authorization", auto_error=False)

# --- Request Models ---
class LoginRequest(BaseModel):
    username: str
    password: str

class RefreshRequest(BaseModel):
    refresh_token: str

# --- Auth endpoints ---
@app.post("/auth/login")
def login(data: LoginRequest):
    user = USERS.get(data.username)
    if not user or data.password != user["password"]:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    access_token = str(uuid.uuid4())
    refresh_token = str(uuid.uuid4())
    valid_access_tokens[access_token] = data.username
    refresh_tokens[refresh_token] = data.username
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "role": user["role"]
    }

@app.post("/auth/refresh")
def refresh(data: RefreshRequest):
    username = refresh_tokens.get(data.refresh_token)
    if not username:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    new_access_token = str(uuid.uuid4())
    valid_access_tokens[new_access_token] = username
    return {"access_token": new_access_token}

# --- Helper function for RBAC ---
def check_permission(token: str, permission: str):
    if not token:
        raise HTTPException(status_code=401, detail="Missing token")
    token = token.replace("Bearer ", "")
    username = valid_access_tokens.get(token)
    if not username:
        raise HTTPException(status_code=401, detail="Invalid token")
    role = USERS[username]["role"]
    if permission not in PERMISSIONS.get(role, []):
        raise HTTPException(status_code=403, detail="Permission denied")
    return True

# --- Protected endpoints ---
@app.get("/search")
def search(authorization: str = Security(api_key_header)):
    check_permission(authorization, "search")
    return {"message": "Search endpoint accessed successfully"}

@app.get("/finance_report")
def finance_report(authorization: str = Security(api_key_header)):
    check_permission(authorization, "finance_report")
    return {"message": "Finance report accessed"}

@app.get("/manage_users")
def manage_users(authorization: str = Security(api_key_header)):
    check_permission(authorization, "manage_users")
    return {"message": "User management accessed"}