import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
import uuid
from contextlib import closing
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from . import auth
from .storage import Storage

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
static = Path(__file__).with_name("static")
MAX_BYTES = 5 * 1024 * 1024
TOKEN_PATTERN = re.compile(r"([0-9a-f]{32})\.([A-Za-z0-9_-]{43})")


@cache
def storage():
    return Storage(os.environ["CASES_TABLE"], os.environ["DOCUMENTS_BUCKET"])


Agent = Annotated[str, Depends(auth.current_agent)]
Repo = Annotated[Storage, Depends(storage)]
Write = [Depends(auth.require_origin)]


def log_event(event, **fields):
    print(
        json.dumps({"event": event, "time": datetime.now(UTC).isoformat(), **fields}),
        flush=True,
    )


@app.middleware("http")
async def response_headers(request, call_next):
    request.state.request_id = uuid.uuid4().hex
    try:
        response = await call_next(request)
    except Exception:  # noqa: BLE001 - prevent request data from reaching runtime logs
        log_event("request_failed", request_id=request.state.request_id)
        response = JSONResponse({"detail": "Service indisponible"}, 500)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            "Referrer-Policy": "no-referrer",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": request.state.request_id,
        }
    )
    return response


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/")
@app.get("/depot")
def home():
    return FileResponse(static / "index.html")


@app.get("/style.css")
def styles():
    return FileResponse(static / "style.css")


@app.get("/app.js")
def script():
    return FileResponse(static / "app.js")


app.get("/auth/login")(auth.login)
app.get("/auth/callback")(auth.callback)
app.post("/auth/logout", dependencies=Write)(auth.logout)


class Decision(BaseModel):
    decision: Literal["retenu", "non_retenu"]


def case_view(case):
    fields = (
        "case_id",
        "created_at",
        "expires_at",
        "documents",
        "decision",
        "decided_at",
        "purge_at",
        "purged_at",
    )
    return {key: case[key] for key in fields if key in case}


def owned_case(repo, case_id, agent, request, operation):
    case = repo.get(case_id)
    if not case:
        raise HTTPException(404, "Dossier introuvable")
    if case["owner"] != agent:
        log_event(
            "case_access_denied",
            request_id=request.state.request_id,
            operation=operation,
        )
        raise HTTPException(404, "Dossier introuvable")
    return case


@app.get("/api/cases")
def list_cases(agent: Agent, repo: Repo):
    return [case_view(case) for case in repo.list_cases(agent)]


@app.post("/api/cases", status_code=201, dependencies=Write)
def create_case(agent: Agent, repo: Repo):
    case_id = uuid.uuid4().hex
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    case = {
        "case_id": case_id,
        "owner": agent,
        "created_at": now,
        "expires_at": now + 7 * 86400,
        "token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "documents": [],
    }
    repo.create(case)
    return {**case_view(case), "deposit_path": f"/depot#{case_id}.{token}"}


@app.get("/api/cases/{case_id}")
def get_case(case_id: str, request: Request, agent: Agent, repo: Repo):
    return case_view(owned_case(repo, case_id, agent, request, "read"))


@app.post("/api/cases/{case_id}/decision", dependencies=Write)
def decide(self, case_id, owner, decision, now):
    table = self.table()
    try:
        table.update_item(
            Key={"case_id": case_id},
            ConditionExpression=(
                "#owner = :owner "
                "AND attribute_not_exists(#decided_at)"
            ),
            UpdateExpression=(
                "SET #decision = :decision, "
                "#decided_at = :now, "
                "#purge_at = :purge_at, "
                "#purge_partition = :queue "
                "REMOVE #token_hash"
            ),
            ExpressionAttributeNames={
                "#owner": "owner",
                "#decision": "decision",
                "#decided_at": "decided_at",
                "#purge_at": "purge_at",
                "#purge_partition": "purge_partition",
                "#token_hash": "token_hash",
            },
            ExpressionAttributeValues={
                ":owner": owner,
                ":decision": decision,
                ":now": now,
                ":purge_at": now + 30 * 24 * 3600,
                ":queue": "pending",
            },
        )
    except table.meta.client.exceptions.ConditionalCheckFailedException:
        return False
    return True



@app.get("/api/cases/{case_id}/documents/{document_id}")
def document(
    case_id: str, document_id: str, request: Request, agent: Agent, repo: Repo
):
    case = owned_case(repo, case_id, agent, request, "read")
    if case.get("purge_at", float("inf")) <= time.time() or not any(
        item["id"] == document_id for item in case["documents"]
    ):
        raise HTTPException(404, "Pièce introuvable")

    try:
        item = repo.s3.get_object(
            Bucket=repo.bucket, Key=f"cases/{case_id}/{document_id}"
        )
    except repo.s3.exceptions.NoSuchKey as error:
        raise HTTPException(404, "Pièce introuvable") from error

    def stream():
        with closing(item["Body"]) as body:
            yield from body.iter_chunks(chunk_size=65536)

    return StreamingResponse(
        stream(),
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="piece-portelune.pdf"'},
    )


def authorize_upload(repo, deposit_token):
    match = TOKEN_PATTERN.fullmatch(deposit_token)
    if not match:
        raise HTTPException(404, "Lien invalide ou expiré")
    case_id, token = match.groups()
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    case = repo.get(case_id)
    if (
        not case
        or case["expires_at"] <= time.time()
        or not hmac.compare_digest(case.get("token_hash", ""), token_hash)
    ):
        raise HTTPException(404, "Lien invalide ou expiré")
    if len(case["documents"]) >= 10:
        raise HTTPException(409, "Le dossier contient déjà dix pièces")
    return case_id, token_hash


def store_document(repo, case_id, token_hash, body):
    document_id = uuid.uuid4().hex
    key = f"cases/{case_id}/{document_id}"
    repo.s3.put_object(
        Bucket=repo.bucket,
        Key=key,
        Body=body,
        ContentType="application/pdf",
        ServerSideEncryption="AES256",
        IfNoneMatch="*",
    )
    if not repo.attach(
        case_id, token_hash, {"id": document_id, "uploaded_at": int(time.time())}
    ):
        repo.s3.delete_object(Bucket=repo.bucket, Key=key)
        raise HTTPException(409, "Le dossier ne reçoit plus de pièces")


@app.post("/api/deposits", status_code=201)
async def upload(
    request: Request,
    repo: Repo,
    deposit_token: Annotated[str, Header(alias="X-Deposit-Token")] = "",
):
    if request.headers.get("content-type") != "application/pdf":
        raise HTTPException(415, "Seules les pièces PDF sont acceptées")
    case_id, token_hash = await run_in_threadpool(authorize_upload, repo, deposit_token)
    with tempfile.SpooledTemporaryFile(max_size=MAX_BYTES) as body:
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_BYTES:
                raise HTTPException(413, "Pièce trop volumineuse (5 Mo maximum)")
            body.write(chunk)
        body.seek(0)
        if body.read(5) != b"%PDF-":
            raise HTTPException(415, "Format PDF invalide")
        body.seek(0)
        await run_in_threadpool(store_document, repo, case_id, token_hash, body)
    return Response(status_code=201)
