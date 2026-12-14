"""Zero-dependency pure-Python Multi-Cloud IAM DB token generators (AWS RDS/Aurora SigV4 & Azure Entra ID)."""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import os
import urllib.parse
import urllib.request
from typing import Any, Callable

AZURE_OSSRDBMS_RESOURCE = "https://ossrdbms-aad.database.windows.net"
AZURE_SQL_RESOURCE = "https://database.windows.net"


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _aws_uri_encode(val: str) -> str:
    return urllib.parse.quote(val, safe="-_.~")


def generate_aws_rds_iam_token(
    host: str,
    port: int,
    region: str,
    db_user: str,
    *,
    access_key_id: str | None = None,
    secret_access_key: str | None = None,
    session_token: str | None = None,
    now: _dt.datetime | None = None,
) -> str:
    """Generate a 15-minute AWS SigV4 presigned IAM authentication token for AWS RDS/Aurora Postgres & MySQL.

    Pure Python standard library — zero boto3 dependency required.
    """
    ak = access_key_id or os.environ.get("AWS_ACCESS_KEY_ID", "")
    sk = secret_access_key or os.environ.get("AWS_SECRET_ACCESS_KEY", "")
    st = session_token if session_token is not None else os.environ.get("AWS_SESSION_TOKEN", "")
    if not ak or not sk:
        raise ValueError("AWS credentials required (pass access_key_id/secret_access_key or set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)")
    if not host or not region or not db_user:
        raise ValueError("host, region, and db_user are required")

    ts = (now or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")
    host_port = f"{host}:{port}"
    scope = f"{date_stamp}/{region}/rds-db/aws4_request"

    params = {
        "Action": "connect",
        "DBUser": db_user,
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{ak}/{scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": "900",
        "X-Amz-SignedHeaders": "host",
    }
    if st:
        params["X-Amz-Security-Token"] = st

    canonical_query = "&".join(f"{_aws_uri_encode(k)}={_aws_uri_encode(params[k])}" for k in sorted(params))
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_request = "\n".join([
        "GET",
        "/",
        canonical_query,
        f"host:{host_port}\n",
        "host",
        payload_hash,
    ])
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    k_date = _hmac_sha256(("AWS4" + sk).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "rds-db")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    return f"{host_port}/?{canonical_query}&X-Amz-Signature={sig}"


def fetch_azure_entra_db_token(
    *,
    tenant_id: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    resource: str = AZURE_OSSRDBMS_RESOURCE,
    endpoint_override: str | None = None,
    timeout: float = 8.0,
    opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
) -> str:
    """Acquire an Azure Entra ID OAuth2 token for Azure PostgreSQL/MySQL Flexible Server or Azure SQL.

    Uses Service Principal client_credentials if tenant/client/secret are set, otherwise falls back
    to Azure Managed Identity (IDENTITY_ENDPOINT or Azure VM IMDS).
    """
    tid = tenant_id or os.environ.get("AZURE_TENANT_ID", "")
    cid = client_id or os.environ.get("AZURE_CLIENT_ID", "")
    csec = client_secret or os.environ.get("AZURE_CLIENT_SECRET", "")

    if tid and cid and csec:
        url = endpoint_override or f"https://login.microsoftonline.com/{urllib.parse.quote(tid)}/oauth2/v2.0/token"
        form = urllib.parse.urlencode({
            "grant_type": "client_credentials",
            "client_id": cid,
            "client_secret": csec,
            "scope": resource.rstrip("/") + "/.default",
        }).encode("utf-8")
        req = urllib.request.Request(url, data=form, method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"})
    else:
        id_ep = endpoint_override or os.environ.get("IDENTITY_ENDPOINT") or "http://169.254.169.254/metadata/identity/oauth2/token"
        qs: dict[str, str] = {"api-version": "2019-08-01" if os.environ.get("IDENTITY_ENDPOINT") else "2018-02-01", "resource": resource}
        if cid:
            qs["client_id"] = cid
        sep = "&" if "?" in id_ep else "?"
        headers = {"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"]} if os.environ.get("IDENTITY_ENDPOINT") and os.environ.get("IDENTITY_HEADER") else {"Metadata": "true"}
        req = urllib.request.Request(f"{id_ep}{sep}{urllib.parse.urlencode(qs)}", method="GET", headers=headers)

    if opener is not None:
        status, raw = opener(req, timeout)
    else:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    if status >= 300:
        raise RuntimeError(f"Azure Entra token request failed (HTTP {status}): {raw.decode('utf-8', errors='replace')}")
    parsed: dict[str, Any] = json.loads(raw.decode("utf-8"))
    tok = str(parsed.get("access_token", ""))
    if not tok:
        raise RuntimeError("Azure Entra response missing access_token")
    return tok
