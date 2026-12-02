"""Relay the driver's attestation token to the Co-ordinator's verifier.

The Co-ordinator will not let a confidential job proceed (and fails it after its attestation budget) until
the workload has POSTed the Attestation Service token it can get from its own guest to the verifier:

    token = GET http://127.0.0.1:8006/aa/token?token_type=kbs        (the guest's attestation agent)
    POST $KATA_COORDINATOR_VERIFIER_URL?jobId=$KATA_COORDINATOR_JOB_ID   body = the raw JWT

Both variables are set by the Co-ordinator. The token is a short-lived signed statement about this VM, not a
secret key, but it is still never logged. Only the driver does this (the verifier keys verdicts by job).
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Mapping

AA_TOKEN_URL = "http://127.0.0.1:8006/aa/token?token_type=kbs"


class RelayError(RuntimeError):
    """Never carries the token."""


def _http(method: str, url: str, body: bytes | None, headers: Mapping[str, str], timeout: float) -> bytes:
    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers))
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - loopback AA and the cluster-internal verifier
        return resp.read()


def relay_attestation(env: Mapping[str, str], *, http: Callable = _http, sleep: Callable[[float], None] = time.sleep,
                      attempts: int = 6) -> bool:
    """Relay once. Returns False (and does nothing) when the Co-ordinator gave no verifier URL."""
    verifier, job = env.get("KATA_COORDINATOR_VERIFIER_URL"), env.get("KATA_COORDINATOR_JOB_ID")
    if not verifier:
        return False
    if not job:
        raise RelayError("KATA_COORDINATOR_JOB_ID is not set")
    last = "no attempt"
    for i in range(attempts):
        try:
            raw = http("GET", AA_TOKEN_URL, None, {}, 60.0)
            token = json.loads(raw)["token"]
            url = verifier + ("&" if "?" in verifier else "?") + urllib.parse.urlencode({"jobId": job})
            http("POST", url, token.encode(), {"Content-Type": "application/jwt"}, 30.0)
            return True
        except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
            last = type(e).__name__
            if isinstance(e, urllib.error.HTTPError) and e.code in (400, 401, 403):
                break  # the verifier refused this token: retrying the same one cannot help
            if i < attempts - 1:
                sleep(min(2 ** i, 10))
    raise RelayError(f"attestation token could not be relayed ({last})")
