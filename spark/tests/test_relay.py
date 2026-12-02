import json
import urllib.error

import pytest

from anamika_spark.relay import RelayError, relay_attestation


def test_no_verifier_url_does_nothing():
    assert relay_attestation({}, http=lambda *a: pytest.fail("no call expected")) is False


def test_relays_the_guest_token_to_the_verifier_for_this_job():
    calls = []

    def http(method, url, body, headers, timeout):
        calls.append((method, url, body, headers))
        return json.dumps({"token": "a.b.c"}).encode() if method == "GET" else b""

    env = {"KATA_COORDINATOR_VERIFIER_URL": "http://v.svc/token", "KATA_COORDINATOR_JOB_ID": "job-0123abcd4567"}
    assert relay_attestation(env, http=http) is True
    assert calls[0][0] == "GET" and calls[0][1].endswith("/aa/token?token_type=kbs")
    assert calls[1][:3] == ("POST", "http://v.svc/token?jobId=job-0123abcd4567", b"a.b.c")
    assert calls[1][3]["Content-Type"] == "application/jwt"


def test_retries_then_fails_without_leaking_the_token():
    n = {"i": 0}

    def http(method, url, body, headers, timeout):
        n["i"] += 1
        if method == "GET":
            return json.dumps({"token": "SECRET.TOKEN.X"}).encode()
        raise urllib.error.URLError("down")

    env = {"KATA_COORDINATOR_VERIFIER_URL": "http://v/token", "KATA_COORDINATOR_JOB_ID": "job-1"}
    with pytest.raises(RelayError) as e:
        relay_attestation(env, http=http, sleep=lambda s: None, attempts=3)
    assert "SECRET" not in str(e.value) and n["i"] == 6


def test_refused_token_is_not_retried():
    def http(method, url, body, headers, timeout):
        if method == "GET":
            return json.dumps({"token": "t"}).encode()
        raise urllib.error.HTTPError(url, 400, "bad", {}, None)

    env = {"KATA_COORDINATOR_VERIFIER_URL": "http://v/token", "KATA_COORDINATOR_JOB_ID": "job-1"}
    with pytest.raises(RelayError):
        relay_attestation(env, http=http, sleep=lambda s: pytest.fail("must not retry"))
