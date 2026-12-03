"""Encrypted reads and writes of a job's objects in Blob.

Layout (contracts/bundle/README.md):

    staging/{job}/manifest.enc  part-00000.enc ...
                  measure/histogram.enc  measure/summary.enc  measure/status.json
                  apply/part-NNNNN.enc   apply/summary.enc    apply/status.json
    vaults/{vault_id}/v{version}.enc      (token vaults; path prefix is configurable)

Vendored from anamika-control-plane workloads/ray (the store classes are identical, so both should later move to one
shared `anamika-bundle` package); the JobIO half is rows- and phase-oriented here.

BlobStore is the only thing that touches storage. AzureBlobStore is the
production one; LocalDirStore is a directory fake used by tests and local runs.
JobIO adds the crypto: every object is opened or sealed with the right key and
AAD, so a part cannot be swapped, replayed from another job or read under the
wrong role.

A failure while reading raises IoError with a short code, never a message that
could carry data.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol

from . import bundle
from .bundle import BundleError, Keys

_PART = re.compile(r"^part-(\d{5})\.enc$")


class IoError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}{': ' + detail if detail else ''}")
        self.code = code


class BlobStore(Protocol):
    def get(self, path: str) -> bytes: ...
    def put(self, path: str, data: bytes, content_type: str = "application/octet-stream") -> None: ...
    def list(self, prefix: str) -> List[str]:
        """Object paths under prefix (full paths, sorted), not directories."""
    def delete(self, path: str) -> None: ...


class LocalDirStore:
    """A directory acting as the container. Writes are atomic (temp file + rename), like a blob PUT."""

    def __init__(self, root):
        self.root = Path(root)

    def _p(self, path: str) -> Path:
        p = (self.root / path).resolve()
        if self.root.resolve() not in p.parents:
            raise IoError("BAD_PATH")
        return p

    def get(self, path: str) -> bytes:
        try:
            return self._p(path).read_bytes()
        except FileNotFoundError:
            raise IoError("NOT_FOUND", path) from None

    def put(self, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        p = self._p(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".put-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp, p)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def delete(self, path: str) -> None:
        self._p(path).unlink(missing_ok=True)

    def list(self, prefix: str) -> List[str]:
        base = self._p(prefix) if prefix else self.root
        if not base.exists():
            return []
        root = self.root.resolve()
        return sorted(p.relative_to(root).as_posix() for p in base.rglob("*") if p.is_file() and not p.name.startswith(".put-"))


class AzureBlobStore:
    """A Blob container through azure-storage-blob.

    `container_url` is https://<account>.blob.core.windows.net/<container>. A confidential pod VM has no managed
    identity, so the credential is the job's directory SAS, which the AO wrote to KBS at
    anamika/{job}/storage-sas and each VM fetches through its own CDH after attesting (it is never put in the
    store spec, so it does not travel over Spark's RPC). `credential` is for tests.

    Not exercised by the unit tests (no network) beyond the credential choice; the interface above is, through
    LocalDirStore, and the SDK calls here are the plain get/put/list ones.
    """

    def __init__(self, container_url: str, credential=None, job: str = "", key_source=None):
        from azure.storage.blob import ContainerClient  # type: ignore

        if credential is None:
            credential = _staging_sas(job or os.environ.get("ANAMIKA_JOB", ""), key_source)
        self._c = ContainerClient.from_container_url(container_url, credential=credential)

    def get(self, path: str) -> bytes:
        from azure.core.exceptions import ResourceNotFoundError  # type: ignore

        try:
            return self._c.download_blob(path).readall()
        except ResourceNotFoundError:
            raise IoError("NOT_FOUND", path) from None

    def put(self, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        from azure.storage.blob import ContentSettings  # type: ignore

        self._c.upload_blob(path, data, overwrite=True, content_settings=ContentSettings(content_type=content_type))

    def delete(self, path: str) -> None:
        from azure.core.exceptions import ResourceNotFoundError  # type: ignore

        try:
            self._c.delete_blob(path)
        except ResourceNotFoundError:
            pass

    def list(self, prefix: str) -> List[str]:
        return sorted(b.name for b in self._c.list_blobs(name_starts_with=prefix))


def _staging_sas(job: str, key_source=None) -> str:
    """The job's directory SAS (a query string) from KBS, via the local CDH unless a key source is given."""
    from .kbs import CdhClient  # noqa: PLC0415

    raw = (key_source or CdhClient()).get(job, "storage-sas")
    sas = (raw.decode() if isinstance(raw, bytes) else raw).strip().lstrip("?")
    if not sas or "=" not in sas:
        raise IoError("BAD_STORE", "storage-sas")
    return sas


class AnonymousBlobStore:
    """Read-only access to a publicly readable container, with NO credential at all.

    Flow B: the owner leaves their (already encrypted) bundle in a container with anonymous read, and
    `ANAMIKA_INPUT_ANONYMOUS=1` says so. Using an anonymous client, not DefaultAzureCredential, means the
    pod's managed identity is never presented to an endpoint the owner controls, and a URL that carries
    a SAS or any query string is refused rather than quietly turned into a credential.
    """

    def __init__(self, container_url: str):
        if "?" in container_url or "#" in container_url:
            raise IoError("BAD_STORE", "anonymous input url must not carry a query")
        from azure.storage.blob import ContainerClient  # type: ignore

        self._c = ContainerClient.from_container_url(container_url)

    def get(self, path: str) -> bytes:
        from azure.core.exceptions import ResourceNotFoundError  # type: ignore

        try:
            return self._c.download_blob(path).readall()
        except ResourceNotFoundError:
            raise IoError("NOT_FOUND", path) from None

    def put(self, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        raise IoError("READ_ONLY", path)

    def delete(self, path: str) -> None:
        raise IoError("READ_ONLY", path)

    def list(self, prefix: str) -> List[str]:
        """Names under prefix. Anonymous listing needs container-level public access; with blob-level
        access only (a common owner choice) Azure refuses the list, so this falls back to probing
        manifest.enc and part-00000.. by name until the first miss, as the AO does (azure.go
        probeAnonymous). Flow B input is only ever read by those names, so nothing is lost."""
        from azure.core.exceptions import HttpResponseError  # type: ignore

        try:
            return sorted(b.name for b in self._c.list_blobs(name_starts_with=prefix))
        except HttpResponseError as e:  # ResourceNotFoundError is a subclass
            if getattr(e, "status_code", None) not in (401, 403, 404):
                raise
        return self._probe(prefix)

    def _probe(self, prefix: str) -> List[str]:
        from azure.core.exceptions import HttpResponseError  # type: ignore

        found = []
        for i in range(-1, 99999):  # the contract allows at most part-99998
            name = prefix + ("manifest.enc" if i < 0 else f"part-{i:05d}.enc")
            try:
                self._c.get_blob_client(name).get_blob_properties()
            except HttpResponseError as e:
                if getattr(e, "status_code", None) in (401, 403, 404):
                    break
                raise
            found.append(name)
        return found


def split_container_url(url: str):
    """https://<account>.blob.core.windows.net/<container>/<prefix>/ -> (container_url, prefix)."""
    m = re.match(r"^(https://[A-Za-z0-9.-]+/[^/?#]+)(?:/([^?#]*))?$", url)
    if not m:
        raise IoError("BAD_STORE", "input url")
    prefix = (m.group(2) or "").strip("/")
    if ".." in prefix.split("/") or "//" in prefix:
        raise IoError("BAD_STORE", "input url")
    return m.group(1), prefix


def input_spec_from_env(env) -> Optional[Dict[str, str]]:
    """The optional `input` part of a store spec, from ANAMIKA_INPUT_URL (flow B).

    Absent: the job's input is staging/{job}/ in the main store (flow A). Present without
    ANAMIKA_INPUT_ANONYMOUS the credential would be a SAS from KBS, which this runtime does not
    implement yet, so that combination fails closed. ANAMIKA_INPUT_DIR (+ ANAMIKA_INPUT_PREFIX) is the
    local-directory equivalent for tests and local runs.
    """
    if env.get("ANAMIKA_INPUT_DIR"):
        return {"kind": "local", "root": env["ANAMIKA_INPUT_DIR"], "prefix": env.get("ANAMIKA_INPUT_PREFIX", "").strip("/")}
    url = env.get("ANAMIKA_INPUT_URL")
    if not url:
        return None
    if env.get("ANAMIKA_INPUT_ANONYMOUS") != "1":
        raise IoError("UNSUPPORTED", "flow B input with a storage credential")
    container, prefix = split_container_url(url)
    return {"kind": "azure-anon", "url": container, "prefix": prefix}


def with_input(store_spec: Dict[str, str], env) -> Dict[str, str]:
    """store_spec plus the flow B input location, if the environment names one."""
    inp = input_spec_from_env(env)
    return {**store_spec, "input": inp} if inp else store_spec


def store_from_spec(spec: Dict[str, str]) -> BlobStore:
    """Rebuild a store inside a worker from a small picklable description."""
    if spec["kind"] == "local":
        return LocalDirStore(spec["root"])
    if spec["kind"] == "azure":
        return AzureBlobStore(spec["url"])
    if spec["kind"] == "azure-anon":
        return AnonymousBlobStore(spec["url"])
    raise IoError("BAD_STORE")


def input_from_spec(spec: Dict[str, Any]):
    """(store, prefix) for flow B input, or None to read staging/{job}/ from the main store."""
    inp = spec.get("input")
    return (store_from_spec(inp), inp.get("prefix", "")) if inp else None


_REQUIRED = ("bundle_version", "job_id", "application", "kind", "source_format", "part_count", "config")


def validate_manifest(m: Any, job: str) -> Dict[str, Any]:
    """The checks a runtime needs before trusting a manifest (the JSON Schema is the full definition).

    job_id is compared with our own job on top of the AAD, so a manifest copied
    between jobs fails loudly even if someone re-sealed it.
    """
    if not isinstance(m, dict) or any(k not in m for k in _REQUIRED):
        raise IoError("MANIFEST_INVALID")
    if m["bundle_version"] != 1 or m["job_id"] != job:
        raise IoError("MANIFEST_INVALID")
    if not isinstance(m["part_count"], int) or not 1 <= m["part_count"] <= 99999 or not isinstance(m["config"], dict):
        raise IoError("MANIFEST_INVALID")
    if m["kind"] == "rows":
        tables = m.get("tables")
        if not isinstance(tables, list) or not tables or "files" in m:
            raise IoError("MANIFEST_INVALID")
        numbers = []
        for t in tables:
            if not isinstance(t, dict) or not isinstance(t.get("header"), list) or not t["header"] or not isinstance(t.get("parts"), list):
                raise IoError("MANIFEST_INVALID")
            for p in t["parts"]:
                if not isinstance(p, dict) or any(k not in p for k in ("part", "rows", "plaintext_bytes", "plaintext_sha256")):
                    raise IoError("MANIFEST_INVALID")
                numbers.append(p["part"])
        # Part numbers are global across tables and must cover 0..N-1 exactly once.
        if sorted(numbers) != list(range(m["part_count"])):
            raise IoError("MANIFEST_INVALID")
    elif m["kind"] == "files":
        raise IoError("INVALID_INPUT")  # files belong to Ray; Spark runs rows only
    else:
        raise IoError("MANIFEST_INVALID")
    return m


def _json(body: Dict[str, Any]) -> bytes:
    return json.dumps(body, separators=(",", ":"), sort_keys=True).encode()


class JobIO:
    """One job's objects. `keys` is only needed for the roles actually used (a worker holds input+output)."""

    def __init__(self, store: BlobStore, job: str, keys: Keys, input=None):
        self.store, self.job, self.keys = store, job, keys
        self.root = f"staging/{job}"
        # Where manifest.enc and the input parts are read from. Default (flow A): the job's staging
        # prefix in the main store. Flow B: the owner's prefix in the owner's container, as
        # (store, prefix). Everything the job WRITES stays under self.root in the main store.
        if input is None:
            self.in_store, self.in_root = store, self.root
        else:
            self.in_store, self.in_root = input[0], input[1].strip("/")

    @classmethod
    def from_spec(cls, store_spec: Dict[str, Any], job: str, keys: Keys) -> "JobIO":
        return cls(store_from_spec(store_spec), job, keys, input_from_spec(store_spec))

    def _in(self, name: str) -> str:
        return f"{self.in_root}/{name}" if self.in_root else name

    # -- reading -----------------------------------------------------------
    def read_manifest(self) -> Dict[str, Any]:
        raw = self.in_store.get(self._in("manifest.enc"))
        try:
            plain = bundle.open_(self.keys.manifest, raw, bundle.aad_manifest(self.job))
            return validate_manifest(json.loads(plain), self.job)
        except (BundleError, ValueError):
            raise IoError("MANIFEST_INVALID") from None

    def list_parts(self) -> List[int]:
        """Part numbers present under staging/{job}/ (top level only)."""
        found = []
        base = self._in("")
        for name in self.in_store.list(base):
            rel = name[len(base) :]
            m = _PART.match(rel)
            if m and "/" not in rel:
                found.append(int(m.group(1)))
        return sorted(found)

    def read_part(self, n: int, total: int) -> bytes:
        raw = self.in_store.get(self._in(f"{bundle.part_name(n)}.enc"))
        try:
            return bundle.open_(self.keys.input, raw, bundle.aad_input(self.job, n, total))
        except BundleError:
            raise IoError("PARTS_MISMATCH", bundle.part_name(n)) from None  # swapped, altered or replayed part

    # -- writing outputs ---------------------------------------------------
    # Outputs are first sealed under apply/pending/ and only moved to their final names once the
    # final k check has passed (publish_output). Numbering is by input part, so N is fixed up front
    # and the sealed bytes can be copied as they are.
    def write_pending(self, n: int, total: int, plaintext: bytes) -> None:
        self.store.put(f"{self.root}/apply/pending/{bundle.part_name(n)}.enc",
                       bundle.seal(self.keys.output, plaintext, bundle.aad_output(self.job, n, total)))

    def publish_output(self, n: int) -> None:
        raw = self.store.get(f"{self.root}/apply/pending/{bundle.part_name(n)}.enc")
        self.store.put(f"{self.root}/apply/{bundle.part_name(n)}.enc", raw)
        self.store.delete(f"{self.root}/apply/pending/{bundle.part_name(n)}.enc")

    def discard_phase(self, phase: str) -> None:
        """Remove everything a phase wrote (a failed run must leave no half result; a retry starts clean)."""
        for name in self.store.list(f"{self.root}/{phase}/"):
            self.store.delete(name)

    def write_summary(self, phase: str, summary: Dict[str, Any]) -> None:
        self.store.put(f"{self.root}/{phase}/summary.enc",
                       bundle.seal(self.keys.summary, _json(summary), bundle.aad_summary(self.job, phase, "summary")))

    def write_histogram(self, body: bytes) -> None:
        self.store.put(f"{self.root}/measure/histogram.enc",
                       bundle.seal(self.keys.summary, body, bundle.aad_summary(self.job, "measure", "histogram")))

    def read_histogram(self) -> bytes:
        try:
            return bundle.open_(self.keys.summary, self.store.get(f"{self.root}/measure/histogram.enc"),
                                bundle.aad_summary(self.job, "measure", "histogram"))
        except (BundleError, IoError):
            raise IoError("PARTS_MISMATCH", "histogram") from None  # barrier object missing or altered

    def write_status(self, phase: str, ok: bool, code: Optional[str] = None) -> None:
        """The one plaintext object. Never data, column names or file names; only ok and a short code."""
        body: Dict[str, Any] = {"ok": ok}
        if not ok:
            body["code"] = code or "JOB_FAILED"
        self.store.put(f"{self.root}/{phase}/status.json", json.dumps(body).encode(), "application/json")

    # -- reading results back (tests, and the owner's tooling) --------------
    def read_output(self, n: int, total: int) -> bytes:
        raw = self.store.get(f"{self.root}/apply/{bundle.part_name(n)}.enc")
        try:
            return bundle.open_(self.keys.output, raw, bundle.aad_output(self.job, n, total))
        except BundleError:
            raise IoError("PART_INVALID", bundle.part_name(n)) from None

    def read_summary(self, phase: str) -> Dict[str, Any]:
        raw = self.store.get(f"{self.root}/{phase}/summary.enc")
        try:
            return json.loads(bundle.open_(self.keys.summary, raw, bundle.aad_summary(self.job, phase, "summary")))
        except (BundleError, ValueError):
            raise IoError("SUMMARY_INVALID") from None


# -- token vaults ------------------------------------------------------------
def vault_path(vault_id: str, version: int, prefix: str = "") -> str:
    """vaults/{vault_id}/v{version}.enc, under `prefix` (ANAMIKA_VAULT_PREFIX; empty = the container root)."""
    if not re.match(r"^[A-Za-z0-9-]{1,64}$", vault_id):  # becomes part of a blob path
        raise IoError("INVALID_INPUT", "vault id")
    base = prefix.strip("/")
    return f"{base + '/' if base else ''}vaults/{vault_id}/v{version}.enc"


def read_vault(store: BlobStore, vault_master: bytes, vault_id: str, version: int, prefix: str = "") -> Dict[str, Any]:
    """Open vault version `version`. Version 0 is the empty vault and has no object."""
    if version == 0:
        return {"vault_id": vault_id, "version": 0, "entries": {}}
    try:
        raw = store.get(vault_path(vault_id, version, prefix))
        body = json.loads(bundle.open_(bundle.vault_key(vault_master), raw, bundle.aad_vault(vault_id, version)))
    except (BundleError, ValueError, IoError):
        raise IoError("INVALID_INPUT", "vault") from None
    if not isinstance(body, dict) or not isinstance(body.get("entries"), dict):
        raise IoError("INVALID_INPUT", "vault")
    return body


def write_vault(store: BlobStore, vault_master: bytes, vault_id: str, version: int, column: str,
                entries: Dict[str, str], prefix: str = "") -> None:
    """Commit a NEW vault version. Never overwrites: a version that exists means two jobs forked the vault
    (the AO's lock should prevent that), and silently replacing it would lose tokens."""
    path = vault_path(vault_id, version, prefix)
    try:
        store.get(path)
    except IoError:
        pass
    else:
        raise IoError("INVALID_INPUT", "vault version exists")
    body = _json({"vault_id": vault_id, "version": version, "column": column, "entries": entries})
    store.put(path, bundle.seal(bundle.vault_key(vault_master), body, bundle.aad_vault(vault_id, version)))
