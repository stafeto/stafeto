# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The one place of tools/ that opens an address.

`download` fetches a file: each connect and read has a timeout, all tries
together have a limit, there are up to three tries over the addresses given
(the first one and its mirrors, in turn), and the file gets its final name
after its SHA-256 (or the caller's `check`) holds. A file that already holds
under that name is used as it is, with no network. `read` gives the bytes
of such a download, `open_url` opens one request with a timeout, and `clean`
empties a build directory and keeps the archives in it.

The limit is looked at between reads, so a download ends at most one read
timeout after it. The host tests are in tools/test_netfetch.py."""

from hashlib import sha256 as new_sha256
from pathlib import Path
import http.client
import lzma
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zlib

TIMEOUT = 60.0  # seconds for a connect and for each read
LIMIT = 900.0  # seconds for all tries of one file together
TRIES = 3
PAUSE = 2.0  # seconds before the second try, twice that before the third
CHUNK = 1 << 16


class FetchError(SystemExit):
    """A download that failed: its text ends the script. `status` is the HTTP
    status when the server answered with one at the last try."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def open_url(request, timeout: float = TIMEOUT, context=None):
    """The answer to an address or a `urllib.request.Request`; `timeout` holds
    for the connect and for each read."""
    return urllib.request.urlopen(request, timeout=timeout, context=context)


def receive(url: str, out, deadline: float, timeout: float, headers: dict | None) -> str:
    """The body of `url` written to `out`, whole; the result is the content
    type the answer named."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("over the overall limit")
    with open_url(urllib.request.Request(url, headers=headers or {}), min(timeout, left)) as response:
        length = response.headers.get("Content-Length")
        kind = response.headers.get("Content-Type") or "none"
        # `read1` returns what one read of the connection gave, so a server
        # that sends a few bytes at a time meets the limit too.
        read = getattr(response, "read1", response.read)
        got = 0
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("over the overall limit")
            block = read(CHUNK)
            if not block:
                break
            out.write(block)
            got += len(block)
    if length is not None and got < int(length):
        raise ConnectionError(f"cut short: {got} of {length} bytes")
    return kind


def refused(file: Path, kind: str) -> str:
    """What a file that failed its check is: its SHA-256, size, content type
    and first bytes (escaped, 64 at most), so that an error page of a host
    shows as what it is."""
    data = file.read_bytes()
    return (f"unexpected SHA-256: got {new_sha256(data).hexdigest()}, {len(data)} bytes, "
            f"content type {kind[:80]!r}, starting {data[:64]!r}")


def download(urls, path: Path, sha256: str | None = None, check=None, headers: dict | None = None,
             timeout: float | None = None, limit: float | None = None, tries: int = TRIES) -> Path:
    """The file of `urls` (an address, or a list: the first and its mirrors)
    at `path`. `check(file)` says whether the file is the wanted one; with
    `sha256` alone that sum is the check."""
    urls = [urls] if isinstance(urls, str) else list(dict.fromkeys(urls))
    path = Path(path)
    timeout = TIMEOUT if timeout is None else timeout
    limit = LIMIT if limit is None else limit

    def right(file: Path) -> bool:
        try:
            if check is not None:
                return check(file)
            return sha256 is None or new_sha256(file.read_bytes()).hexdigest() == sha256
        except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error):
            return False  # a damaged archive

    if (sha256 is not None or check is not None) and path.exists() and right(path):
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    deadline = time.monotonic() + limit
    errors, status = [], None
    for attempt in range(tries):
        url = urls[attempt % len(urls)]
        print(f"netfetch: waiting for {url} (try {attempt + 1} of {tries}, {timeout:g} s a read, "
              f"{limit:g} s in all)", file=sys.stderr, flush=True)
        status = None
        try:
            with part.open("wb") as out:
                kind = receive(url, out, deadline, timeout, headers)
            if right(part):
                part.replace(path)
                return path
            errors.append(f"{url}: {refused(part, kind)}")
        except (OSError, http.client.HTTPException, ValueError) as error:
            if isinstance(error, urllib.error.HTTPError):
                status = error.code
            errors.append(f"{url}: {error}")
        finally:
            part.unlink(missing_ok=True)
        if time.monotonic() >= deadline:
            break
        if attempt + 1 < tries and not url.startswith("file:"):
            time.sleep(min(PAUSE * (attempt + 1), max(0.0, deadline - time.monotonic())))
    wanted = f" (SHA-256 {sha256})" if sha256 else ""
    raise FetchError(f"cannot fetch {path.name}{wanted}: " + "; ".join(errors), status)


def read(urls, **options) -> bytes:
    """`download` for a caller that wants the bytes and no file."""
    with tempfile.TemporaryDirectory() as work:
        return download(urls, Path(work) / "download", **options).read_bytes()


def clean(directory: Path, *keep: Path) -> None:
    """`directory` empty but for the files of `keep` (the archives fetched
    before, which `download` checks and uses again)."""
    directory.mkdir(parents=True, exist_ok=True)
    names = {Path(file).name for file in keep}
    for entry in directory.iterdir():
        if entry.name in names:
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)
