"""REGISTER-DROPS-SETTINGS (auditor MAIN 2026-12-27T05:53:26Z, row for 0.3.95): the settings file (~/.meshembed/.env) holds more
than the three lines a registration writes (the machine's signing key among them). A registration replaces ONLY its own lines
and keeps every other line, comment and order as it was."""


def merge_env(old: str, updates: dict) -> str:
    """The text of the settings file with `updates` (key -> value) applied: a key present is replaced in its place (a second
    copy of it is dropped), a key absent is appended, and every other line is kept as it was."""
    out = []
    placed = set()
    for line in (old or "").splitlines():
        key = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else None
        if key in updates:
            if key not in placed:
                out.append(f"{key}={updates[key]}")
                placed.add(key)
            continue
        out.append(line)
    for key, value in updates.items():
        if key not in placed:
            out.append(f"{key}={value}")
    return "\n".join(out) + "\n"


def read_before(path) -> "str | None":
    """The settings file's text BEFORE a registration is asked of the server (auditor MAIN 10:20:28Z).
    '' when there is no file; the text when it can be read; None when it is there but cannot be read now: the caller
    stops, and nothing is sent (a registration would rotate the key the file holds)."""
    from pathlib import Path
    p = Path(path)
    if not p.exists():
        return ""
    try:
        return p.read_text(encoding="utf-8-sig")
    except Exception:          # OSError, and a file that is not text (UnicodeDecodeError): both are "cannot be read"
        return None


def write_atomic(path, text: str) -> None:
    """Write `text` as the settings file: a temporary file created 0600, then replaced over the old one (a broken write
    leaves the old file whole)."""
    import os
    from pathlib import Path
    p = Path(path)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    old_umask = os.umask(0o077) if os.name != "nt" else None
    try:
        tmp.write_text(text, encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, p)
    finally:
        if old_umask is not None:
            os.umask(old_umask)
