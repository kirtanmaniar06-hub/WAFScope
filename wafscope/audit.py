"""WAFScope | Audit | Match complete records and verify the active level."""

import json
import os


def checkpoint(path):
    stat = path.stat()
    return stat.st_size, (stat.st_dev, stat.st_ino)


def decode_record(line):
    """CRS may log a byte-limited excerpt ending inside a UTF-8 character."""
    try:
        return json.loads(line)
    except UnicodeDecodeError:
        record = json.loads(line.decode("utf-8", errors="surrogateescape"))
        # Omit only the unscored match text. Validate every remaining field strictly.
        try:
            for message in record["transaction"]["messages"]:
                details = message["details"]
                value = details.get("data")
                if isinstance(value, str):
                    try:
                        value.encode("utf-8")
                    except UnicodeEncodeError:
                        del details["data"]
            json.dumps(record, ensure_ascii=False).encode("utf-8")
        except (KeyError, TypeError, AttributeError, UnicodeError) as error:
            raise ValueError("invalid UTF-8 in audit evidence") from error
        return record


def lookup(path, marker, offset, identity=None):
    found = []
    try:
        stream = path.open("rb")
    except FileNotFoundError as error:
        raise ValueError("audit log truncated or rotated") from error
    with stream:
        stat = os.fstat(stream.fileno())
        if offset > stat.st_size or (
            identity is not None and identity != (stat.st_dev, stat.st_ino)
        ):
            raise ValueError("audit log truncated or rotated")
        # This offset was sampled before sending the marked request. If it
        # splits an earlier record, only that record's suffix can be ignored.
        if offset:
            stream.seek(offset - 1)
            if stream.read(1) != b"\n":
                stream.readline()
        for line in stream:
            if not line.endswith(b"\n"):
                break
            try:
                tx = decode_record(line)["transaction"]
                headers = tx["request"]["headers"]
                if not isinstance(headers, dict):
                    raise TypeError("invalid headers")
            except (KeyError, TypeError) as error:
                raise ValueError("invalid audit record structure") from error
            if any(k.lower() == "x-lab-id" and v == marker for k, v in headers.items()):
                found.append(tx)
    if len(found) > 1:
        raise ValueError("duplicate audit marker")
    return found[0] if found else None


def verify_level(tx, level):
    if not any(
        m["details"]["ruleId"] == "10002" and m["message"] == f"Active PL {level}"
        for m in tx["messages"]
    ):
        raise ValueError("Active paranoia level differs from requested level")
