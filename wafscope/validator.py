"""WAFScope | Validation | Accept reviewed, local, synthetic HTTP cases only."""

from dataclasses import fields
import json
import re
from urllib.parse import parse_qsl, unquote

from shop import LIMIT
from .models import Case

OPERATIONS = {
    "browsing",
    "search",
    "authentication",
    "cart",
    "checkout",
    "reviews",
    "profile",
    "internationalisation",
}
SECURITY = {"sqli", "xss", "path_traversal", "command_injection", "ssrf"}
METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS"}
TYPES = {"application/json", "application/x-www-form-urlencoded"}
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
SECRET_KEYS = {
    "password",
    "passwd",
    "pwd",
    "authorization",
    "cookie",
    "apikey",
    "token",
    "accesstoken",
    "refreshtoken",
    "secret",
    "session",
    "sessionid",
    "clientsecret",
    "otp",
    "cvv",
    "cardnumber",
}


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON field")
        obj[key] = value
    return obj


def strict_json(value):
    def invalid(_):
        raise ValueError("non-finite number")

    try:
        return json.loads(value, object_pairs_hook=_unique, parse_constant=invalid)
    except (ValueError, RecursionError):
        raise ValueError("invalid JSON or duplicate field") from None


def _check_field(key, value):
    for part in re.split(r"[.\[\]]", key):
        if re.sub("[^a-z0-9]", "", part.lower()) in SECRET_KEYS:
            raise ValueError("sensitive field requires redaction")
    if (
        isinstance(value, str)
        and key.lower() in {"redirect", "redirect_uri", "next", "return_url"}
        and re.match(r"^(?:[a-z][a-z0-9+.-]*:|[/\\]{2})", value.strip(), re.I)
    ):
        raise ValueError("unsupported redirect field")


def _check_json_fields(data):
    stack = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key in item:
                _check_field(key, item[key])
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _check_form(value):
    for key, field in parse_qsl(value, keep_blank_values=True, max_num_fields=1024):
        _check_field(key, field)


def _check_path(path):
    if (
        len(path) > 8192
        or not re.fullmatch(r"/[!-~]*", path)
        or "#" in path
        or re.search(r"%(?![A-Fa-f0-9]{2})", path)
    ):
        raise ValueError("expected an ASCII origin-form request target")
    decoded = unquote(path)
    if (
        decoded.startswith("//")
        or "\\" in decoded
        or re.search(r"[\x00-\x1f\x7f]", decoded)
    ):
        raise ValueError("unsafe request target")
    _check_form(path.partition("?")[2])


def _headers(raw):
    if not isinstance(raw, dict):
        raise ValueError("headers must be an object")
    result = {}
    for key, value in raw.items():
        if (
            not isinstance(key, str)
            or not isinstance(value, str)
            or not re.fullmatch(r"[ -~]{1,256}", value)
        ):
            raise ValueError("invalid header")
        name = key.title()
        if name not in {"Accept", "Content-Type", "Accept-Language"} or name in result:
            raise ValueError("unsupported or duplicate header")
        if name == "Content-Type" and value not in TYPES:
            raise ValueError("unsupported content type")
        result[name] = value
    return result


def validate_case(row):
    names = {field.name for field in fields(Case)}
    if not isinstance(row, dict) or not names - {"group"} <= row.keys() <= names:
        raise ValueError("missing or unknown case fields")
    for name in row.keys() - {"headers", "body", "path"}:
        if not isinstance(row[name], str) or not TOKEN.fullmatch(row[name]):
            raise ValueError(f"invalid {name}")
    label = row["label"]
    if label not in {"benign", "security"} or row["expected"] != (
        "allowed" if label == "benign" else "blocked"
    ):
        raise ValueError("inconsistent label and expectation")
    if row["category"] not in (OPERATIONS if label == "benign" else SECURITY):
        raise ValueError("unsupported category")
    if (
        row["split"] not in {"tuning", "evaluation"}
        or row["completeness"] != "complete"
    ):
        raise ValueError("invalid split or incomplete case")
    if row["method"] not in METHODS or not isinstance(row["path"], str):
        raise ValueError("invalid method or path")
    _check_path(row["path"])
    headers = _headers(row["headers"])
    body = row["body"]
    if not isinstance(body, str) or len(body.encode("utf-8")) > LIMIT:
        raise ValueError("body must be UTF-8 text of at most 1 MiB")
    if body:
        kind = headers.get("Content-Type")
        if row["method"] not in {"POST", "PUT", "PATCH", "DELETE"} or not kind:
            raise ValueError("unsupported body for this method or missing content type")
        if kind == "application/json":
            _check_json_fields(strict_json(body))
        elif kind == "application/x-www-form-urlencoded":
            _check_form(body)

    return Case(**(row | {"headers": tuple(sorted(headers.items()))}))
