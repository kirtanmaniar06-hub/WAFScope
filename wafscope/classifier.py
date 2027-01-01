"""WAFScope | Decisions | Require consistent evidence for each verdict."""

from hashlib import sha256


def classify(status, upstream, tx):
    try:
        if (
            not tx
            or status != tx["response"]["http_code"]
            or not isinstance(tx["messages"], list)
        ):
            return "invalid", []
        rules = sorted({str(m["details"]["ruleId"]) for m in tx["messages"]})
    except (KeyError, TypeError):
        return "invalid", []
    if "949110" in rules and (upstream or status != 403):
        return "invalid", rules
    if upstream:
        return {200: "allowed", 403: "shop-denied"}.get(status, "invalid"), rules
    if status == 403 and "949110" in rules:
        return "blocked", rules
    return "invalid", rules


def receipt(res, tx, method, path, body):
    """Cross-check the upstream status and shop receipt against the audit entry."""
    outcome, rules = classify(res.status, res.getheader("X-Shop") == "reached", tx)
    if not tx or not isinstance(tx.get("response", {}).get("headers"), dict):
        return "invalid", rules
    if outcome != "invalid":
        # Compare the proxy's upstream status with independent shop and audit markers.
        recorded = {k.lower(): v for k, v in tx["response"]["headers"].items()}
        reached = outcome in ("allowed", "shop-denied")
        expected = sha256(path.encode("ascii")).hexdigest() if reached else None
        if (
            recorded.get("x-lab-upstream") != (str(res.status) if reached else None)
            or res.getheader("X-Lab-Upstream") != (str(res.status) if reached else None)
            or recorded.get("x-shop") != ("reached" if reached else None)
            or recorded.get("x-shop-target") != expected
            or res.getheader("X-Shop-Target") != expected
        ):
            outcome = "invalid"
    request = tx.get("request", {}) if tx else {}
    if request.get("method") != method or request.get("uri") != path:
        outcome = "invalid"
    if method == "POST" and res.status == 200:
        if res.getheader("X-Shop-Bytes") != str(len(body or b"")):
            outcome = "invalid"
    return outcome, rules
