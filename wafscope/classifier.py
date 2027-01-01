"""WAFScope | Decisions | Require consistent evidence for each verdict."""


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
