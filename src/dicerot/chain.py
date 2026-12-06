"""DICE certificate chain and CDI derivation validation."""

from __future__ import annotations

import hashlib

ERROR = "invalid dice chain"
STAGES = ("layer", "cdi", "cert", "tcb", "policy", "report")
POLICIES = ("strict", "relaxed")
KEY_USAGE = ("certify", "sign")
MAX_LAYERS = 8
MAX_TCB = (1 << 32) - 1
HEX = frozenset("0123456789abcdef")


def _uint(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def profile(policy="strict"):
    """Expose the vocabulary, the stage list and the budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "stages": list(STAGES),
        "key_usage": list(KEY_USAGE),
        "max_layers": MAX_LAYERS,
    }


def root_cdi(root_key, root_fwid):
    """Derive the first compound device identifier."""
    material = "|".join(("dice-root", _hex(root_key, 64), _hex(root_fwid, 64)))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def layer_cdi(previous, fwid, index):
    """Derive the CDI of one layer from the previous layer CDI."""
    material = "|".join(("dice", previous, _hex(fwid, 64), str(index)))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def cert_signature(subject, issuer, tcb, cdi):
    """Derive the signature material of one layer certificate."""
    material = "|".join(("cert", subject, issuer, str(tcb), cdi))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "layers": [],
        "digest": "",
        "tcb_final": 0,
        "policy": policy,
    }


def run_chain(document, policy="strict"):
    """Walk layer, cdi, cert, tcb, policy and report in order."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"layers", "root_key", "root_fwid"}:
        raise ValueError(ERROR)
    try:
        layers = document["layers"]
        if not isinstance(layers, list) or not 1 <= len(layers) <= MAX_LAYERS:
            raise ValueError(ERROR)
        parsed = []
        for position, layer in enumerate(layers):
            if not isinstance(layer, dict):
                raise ValueError(ERROR)
            expected = {"index", "fwid", "tcb", "subject", "issuer", "key_usage", "signature"}
            if set(layer) != expected:
                raise ValueError(ERROR)
            index = _uint(layer["index"], 0, 255)
            if index != position:
                raise ValueError(ERROR)
            parsed.append(
                {
                    "index": index,
                    "fwid": _hex(layer["fwid"], 64),
                    "tcb": _uint(layer["tcb"], 0, MAX_TCB),
                    "subject": _hex(layer["subject"], 64),
                    "issuer": _hex(layer["issuer"], 64),
                    "key_usage": layer["key_usage"],
                    "signature": _hex(layer["signature"], 64),
                }
            )
    except (ValueError, TypeError, KeyError):
        return _reject("layer", "layer_table", policy)
    try:
        root_key = _hex(document["root_key"], 64)
        root_fwid = _hex(document["root_fwid"], 64)
        current = root_cdi(root_key, root_fwid)
        cdrs = []
        for position, layer in enumerate(parsed):
            if position == 0 and layer["fwid"] != root_fwid:
                raise ValueError(ERROR)
            if position > 0 and layer["fwid"] == parsed[position - 1]["fwid"]:
                raise ValueError(ERROR)
            current = layer_cdi(current, layer["fwid"], layer["index"])
            cdrs.append(current)
    except (ValueError, TypeError, KeyError):
        return _reject("cdi", "cdi_chain", policy)
    try:
        seen = set()
        for position, layer in enumerate(parsed):
            expected_issuer = root_key if position == 0 else parsed[position - 1]["subject"]
            if layer["issuer"] != expected_issuer:
                raise ValueError(ERROR)
            if layer["subject"] in seen:
                raise ValueError(ERROR)
            seen.add(layer["subject"])
            if layer["key_usage"] not in KEY_USAGE:
                raise ValueError(ERROR)
            expected_usage = "sign" if position == len(parsed) - 1 else "certify"
            if layer["key_usage"] != expected_usage:
                raise ValueError(ERROR)
            expected = cert_signature(
                layer["subject"], layer["issuer"], layer["tcb"], cdrs[position]
            )
            if layer["signature"] != expected:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("cert", "cert_chain", policy)
    try:
        running_tcb = parsed[0]["tcb"]
        for layer in parsed[1:]:
            if layer["tcb"] < running_tcb:
                raise ValueError(ERROR)
            running_tcb = layer["tcb"]
        final_tcb = parsed[-1]["tcb"]
    except (ValueError, TypeError, KeyError):
        return _reject("tcb", "tcb_monotonic", policy)
    try:
        if policy == "strict" and len(parsed) < 2:
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("policy", "policy_layers", policy)
    material = "|".join(
        "%d:%s:%d:%s" % (layer["index"], layer["fwid"], layer["tcb"], layer["subject"])
        for layer in parsed
    )
    return {
        "state": "accepted",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "layers": [
            {"index": layer["index"], "fwid": layer["fwid"], "tcb": layer["tcb"]}
            for layer in parsed
        ],
        "digest": hashlib.sha256(material.encode("ascii")).hexdigest(),
        "tcb_final": final_tcb,
        "policy": policy,
    }