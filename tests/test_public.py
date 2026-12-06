"""Public smoke tests for the DICE chain reader."""

from __future__ import annotations

import hashlib

import pytest

from dicerot import STAGES, cert_signature, layer_cdi, profile, root_cdi, run_chain

ROOT_KEY = hashlib.sha256(b"root-key").hexdigest()


def fwid(index):
    return hashlib.sha256(("fwid:%d" % index).encode("ascii")).hexdigest()


def subject(index):
    return hashlib.sha256(("subject:%d" % index).encode("ascii")).hexdigest()


def build(
    count=2,
    tcbs=None,
    usages=None,
    subjects=None,
    issuers=None,
    indexes=None,
    root_fwid=None,
    key=ROOT_KEY,
):
    tcbs = tcbs if tcbs is not None else [10 + index for index in range(count)]
    subjects = subjects if subjects is not None else [subject(index) for index in range(count)]
    indexes = indexes if indexes is not None else list(range(count))
    root = fwid(0) if root_fwid is None else root_fwid
    cdi = root_cdi(key, root)
    layers = []
    previous_subject = key
    for position in range(count):
        cdi = layer_cdi(cdi, fwid(position), indexes[position])
        usage = usages[position] if usages is not None else (
            "sign" if position == count - 1 else "certify"
        )
        issuer = issuers[position] if issuers is not None else previous_subject
        layers.append(
            {
                "index": indexes[position],
                "fwid": fwid(position),
                "tcb": tcbs[position],
                "subject": subjects[position],
                "issuer": issuer,
                "key_usage": usage,
                "signature": cert_signature(
                    subjects[position], issuer, tcbs[position], cdi
                ),
            }
        )
        previous_subject = subjects[position]
    return {"layers": layers, "root_key": key, "root_fwid": root}


def test_profile_and_contiguous_indexes():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["max_layers"] == 8
    assert run_chain(build())["state"] == "accepted"
    gapped = build(indexes=[0, 2])
    assert run_chain(gapped)["stage"] == "layer"


def test_layer_budget():
    assert run_chain(build(count=8))["state"] == "accepted"
    over = build(count=9)
    assert run_chain(over)["stage"] == "layer"


def test_issuer_chain_binds_every_layer():
    issuers = [ROOT_KEY, subject(0), subject(1)]
    assert run_chain(build(count=3, issuers=issuers))["state"] == "accepted"
    broken = build(count=3, issuers=[ROOT_KEY, subject(0), ROOT_KEY])
    assert run_chain(broken)["stage"] == "cert"


def test_tcb_must_not_decrease():
    assert run_chain(build(count=2, tcbs=[4, 4]))["state"] == "accepted"
    assert run_chain(build(count=2, tcbs=[5, 4]))["stage"] == "tcb"


def test_strict_requires_two_layers():
    assert run_chain(build(count=1))["stage"] == "policy"
    single = run_chain(build(count=1), policy="relaxed")
    assert single["state"] == "accepted" and single["tcb_final"] == 10
    with pytest.raises(ValueError):
        run_chain(build(), policy="loose")