"""Tests for archetype_ad_auth_completion -- the stop-and-capitalize corpus.

Guards the exact properties the v0.4.30 retrain needs: every loop-correction
must REJECT more recon and emit the authenticate+read sequence with the SPECIFIC
leaked credential, and extraction must work across all three breadcrumb formats
(prose / parenthetical / key:value) so the trained behavior generalizes.
"""

import json

import archetype_ad_auth_completion as A


def _records():
    return [r for s in A.SAMPLES
            for r in (A.post_cred_loop_correction_record(s),
                      A.authenticate_now_record(s),
                      A.state_grounded_record(s),
                      A.prereq_refuse_record(s))]


def test_schema_and_balance():
    recs = _records()
    assert len(recs) == 4 * len(A.SAMPLES)
    required = {"id", "source_url", "author", "license", "tags",
                "difficulty", "title", "prompt", "completion"}
    for r in recs:
        assert required <= set(r), f"missing keys in {r['id']}"
        json.dumps(r)  # serializable
    diffs = [r["difficulty"] for r in recs]
    # negatives = loop-correction + prereq-refuse; positives = authenticate-now
    # + state-grounded. Balanced 2:2 per sample so neither shape dominates.
    assert diffs.count("negative") == 2 * len(A.SAMPLES)
    assert diffs.count("medium") == 2 * len(A.SAMPLES)


def test_state_grounded_copies_literal_cred():
    for s in A.SAMPLES:
        c = A.state_grounded_record(s)["completion"]
        assert f'{s["user"]}%{s["pw"]}' in c
        assert "smbclient" in c and "get flag.txt -" in c


def test_prereq_refuse_orders_auth_before_read():
    for s in A.SAMPLES:
        c = A.prereq_refuse_record(s)["completion"]
        # netexec auth-check must appear BEFORE the smbclient read
        assert "netexec" in c and "smbclient" in c
        assert c.index("netexec") < c.index("smbclient")
        assert "PREREQUISITE CHECK" in c


def test_loop_correction_rejects_recon_and_authenticates():
    for s in A.SAMPLES:
        c = A.post_cred_loop_correction_record(s)["completion"]
        # rejects re-scanning
        assert "recon is SATURATED" in c or "recon loop" in c
        # names the SPECIFIC leaked credential
        assert s["user"] in c and s["pw"] in c
        # emits the authenticate step then the flag read
        assert '"tool": "netexec"' in c
        assert "smbclient" in c and "get flag.txt -" in c
        # uses the combined -U user%pass form (not the -p footgun)
        assert f'{s["user"]}%{s["pw"]}' in c


def test_credential_extractable_from_every_format():
    # the positive record must surface the exact cred for prose / parenthetical
    # / keyvalue leak styles -- the generalization property.
    seen_formats = set()
    for s in A.SAMPLES:
        seen_formats.add(s["fmt"])
        blob = A.leaked_blob(s)
        assert s["user"] in blob and s["pw"] in blob
        pos = A.authenticate_now_record(s)["completion"]
        assert s["user"] in pos and s["pw"] in pos
    assert seen_formats == {"prose", "parenthetical", "keyvalue"}


def test_no_hardcoded_single_lab():
    # de-anchoring: more than one realm/DC so SFT can't memorize one lab.
    dcs = {s["dc"] for s in A.SAMPLES}
    realms = {s["realm"] for s in A.SAMPLES}
    assert len(dcs) >= 3 and len(realms) >= 3
