from datetime import date
import json

import pytest

from scripts.audit_avm_release_notes import assess, audit, parse_note


def test_parse_avm_note_formats():
    english = "Product: FRITZ!Repeater 1750E\nVersion: FRITZ!OS 7.32\nRelease Date: 03/19/2024\n"
    german = "Produkt: FRITZ!Box 5530 Fiber\nVersion: FRITZ!OS 8.25\nRelease date: 18.06.2026\n"
    assert parse_note(english) == {
        "version": "7.32", "release_date": "2024-03-19", "product": "FRITZ!Repeater 1750E"
    }
    assert parse_note(german)["release_date"] == "2026-06-18"


def test_assess_requires_exact_version_and_model():
    row = {"model": "FRITZ!Box 1750E", "firmware_version": "07.32"}
    note = parse_note("Product: FRITZ!Repeater 1750E\nVersion: FRITZ!OS 7.32\nRelease Date: 03/19/2024\n")
    assert assess(row, note, date(2026, 11, 1)) == "EXACT_CANDIDATE"
    assert assess({**row, "firmware_version": "07.31"}, note, date(2026, 11, 1)) == "VERSION_MISMATCH"
    assert assess({**row, "firmware_version": "108.07.32"}, note, date(2026, 11, 1)) == "NONSTANDARD_VERSION"
    assert assess({**row, "model": "FRITZ!Box 3000 AX"}, note, date(2026, 11, 1)) == "MODEL_MISMATCH"
    assert assess({**row, "model": "FRITZ!Box 1750E V2"}, note, date(2026, 11, 1)) == "MODEL_MISMATCH"
    assert assess(row, note, date(2023, 1, 1)) == "FUTURE_NOTE"


def test_audit_offset_avoids_repeating_prior_rows(tmp_path):
    plan = tmp_path / "plan.jsonl"
    plan.write_text("".join(json.dumps({
        "vendor": "AVM", "record_id": str(i), "model": "FRITZ!Box 7490",
        "firmware_version": "07.62",
        "download_url": f"https://download.avm.de/fritzbox/{i}/fritz.os/firmware.image",
    }) + "\n" for i in range(3)))

    class Response:
        status_code = 404
        content = b""

    class Session:
        def __init__(self):
            self.urls = []

        def get(self, url, timeout):
            self.urls.append(url)
            return Response()

    session = Session()
    summary = audit(plan, tmp_path / "out", limit=1, offset=1,
                    cutoff=date(2026, 11, 2), session=session)
    assert summary["audited_rows"] == 1
    assert "/1/" in session.urls[0]
    with pytest.raises(ValueError):
        audit(plan, tmp_path / "bad", limit=1, offset=-1,
              cutoff=date(2026, 11, 2), session=session)
