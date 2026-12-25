"""Upstream regression coverage for retained banking reads."""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_TMP = tempfile.mkdtemp(prefix="tbank-test-")
os.environ.setdefault("TBANK_SESSION", os.path.join(_TMP, "session.json"))
os.environ.setdefault("TBANK_CA_BUNDLE", os.path.join(_TMP, "bundle.pem"))
from tbank_mcp import server
from tbank_mcp.client import MobileSession, TbankApiError

failures = []
def check(cond, msg):
    if not cond:
        failures.append(msg)


class Stub(MobileSession):
    """Answers the named methods with canned payloads.

    Methods are bound explicitly rather than through __getattr__: that catches every
    missing attribute, so a dataclass field the tool happens to touch turns into an
    AttributeError the tool swallows into an error string — the test then "fails" for
    a reason that has nothing to do with the parser."""

    def __init__(self, **answers):
        self.mobile_sessionid = "sid"
        self.access_token = "tok"
        self._memo = {}
        for name, value in answers.items():
            setattr(self, name, (lambda v: (lambda *a, **kw: v))(value))

    def ensure_fresh(self, *a, **kw):
        return None


def run(tool, session, *args, **kw):
    saved = server._require
    server._require = lambda: session
    try:
        return tool(*args, **kw)
    finally:
        server._require = saved


def test_documents_merge_and_lists():
    """Three losses documents() used to make silently: list-valued entered fields
    (licence categories, OSAGO drivers) were dropped by the dict-only flattener;
    duplicate copies kept only the field-richest one, losing fields unique to the
    poorer copy; and `name` was always hidden although for an unknown code it is
    the only human-readable label."""
    wrap = lambda v: {"isEntered": True, "value": v}          # noqa: E731
    docs = {
        "RusDriversLic": [
            {"value": {"serial": wrap("77"), "number": wrap("123"),
                       "categories": wrap(["B", "B1", "M"]),
                       "person": {"birthDate": wrap("1990-01-01")}}},
            # Same licence from another source: fewer fields, one unique.
            {"value": {"serial": wrap("77"), "number": wrap("123"),
                       "issueDate": wrap("2020-05-01"),
                       "person": {"birthDate": wrap("1990-01-01")}}},
        ],
        "SomeNewCode": [
            {"value": {"number": wrap("42"), "name": wrap("Карта болельщика")}},
        ],
    }

    class DocStub(Stub):
        def ensure_client_session(self, *a, **kw):
            return None

    out = run(server.documents, DocStub(
        identity_documents=docs,
        identity_brief={"birthDate": {"value": "1990-01-01"}}))
    check("B, B1, M" in out,
          f"an entered list field must survive the flattener: {out!r}")
    check("issueDate = 2020-05-01" in out,
          f"a field unique to the poorer duplicate must survive the merge: {out!r}")
    check(out.count("Водительское удостоверение:") == 1,
          f"duplicates must merge into one document, not two: {out!r}")
    check("Карта болельщика" in out,
          f"name must print when the title is a raw code: {out!r}")
    print("  documents: list fields kept, duplicates merged, unknown codes keep their name")


def test_inn_header_shows_the_number_and_duplicate_copies_merge():
    """ИНН has no serial/number/serialAndNumber — its value lives in `inn` — so the
    header used to always print «ИНН: —» even though the real number was right
    there in the body. Two real copies of the same ИНН (one with person fields,
    one without) also failed to merge: the old key required person.lastName/
    birthDate to match, and the person-less copy has neither."""
    wrap = lambda v: {"isEntered": True, "value": v}          # noqa: E731
    docs = {
        "RusINN": [
            {"value": {"inn": wrap("000000000012"),
                       "person": {"birthDate": wrap("1990-01-01"),
                                  "lastName": wrap("Иванов")}}},
            # Same ИНН from another source: no person fields at all.
            {"value": {"inn": wrap("000000000012")}},
        ],
    }

    class DocStub(Stub):
        def ensure_client_session(self, *a, **kw):
            return None

    out = run(server.documents, DocStub(
        identity_documents=docs,
        identity_brief={"birthDate": {"value": "1990-01-01"}}))
    check("ИНН: 000000000012" in out,
          f"the header must show the real inn, not a bare '—': {out!r}")
    check(out.count("ИНН:") == 1,
          f"the person-less copy must merge with the one that has fields, not "
          f"read as a second document: {out!r}")
    check("inn = 000000000012" not in out,
          f"inn is already in the header — it must not also repeat in the body: {out!r}")
    print("  documents: ИНН header shows the number, and person-less duplicates merge")


def test_the_invest_envelopes_are_unwrapped():
    """One bug in four places, found by calling every read tool against the live API.

    _as_list understands `list` and `payload`. These three endpoints answer with
    their own key — {"accounts": …}, {"items": …}, {"portfolios": …} — so it returned
    the ENVELOPE as a single element and every tool rendered one useless row:
    «- ? | », «- [] ? | ». Nothing raised and nothing was empty, so it looked like an
    account with no data rather than a parser that missed.

    The one that mattered is invest_accounts: brokerAccountId is the only argument
    the other three take, so its bad row made the whole investment side unreachable —
    while get_data("invest_accounts") had been returning the same payload all along."""
    accounts = {"accounts": [
        {"brokerAccountId": "2000000001", "brokerAccountType": "InvestBox",
         "brokerAccountStatus": "NORM",
         "totalBalance": {"currency": "RUB", "value": 4459.28},
         "authBalance": {"currency": "RUB", "value": 1178.4},
         "totalYield": {"currency": "RUB", "value": 1.48}},
        {"brokerAccountId": "2000000002", "brokerAccountType": "Fdr",
         "brokerAccountStatus": "NORM", "isBlocked": True,
         "totalBalance": {"currency": "RUB", "value": 7000000.00}}]}

    class InvestStub(Stub):
        def ensure_client_session(self, *a, **kw):
            return None

        def _call_read(self, key, *, overrides=None, body=None, path_override=None):
            return {"investbox_accounts": accounts,
                    "ca_operations": {"hasNext": True, "nextCursor": "1", "items": [
                        {"date": "2026-07-21T17:34:51+03:00", "type": "payOut",
                         "description": "Вывод со счета", "status": "executed",
                         "payment": {"currency": "RUB", "value": -150000}}]},
                    "purchased_securities": {"totals": {}, "portfolios": [
                        {"brokerAccount": {"brokerAccountId": "2000000003",
                                           "name": "Рублевый"},
                         "positions": [{"ticker": "AMD", "securityType": "stock",
                                        "currentBalance": 28, "portfolioPercent": 7.65,
                                        "prices": {"currentPrice": {"value": 521.51,
                                                                    "currency": "USD"}},
                                        "yields": {"yield": {"absolute": {
                                            "value": 1200.0, "currency": "RUB"}}}}]}]},
                    }[key]

    out = run(server.invest_accounts, InvestStub())
    check(out.count("\n") == 1, f"both accounts must be listed: {out!r}")
    check("2000000001" in out and "2000000002" in out,
          f"the brokerAccountId is the only key to the rest of the vertical: {out!r}")
    check("?" not in out.split("|")[0], f"the id must resolve, not print «?»: {out!r}")
    check("4 459.28 RUB" in out, f"the balance must be shown: {out!r}")
    check("ЗАБЛОКИРОВАН" in out, f"a blocked account must say so: {out!r}")

    ops = run(server.invest_operations, InvestStub(), "2000000001", "", 10)
    check("-150 000.00 RUB" in ops,
          f"the amount lives under `payment`, not `amount`: {ops!r}")
    check("Вывод со счета" in ops and "payOut" in ops, f"operation detail: {ops!r}")
    check("[]" not in ops, f"the envelope leaked into the row: {ops!r}")

    secs = run(server.invest_securities, InvestStub())
    check("AMD" in secs and "28 шт" in secs, f"positions must be listed: {secs!r}")
    check("521.51 USD" in secs, f"the price must keep its currency: {secs!r}")
    check("2000000003" in secs,
          f"the PORTFOLIO id differs from the account id and must be shown: {secs!r}")

    # Filtering by an account id that names no portfolio must say why, not answer
    # "no securities" — the ids are from different namespaces.
    none = run(server.invest_securities, InvestStub(), "2000000001")
    check("без аргумента" in none,
          f"an empty filter result must explain the id mismatch: {none!r}")
    print("  invest: accounts, operations and positions unwrapped from their envelopes")


def test_money_formatting_is_unambiguous():
    """A bare float used to fall through to str(), so every caller holding a plain
    number printed «1000.0» — no separator, no currency, easy to misread."""
    check(server._money(1600.2, "RUB") == "1 600.20 RUB",
          f"a bare number + currency must render fully: {server._money(1600.2, 'RUB')!r}")
    check(server._money({"value": 1600.2, "currency": {"name": "RUB"}}) == "1 600.20 RUB",
          f"the bank's dict shape must render the same: "
          f"{server._money({'value': 1600.2, 'currency': {'name': 'RUB'}})!r}")
    check(server._money(1234567.5, "RUB").startswith("1 234 567"),
          f"thousands must be grouped: {server._money(1234567.5, 'RUB')!r}")

    # Absent is not zero — an empty balance must not read as «0.00».
    for empty in (None, ""):
        check(server._money(empty) == "—",
              f"_money({empty!r}) must say 'unknown', got {server._money(empty)!r}")
    check(server._money(0, "RUB") == "0.00 RUB",
          f"a real zero must still print as zero: {server._money(0, 'RUB')!r}")

    # Nothing may raise, whatever it is handed.
    for value in (0, 0.0, "", None, "abc", {"value": 10}, {"value": None}, []):
        got = server._money(value)
        check(isinstance(got, str), f"_money({value!r}) returned {type(got).__name__}")
    print("  _money: bare numbers, bank dicts, grouping, and 'absent' vs zero")

if __name__ == "__main__":
    tests = [fn for name, fn in globals().copy().items() if name.startswith("test_")]
    for fn in tests:
        fn()
    for failure in failures:
        print("FAIL:", failure)
    print(f"{len(tests)} tests, {len(failures)} failures")
    sys.exit(bool(failures))
