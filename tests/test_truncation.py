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
MANY = [{"date": f"2026-07-{(i % 28) + 1:02d}", "amount": {"value": 100 + i},
         "description": f"Операция номер {i}"} for i in range(200)]
def check(cond, msg):
    if not cond:
        failures.append(msg)


def test_json_payload_keeps_whole_records():
    """A payload that does not fit must lose WHOLE records and say how many."""
    subs = {"subscriptions": [
        {"id": f"sub-{i}", "name": f"Подписка номер {i}", "amount": {"value": 100 + i},
         "merchant": {"title": f"Мерчант {i}", "logo": "https://x/" + "l" * 60}}
        for i in range(8)]}
    full = json.dumps(subs, ensure_ascii=False)
    check(len(full) > 900, f"fixture too small to trigger trimming ({len(full)})")

    out = server._json_out(subs, limit=900)
    check("ПОКАЗАНО" in out, f"truncation must be announced, got: {out[:120]}")

    body = out.split("\n", 1)[1]
    parsed = json.loads(body)          # the old [:N] made this impossible
    kept = parsed["subscriptions"]
    check(0 < len(kept) < 8, f"expected a partial list, got {len(kept)} of 8")
    check(f"{len(kept)} из 8" in out,
          f"the header must state how many of how many: {out.splitlines()[0]}")
    for rec in kept:
        check(set(rec) == {"id", "name", "amount", "merchant"},
              f"a kept record was cut apart: {rec}")
    check("не считай" in out.lower(),
          "the agent must be told not to compute totals from a partial answer")

    # Fits → returned untouched and parseable, with no scary header.
    small = server._json_out({"a": 1}, limit=900)
    check(small == '{"a": 1}', f"a payload that fits must be untouched, got {small!r}")


def test_json_out_zero_means_no_cap():
    """limit=0 is «everything», like every list tool. Before the guard it fell
    through the <= checks and answered «ОТВЕТ ОБРЕЗАН: 0 из N» with an empty body."""
    blob = {"records": [{"id": i, "pad": "x" * 50} for i in range(100)]}
    out = server._json_out(blob, limit=0)
    check(not out.startswith("#"), f"limit=0 must not announce truncation: {out[:80]}")
    check(json.loads(out) == blob, "limit=0 must return the whole payload, parseable")


def test_json_out_scrubs_a_reflected_token_but_keeps_long_data():
    """A read tool that echoes a token or a sessionid=… URL into its 200 body would
    hand it to the model verbatim — the read path skipped the redaction _err applies.
    But the scrub must not corrupt shown data: legitimate long ids, image-URL hashes
    and 13-digit payment ids are NOT secrets and must survive whole, and the list must
    not be capped the way _redact_value (the events-log redactor) would cap it."""
    payload = {
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123_-sig",
        "callback": "https://x/pay?sessionid=abc123.def456&amount=100",
        "paymentId": "1785786616973",              # 13 digits — data, not a card
        "logo": "https://cdn/" + "a" * 60,         # a legit 40+char run
        "items": [{"id": f"id-{i}"} for i in range(80)],   # 80 > the 50-elem cap
    }
    out = server._json_out(payload, limit=0)       # no length cap: isolate redaction
    check("eyJ" not in out and "<jwt>" in out, f"the JWT must be scrubbed: {out}")
    check("sessionid=abc123" not in out and "sessionid=<redacted>" in out,
          f"the sessionid query secret must be scrubbed: {out}")
    check("1785786616973" in out, "a 13-digit payment id is data, not a card — keep it")
    check("a" * 60 in out, "a legitimate 40+char run must survive (not blob-redacted)")
    parsed = json.loads(out)
    check(len(parsed["items"]) == 80,
          f"redaction must not cap the list like _redact_value: {len(parsed['items'])}")
    print("  _json_out: reflected JWT/sessionid scrubbed; long ids and lists kept whole")


def test_cut_marks_what_it_removes():
    """_cut is the one column cutter: silent when nothing is lost, «…» when cut,
    n<=0 = never cut."""
    check(server._cut("короткое", 40) == "короткое", "an uncut string must be untouched")
    long = "Перевод от ИП Иванов Иван Иванович за консультационные услуги"
    cut = server._cut(long, 40)
    check(len(cut) == 40 and cut.endswith("…"),
          f"a cut string must fit the column and end with the marker: {cut!r}")
    check(server._cut(long, 0) == long, "n=0 must mean no cut at all")
    check(server._cut(None, 10) == "", "None must render as empty, not 'None'")


def test_untrimmable_payload_is_flagged_loudly():
    """No list to trim: the text is still cut, but it must be impossible to mistake
    for a complete answer."""
    blob = {"description": "x" * 5000}
    out = server._json_out(blob, limit=200)
    check(out.startswith("# ОТВЕТ ОБРЕЗАН"), f"missing the loud marker: {out[:80]}")
    check("НЕ валидный JSON" in out,
          "the agent must be told the remainder does not parse")
    check("5" in out.split("\n")[0], "the header should carry the real size")


def trimmed_body(out):
    """The parsed payload of a «ПОКАЗАНО …» answer, or None if _json_out fell back
    to the character cut. Returning None rather than raising is what lets the test
    report «it fell through» instead of dying inside json.loads."""
    if not out.startswith("# ПОКАЗАНО"):
        return None
    try:
        return json.loads(out.split("\n", 1)[1])
    except (ValueError, IndexError):
        return None


def test_trimming_handles_shapes_the_single_pass_gave_up_on():
    """Two ordinary payloads used to fall through to the character cut even though
    dropping whole records would have fitted — the worst of both: nothing parses AND
    records are lost."""
    # (a) Sibling lists of comparable size. Shrinking only the biggest one never gets
    # under the limit, and a single pass had nothing else to try.
    wide = {f"группа{g}": [{"id": f"{g}-{i}", "name": "Запись " + "я" * 40}
                           for i in range(20)] for g in range(4)}
    out = server._json_out(wide, limit=1500)
    parsed = trimmed_body(out)
    check(parsed is not None,
          f"a payload of several lists fell through to the char cut: {out[:110]}")
    if parsed is not None:
        check(sum(len(v) for v in parsed.values()) < 80, "nothing was actually dropped")
        for name, lst in parsed.items():
            for rec in lst:
                check(set(rec) == {"id", "name"}, f"{name}: record cut apart: {rec}")
        check("из 20" in out,
              f"the header must state the real per-list totals: {out[:200]}")

    # (b) The payload IS the list. Its path is (), which _set_in cannot address, so a
    # bare list — what several get_data sections return — was always character-cut.
    rows = [{"id": i, "name": "Операция " + "я" * 40} for i in range(60)]
    out2 = server._json_out(rows, limit=1200)
    kept = trimmed_body(out2)
    check(kept is not None,
          f"a top-level list fell through to the char cut: {out2[:110]}")
    if kept is not None:
        check(isinstance(kept, list) and 0 < len(kept) < 60,
              f"expected a partial list of records, got {type(kept).__name__}")
        check("из 60" in out2, f"the header must say how many of how many: {out2[:200]}")
        check(all(set(r) == {"id", "name"} for r in kept), "a kept record was cut apart")


def test_list_tools_report_the_total_they_are_hiding():
    rows = [{"n": i} for i in range(229)]
    out = server._rows_out(rows, lambda r: f"- {r['n']}", limit=50, total=len(rows),
                           header="[account X] операции за 30 дн.")
    head = out.splitlines()[0]
    check("229 всего" in head, f"the real total must be in the header: {head}")
    check("показано 50" in head, f"the shown count must be in the header: {head}")
    check("limit=229" in head, f"the header must say how to get the rest: {head}")
    check(len(out.splitlines()) == 51, f"expected header + 50 rows, got {len(out.splitlines())}")

    # limit=0 means everything, and then there is nothing to warn about.
    every = server._rows_out(rows, lambda r: f"- {r['n']}", limit=0, total=len(rows),
                             header="h")
    check(len(every.splitlines()) == 230, "limit=0 must render every row")
    check("limit=" not in every.splitlines()[0],
          f"a complete answer must not nag about limit: {every.splitlines()[0]}")

    # Nothing hidden → no misleading "новые сверху" promise either.
    few = server._rows_out(rows[:3], lambda r: f"- {r['n']}", limit=50, total=3, header="h")
    check("показано 3" in few and "limit=" not in few.splitlines()[0], few.splitlines()[0])


class OpsSession(MobileSession):
    def __init__(self, n):
        self.n = n

    def ensure_fresh(self, *a, **kw):
        return None

    def list_operations(self, account_id, start, end):
        return [{"operationTime": {"milliseconds": 1784658904000 - i * 3600_000},
                 "type": "Debit", "amount": {"value": 100 + i, "currency": {"name": "RUB"}},
                 "description": f"Покупка {i}"} for i in range(self.n)]


def test_list_operations_end_to_end():
    """Through the real tool: the header must expose the truncation, and limit must
    actually widen the window."""
    saved = server._require
    server._require = lambda: OpsSession(229)
    try:
        out = server.list_operations("0000000000", days=30)
        head = out.splitlines()[0]
        check("229 всего" in head and "показано 50" in head,
              f"list_operations hides its truncation: {head}")
        check(len(out.splitlines()) == 51, f"expected 50 rows, got {len(out.splitlines()) - 1}")

        wide = server.list_operations("0000000000", days=30, limit=0)
        check(len(wide.splitlines()) == 230,
              f"limit=0 must return every operation, got {len(wide.splitlines()) - 1}")

        exact = server.list_operations("0000000000", days=30, limit=229)
        check("limit=" not in exact.splitlines()[0],
              "asking for exactly the total must not still nag about limit")
    finally:
        server._require = saved


class AnySession(MobileSession):
    """Answers whatever the tool under test asks for with one canned value."""

    def __init__(self, **answers):
        self._memo = {}
        for name, value in answers.items():
            setattr(self, name, (lambda v: (lambda *a, **kw: v))(value))

    def _call_read(self, key, **kw):
        # find_provider now tries /providers/compatible/filter?ids= before walking
        # pages. An unstubbed read means the tool went somewhere this test does not
        # describe — say so instead of dying on a missing session attribute.
        raise TbankApiError("NO_STUB", f"unstubbed read: {key}")

    def ensure_fresh(self, *a, **kw):
        return None

    def ensure_client_session(self, *a, **kw):
        return None


def test_recipient_banks_on_account_and_card_transfers():
    base = {"type": "Debit", "group": "TRANSFER", "card": "card1",
            "amount": {"value": 20, "currency": {"name": "RUB"}},
            "description": "Получатель", "brand": {"name": "Т-Банк"}}
    ops = [
        {**base, "payment": {"fieldsValues": {"receiverBankName": "Озон Банк",
                                                "phone": "private-field"}}},
        base,
        {**base, "brand": None, "merchant": {"name": "Сбербанк"}},
        {**base, "group": "PAY"},
        {**base, "type": "Credit"},
        {**base, "isInner": True, "brand": {"name": "Инвесткопилка"}},
        {**base, "payment": {"fieldsValues": []}, "brand": {}},
    ]
    saved = server._require
    server._require = lambda: AnySession(list_operations=ops)
    try:
        for tool, identifier in [(server.list_operations, "account1"),
                                 (server.card_operations, "card1")]:
            out = tool(identifier, desc_len=4)
            rows = out.splitlines()[1:]
            check([r.split(" | ", 1)[-1] for r in rows] == [
                "Пол… | Банк: Озон Банк", "Пол… | Банк: Т-Банк",
                "Пол… | Банк: Сбербанк", "Пол…", "Пол…", "Пол…", "Пол…",
            ], f"{tool.__name__}: wrong transfer labels")
            check("private-field" not in out, "unrelated payment fields leaked")
    finally:
        server._require = saved


def test_invest_has_next_is_announced_even_at_limit_zero():
    """When the bank says hasNext, the HEADER says so — including at limit=0, where
    every fetched row is shown and more_hint would stay silent. No cursor is sent:
    a bigger limit is the only capture-backed way to ask for more."""
    session = AnySession(invest_operations=(MANY[:50], True))
    saved = server._require
    server._require = lambda: session
    try:
        out = server.invest_operations("2000000001", "", 0)
        head = out.splitlines()[0]
        check("у банка есть ещё" in head and "limit" in head,
              f"hasNext must surface in the header with the recovery arg: {head!r}")
        check(len([ln for ln in out.splitlines() if ln.startswith("- ")]) == 50,
              "limit=0 must still render every fetched row")
    finally:
        server._require = saved
    print("  invest_operations: hasNext reaches the header even when nothing is hidden")


def test_invest_operations_never_calls_a_bank_confirmed_partial_fetch_a_total():
    """limit=5 against a bank that says hasNext=True used to print "5 всего,
    показано 5" (from _rows_out, fed len(ops) as the total) right next to "у
    банка есть ещё" — claiming a limit-bounded fetch was complete and
    incomplete in the same header."""
    session = AnySession(invest_operations=(MANY[:5], True))
    saved = server._require
    server._require = lambda: session
    try:
        head = server.invest_operations("2000000001", "", 5).splitlines()[0]
        check("всего" not in head,
              f"a fetch the bank itself says is partial must never be called a total: {head!r}")
        check("у банка есть ещё" in head, f"hasNext must still be surfaced: {head!r}")
    finally:
        server._require = saved
    print("  invest_operations: a hasNext fetch is never mislabeled as a complete total")


def test_invest_securities_ticker_cut_is_marked():
    """ticker/securityType were cut with a bare slice ([:14]/[:6]) instead of
    _cut() — the one place left after the earlier truncation sweep that did not
    mark a cut, so a long ticker/ISIN or securityType silently lost its tail
    with no "…", indistinguishable from a short one that just fit."""
    long_ticker = "RU000A1023V15EXTRA"  # 19 chars > the 14-char column
    folios = [{"name": "Рублевый", "brokerAccountId": "2000000003", "positions": [
        {"ticker": long_ticker, "securityType": "corporatebond",
         "currentBalance": 1, "portfolioPercent": 1.0,
         "prices": {"currentPrice": {"value": 100.0, "currency": "RUB"}},
         "yields": {"yield": {"absolute": {"value": 1.0, "currency": "RUB"}}}}]}]
    saved = server._require
    server._require = lambda: AnySession(invest_securities=folios)
    try:
        out = server.invest_securities()
        check(long_ticker not in out,
              f"a 19-char ticker must not fit whole in the 14-char column: {out!r}")
        check("…" in out, f"a cut ticker/securityType must be marked, not silent: {out!r}")
    finally:
        server._require = saved
    print("  invest_securities: a long ticker/securityType is cut WITH the … marker")


def test_insurance_policies_unknown_shape_falls_back_through_json_out():
    """Bug fix 2b04b4c routed insurance_policies()'s unknown-shape fallback
    through _json_out instead of a bare dumps()[:2000] — the fallback fires
    exactly when the shape is unrecognized, and a silent character-cut there
    is invisible data loss. Never exercised: the fallback only fires when the
    render loop produces zero lines, which needs a payload big enough to
    actually force _json_out's own truncation-marking to kick in."""
    weird = {"Payload": {"Policies": [f"unrecognized-policy-shape-{i}" for i in range(300)]}}
    saved = server._require
    server._require = lambda: AnySession(insurance_policies=weird)
    try:
        out = server.insurance_policies()
    finally:
        server._require = saved
    check(out.startswith("#"),
          f"an unknown shape must fall through _json_out's honest marker, not a "
          f"bare truncated blob: {out[:120]!r}")
    check("НЕ валидный" in out or "ПОКАЗАНО" in out,
          f"the fallback must say the data is incomplete, not just look cut: {out[:200]!r}")
    print("  insurance_policies: an unrecognized shape falls back through _json_out, marked")

if __name__ == "__main__":
    tests = [fn for name, fn in globals().copy().items() if name.startswith("test_")]
    for fn in tests:
        fn()
    for failure in failures:
        print("FAIL:", failure)
    print(f"{len(tests)} tests, {len(failures)} failures")
    sys.exit(bool(failures))
