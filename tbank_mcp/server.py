"""Read-only T-Bank MCP server. Authentication is available only through the local CLI."""

from __future__ import annotations

import fcntl
import functools
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from . import client
from .client import MobileSession, TbankApiError, SessionExpired, ms_for_period
from .endpoints import APP_VERSION
from .observability import redact_text, redact_reflected_secrets, _redact_value

mcp = FastMCP(
    "tbank-readonly",
    instructions="Read-only banking data. Login is local: tbank-mcp-login. Payments and account changes are unavailable.",
)
_register_tool = mcp.tool


def _readonly_tool():
    def register(fn):
        if fn.__name__ not in READONLY_TOOLS:
            raise RuntimeError(f"Tool is not approved: {fn.__name__}")

        @functools.wraps(fn)
        def locked(*args, **kwargs):
            global _session, _session_mtime
            os.makedirs(os.path.dirname(_SESSION_FILE), mode=0o700, exist_ok=True)
            fd = os.open(_SESSION_FILE + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
            with os.fdopen(fd, "w") as lock:
                # Codex and Gemini must not refresh the same rotating token concurrently.
                fcntl.flock(lock, fcntl.LOCK_EX)
                _session, _session_mtime = None, None
                return fn(*args, **kwargs)

        return _register_tool(
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=True,
            )
        )(locked)

    return register


mcp.tool = _readonly_tool

READONLY_TOOLS = frozenset(
    [
        "account_requisites",
        "bank_documents",
        "card_limits",
        "card_operations",
        "documents",
        "get_data",
        "insurance_policies",
        "invest_accounts",
        "invest_operations",
        "invest_portfolio",
        "invest_securities",
        "keepalive",
        "list_accounts",
        "list_cards",
        "list_operations",
        "operations_histogram",
        "push_unread_count",
        "session_status",
        "spending_categories",
    ]
)

_session: MobileSession | None = None


_session_mtime: float | None = None


_SESSION_FILE = os.environ.get(
    "TBANK_SESSION",
    os.path.expanduser("~/.local/share/tbank-mcp/session.json"),
)


def _blank_session():
    return _with_persist(
        MobileSession(
            mobile_sessionid="",
            refresh_token="",
            client_id="gorod-app",
            client_version="112.0.0",
            vendor="t_ios",
            origin="mobile,ib5,loyalty,platform",
            platform="ios",
            app_name="mobile",
            app_version=APP_VERSION,
        )
    )


def _with_persist(s):
    """Make the session save itself after every re-mint.

    Not an optimisation: refresh() rotates the refresh_token, and ensure_fresh()
    runs on the first call of nearly every tool. A re-mint that never reaches disk
    leaves the next process holding a spent token, which then falls back to
    silent_relogin and degrades the session to ANONYMOUS — see
    MobileSession._persist for the full chain."""
    if s is not None:
        s._on_persist = lambda: _save_session(s)
    return s


def _write_json_0600(path: str, d: dict, label: str) -> None:
    """Write a credential file atomically, owner-only.

    Written to a temp file and renamed, never truncated in place. O_TRUNC
    empties the real file BEFORE the new bytes exist, so an interruption
    anywhere in between — a crash, a kill, a full disk — left a zero-length or
    half-written session.json, and the next start had no session at all. The
    cost of that is a phone-and-SMS login, which is the one thing this file
    exists to avoid. os.replace is atomic within a filesystem, so a reader
    sees either the old session or the new one.

    A separate function rather than inline code because the next credential file
    somebody adds will otherwise be written the obvious way and inherit the
    truncation bug."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + f".tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(d, fh, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())  # rename is atomic; the CONTENT must land too
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)
    print(
        f"[tbank] {label} saved: {path} ({os.path.getsize(path)} bytes, 0600)",
        file=sys.stderr,
    )


def _mtime_or_none(path: str):
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def _save_session(s) -> bool:
    """Save session to disk with 0600 permissions. Returns whether it landed.

    Persists _minted_at for correct expiry tracking across restarts.

    The failure is still not raised — a read-only HOME must not break reads, which
    is why MobileSession._persist swallows it too. But «не сломало чтение» и «можно
    отвечать ОК» — разные вещи: тулы, чья ЦЕЛЬ оставить после себя рабочую сессию
    (confirm_*, refresh_session), обязаны знать, что записи не было, иначе они
    рапортуют «Сессия активна» про сессию, которой после перезапуска не будет.
    Отсюда возвращаемое значение вместо голого None."""
    global _session_mtime
    try:
        d = {
            k: v
            for k, v in s.__dict__.items()
            if not k.startswith("_") or k == "_minted_at"
        }
        _write_json_0600(_SESSION_FILE, d, "session")
        # Our own write must not later read as someone else's re-login.
        _session_mtime = _mtime_or_none(_SESSION_FILE)
        return True
    except OSError as e:
        print(f"[tbank] session save failed: {e}", file=sys.stderr)
        return False


def _load_session():
    if not os.path.exists(_SESSION_FILE):
        print(f"[tbank] no session file: {_SESSION_FILE}", file=sys.stderr)
        return None
    try:
        # Explicit encoding and a closed handle: the writer uses utf-8 and
        # ensure_ascii=False, while a bare open() decodes with whatever the process
        # locale happens to be — the two only agreed by accident.
        with open(_SESSION_FILE, encoding="utf-8") as fh:
            d = json.load(fh)
        # keep known non-underscore fields + _minted_at; drop runtime fields (_http,
        # _login_*) and removed fields (e.g. legacy sso_access_token) so an old
        # session.json loads without TypeError.
        fields = MobileSession.__dataclass_fields__
        keep = {k for k in fields if not k.startswith("_")} | {"_minted_at"}
        d = {k: v for k, v in d.items() if k in keep}
        s = MobileSession(**d)
        mode = oct(os.stat(_SESSION_FILE).st_mode & 0o777)
        print(
            f"[tbank] session loaded: {_SESSION_FILE} ({os.path.getsize(_SESSION_FILE)} bytes, {mode})",
            file=sys.stderr,
        )
        return s
    except Exception as e:
        print(f"[tbank] session load failed: {e}", file=sys.stderr)
        return None


def _require():
    """The in-memory session — but NOT older than the file on disk.

    The server runs for hours; a re-login happens in another process (login_cli.py),
    which rewrites session.json. Before this check the running server kept its stale
    copy forever (`if _session is None`), so the fresh login only took effect after an
    MCP reconnect — with nothing telling the user that. Now one stat() per call: a
    newer file means someone re-logged in, so re-read it. An unreadable file (mid-write,
    bad JSON) must NOT destroy a working in-memory session, so it is only replaced when
    the read succeeds or there was nothing in memory to begin with."""
    global _session, _session_mtime
    disk = _mtime_or_none(_SESSION_FILE)
    if _session is None or (disk is not None and disk != _session_mtime):
        fresh = _load_session()
        if fresh is not None or _session is None:
            _session = _with_persist(fresh)
            _session_mtime = disk
    if not _session or not _session.mobile_sessionid:
        # A corrupt/unreadable session file is not «you never logged in» — the fix
        # is the same (re-login), but the diagnosis must be honest so the user does
        # not hunt for a login they already did. `_load_session` returns None for
        # both «no file» and «file present but unreadable»; the file's existence
        # tells them apart.
        if os.path.exists(_SESSION_FILE) and _session is None:
            raise TbankApiError(
                "SESSION_UNREADABLE",
                f"файл сессии есть, но не читается ({_SESSION_FILE}) — вероятно "
                f"повреждён. Выполни tbank-mcp-login в своём терминале, это перезапишет "
                f"его. (Если ты только что логинился — сессия могла быть затёрта.)",
            )
        raise TbankApiError("NO_SESSION", "Выполни tbank-mcp-login в своём терминале.")
    return _session


def _err(e):
    message = _cut(_redact_value(str(e)), 300)
    if isinstance(e, SessionExpired):
        return f"SESSION EXPIRED: run tbank-mcp-login in your terminal. {message}"
    if isinstance(e, TbankApiError):
        return f"API error ({e.result_code}): {message}"
    return f"{type(e).__name__}: {message}"


def _biggest_list(obj, path=()):
    """The longest list anywhere in a JSON-ish structure, with its path.

    Used to trim the part of a payload that is actually big, instead of slicing the
    serialized text — which cuts inside a token and yields something that looks like
    truncated JSON but parses as nothing."""
    best = (0, None, None)
    if isinstance(obj, list):
        best = (len(obj), obj, path)
    if isinstance(obj, (dict, list)):
        items = obj.items() if isinstance(obj, dict) else enumerate(obj)
        for k, v in items:
            n, lst, p = _biggest_list(v, path + (k,))
            if n > best[0]:
                best = (n, lst, p)
    return best


def _set_in(obj, path, value):
    for step in path[:-1]:
        obj = obj[step]
    obj[path[-1]] = value


def _json_out(data, limit: int = 5000) -> str:
    """Serialize a payload for the agent, scrubbing reflected credentials first.

    The read path used to return json.dumps unredacted: the error path _err scrubs
    (a network blip embeds the request URL, and the sessionid — the HMAC key for
    /v1/pay — rides in that URL's query string), but a read tool that echoed a JWT or
    a `sessionid=…` URL into its 200 body handed it to the model verbatim.
    redact_reflected_secrets closes that. It is narrower than _err's redact_text on
    purpose: it strips only the JWT and query-secret shapes (unambiguous credentials),
    NOT the 40+char-blob / card-number patterns, which on a real payload would corrupt
    legitimate long ids and 13-digit payment ids; it truncates NOTHING and drops NO
    list elements (honest-length trimming is _json_trim's job below); and it does no
    key-name redaction, which would strip a user's own account/ИНН that a read tool
    legitimately returns."""
    return redact_reflected_secrets(_json_trim(data, limit))


def _json_trim(data, limit: int = 5000) -> str:
    """Serialize a payload for the agent WITHOUT losing records silently.

    The old code returned json.dumps(...)[:N]. On real data that severs an object
    mid-token: get_data("merchant_subs") serializes to 5871 chars holding 8
    subscriptions, and the 5000-char cut left 6 of them plus half of a seventh. The
    string still looked like data, so the budget skill happily under-reported the
    user's monthly spend with no signal that anything was missing.

    Now: trim lists to whole elements and SAY how many were dropped. If nothing is
    left to trim, cut the text but prefix a marker loud enough that the result cannot
    be mistaken for the whole answer.

    Trimming repeats rather than picking one list once. Two payload shapes made the
    single pass give up and fall through to the character cut, which is the very
    outcome it exists to avoid: several sibling lists of comparable size (shrinking
    the biggest alone never fits), and a payload that IS a list at the top level —
    its path is (), which `_set_in` cannot address. Both are ordinary here: the root
    is trimmed through a holder, and each pass re-picks whatever is biggest now.

    `limit <= 0` means NO cap — the same convention as _rows_out. Without the guard
    a zero fell through every `<= limit` check and returned «ОТВЕТ ОБРЕЗАН: 0 из N»
    with an empty body."""
    full = json.dumps(data, ensure_ascii=False, default=str)
    if limit <= 0 or len(full) <= limit:
        return full

    import copy

    holder = {"_": copy.deepcopy(data)}
    trims: dict[str, list] = {}  # path → [kept, original count]
    body = full
    for _ in range(500):  # each pass strictly shrinks; a backstop only
        if len(body) <= limit:
            break
        count, lst, path = _biggest_list(holder["_"])
        if not lst or count <= 1:
            break
        keep = count * 3 // 4 if count > 4 else count - 1
        _set_in(holder, ("_",) + path, lst[:keep])
        where = ".".join(str(p) for p in path) or "(корень)"
        trims.setdefault(where, [keep, count])[0] = keep
        body = json.dumps(holder["_"], ensure_ascii=False, default=str)

    if trims and len(body) <= limit:
        what = ", ".join(
            f"«{w}» {kept} из {total}" for w, (kept, total) in trims.items()
        )
        return (
            f"# ПОКАЗАНО {what} записей (ответ не помещается целиком). "
            f"Остальные НЕ включены — не считай по этому фрагменту итогов "
            f"и сумм.\n{body}"
        )

    # Nothing addressable left to drop: whole records could not save it.
    text = body if trims else full
    dropped = (
        " Часть записей уже отброшена целиком, и этого не хватило." if trims else ""
    )
    return (
        f"# ОТВЕТ ОБРЕЗАН: {limit} из {len(text)} символов, и это НЕ валидный "
        f"JSON. Данные неполные — не делай по ним выводов о суммах и "
        f"количестве.{dropped}\n{text[:limit]}"
    )


def _rows_out(
    rows,
    render,
    *,
    limit: int,
    total: int,
    header: str,
    more_hint: str = "",
    order_note: str = "",
    tail: str = "",
) -> str:
    """Render a list of rows with an honest header.

    `tail` is the next step, printed after the rows. A listing that hands out ids
    for another tool has to name that tool in its OUTPUT: the docstring is read
    when the agent picks the tool, but the answer is what it is holding when it
    decides what to do next.

    list_operations used to print `for o in ops[:50]` with no count and no limit
    argument: a 30-day request returning 229 operations showed the newest 50 — four
    days — presented as a month, with operations 51+ unreachable by any argument.

    `limit <= 0` means EVERYTHING, and every list tool must agree on that: a bare
    `rows[:limit]` reads the same argument as "nothing" and returns an empty answer
    to an agent that asked for the complete one. Going through here is what keeps
    the meaning identical across tools."""
    shown = rows[:limit] if limit > 0 else rows
    head = f"{header}: {total} всего, показано {len(shown)}"
    if len(shown) < total:
        # The note says WHAT FELL OFF THE END, so it has to be true of this list.
        # It used to default to «новые сверху», and the callers that are not
        # newest-first never overrode it: a venue schedule runs by ASCENDING date,
        # so the hidden showings are the LATER ones — and an agent asked «что идёт
        # в октябре» read «новые сверху» and concluded it had already seen them.
        # Now the default is silence, and each caller states its own order.
        head += f" ({order_note}). " if order_note else " "
        head += more_hint or f"Передай limit={total}, чтобы увидеть все."
    return "\n".join([head] + [render(r) for r in shown] + ([tail] if tail else []))


MSK = timezone(timedelta(hours=3))


def _msk(ms, fmt: str = "%d.%m %H:%M") -> str:
    """A bank millisecond timestamp, rendered the way the app renders it."""
    try:
        return datetime.fromtimestamp(float(ms) / 1000, MSK).strftime(fmt)
    except (TypeError, ValueError, OSError, OverflowError):
        return "?"


def _msk_iso(text, fmt: str = "%Y-%m-%d %H:%M") -> str:
    """The same fix, for the ISO-8601 instants the messenger sends.

    `"2026-08-04T13:13:00.350Z"[:16]` keeps the digits and drops the `Z` — the one
    character saying they are UTC. So a message sent at 16:13 Moscow was listed as
    13:13, and anything sent between 00:00 and 03:00 MSK was listed under the
    PREVIOUS day. Nothing in the output hinted at either, which is what makes it
    the same defect _msk exists for, not a formatting preference.

    A timestamp with no zone at all is rendered as it arrived: an offset that was
    never stated must not be invented."""
    s = str(text or "").strip()
    if not s:
        return ""
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return s[:16].replace("T", " ")
    if dt.tzinfo is None:
        return dt.strftime(fmt)
    return dt.astimezone(MSK).strftime(fmt)


def _cut(s, n: int) -> str:
    """Cut a string for a column, MARKING the cut.

    A bare `s[:40]` is indistinguishable from the full text, so a payment
    description that ends exactly where the merchant name got interesting reads
    as complete. `n <= 0` means no cut at all — same convention as limit in
    _rows_out."""
    s = str(s or "")
    if n <= 0 or len(s) <= n:
        return s
    return s[: n - 1] + "…"


@mcp.tool()
def session_status() -> str:
    """Проверить жива ли сессия. Сам поднимает уровень до CLIENT, если окно
    портальной сессии (~11 минут) успело закрыться."""
    try:
        s = _require()
        s.ensure_client_session()
        return _json_out(s.session_status(), 1000)
    except Exception as e:
        return _err(e)


@mcp.tool()
def keepalive() -> str:
    """Пинг — продлить сессию."""
    try:
        # _json_out, not str(dict)[:200]: the repr uses single quotes, so an agent
        # that tried to parse the answer got invalid JSON, and the character cut
        # could sever it mid-key.
        return _json_out(_require().keepalive(), 1000)
    except Exception as e:
        return _err(e)


@mcp.tool()
def push_unread_count() -> str:
    """Число непрочитанных push-уведомлений."""
    try:
        s = _require()
        s.ensure_fresh()
        return _json_out(s.push_unread_count(), 500)
    except Exception as e:
        return _err(e)


@mcp.tool()
def list_accounts() -> str:
    """Счета, балансы и карты каждого счёта (id + ucid).

    ucid — для card_limits, id — для card_operations. Полный
    список карт с типом и статусом — list_cards()."""
    try:
        s = _require()
        s.ensure_fresh()
        accs = s.list_accounts()
        if not accs:
            return (
                "Счетов не найдено. Это НЕ ошибка запроса — сессия жива, банк "
                "вернул пустой список. Проверь session_status()."
            )

        def render(a):
            cur = a.get("currency")
            line = (
                f"- {a.get('id', '?')} | {a.get('accountType', '')} | "
                f"{_cut(a.get('name', ''), 30)} | "
                f"{(a.get('moneyAmount') or {}).get('value', '?')} "
                f"{cur.get('name', '') if isinstance(cur, dict) else cur or ''}"
            )
            # The cards are ALREADY in this response — /v1/accounts_light carries
            # cards[] with the id and ucid that card_limits, card_requisites and
            # card_operations consume. The description said «Счета + карты» and the
            # renderer printed none of them, so an agent asked «какие у меня карты»
            # called the tool that advertises them and got accounts.
            cards = [c for c in (a.get("cards") or []) if isinstance(c, dict)]
            for c in cards:
                line += (
                    f"\n    карта id={c.get('id', '?')} ucid={c.get('ucid', '?')}"
                    + (
                        f" {_cut(c.get('name') or c.get('status') or '', 24)}"
                        if (c.get("name") or c.get("status"))
                        else ""
                    )
                )
            return line

        return "\n".join(render(a) for a in accs)
    except Exception as e:
        return _err(e)


def _operation_description(operation: dict, desc_len: int) -> str:
    description = _cut(operation.get("description") or "", desc_len)
    if operation.get("type") != "Debit":
        return description
    payment = operation.get("payment")
    fields = payment.get("fieldsValues") if isinstance(payment, dict) else None
    bank = fields.get("receiverBankName") if isinstance(fields, dict) else None
    if isinstance(bank, str) and bank.strip():
        return f"{description} | Банк: {' '.join(bank.split())}"
    if operation.get("group") == "TRANSFER" and not operation.get("isInner"):
        for key in ("brand", "merchant"):
            item = operation.get(key)
            name = item.get("name") if isinstance(item, dict) else None
            if isinstance(name, str) and name.strip():
                return f"{description} | Банк: {' '.join(name.split())}"
    return description


@mcp.tool()
def list_operations(
    account_id: str, days: int = 30, limit: int = 50, desc_len: int = 40
) -> str:
    """Операции за период, новые сверху.

    У исходящих переводов после описания указан «Банк: …», если он известен.
    limit — сколько показать (0 = все). В шапке всегда указано, сколько операций
    всего за период, поэтому видно, обрезан ли ответ.
    desc_len — ширина колонки описания (0 = описание целиком). Обрезанное
    описание кончается на «…» — полный текст даст desc_len=0."""
    try:
        s = _require()
        s.ensure_fresh()
        start, end = ms_for_period(days)
        ops = s.list_operations(account_id, start, end)
        if not ops:
            return f"[account {account_id}] Операций за {days} дн. нет."

        def when(o):
            # operationTime is {"milliseconds": 1784658904000}, not a string
            t = o.get("operationTime") or o.get("debitingTime") or {}
            ms = t.get("milliseconds") if isinstance(t, dict) else t
            if not ms:
                return "?"
            return _msk(ms)

        def sign(o):
            return "-" if (o.get("type") == "Debit") else "+"

        def render(o):
            return (
                f"- [{when(o)}] {sign(o)}{(o.get('amount') or {}).get('value', '?')} "
                f"{((o.get('amount') or {}).get('currency') or {}).get('name', '')} | "
                f"{_operation_description(o, desc_len)}"
            )

        return _rows_out(
            ops,
            render,
            limit=limit,
            total=len(ops),
            order_note="новые сверху",
            header=f"[account {account_id}] операции за {days} дн.",
        )
    except Exception as e:
        return _err(e)


@mcp.tool()
def spending_categories(account_id: str, days: int = 30) -> str:
    """Траты по категориям."""
    try:
        s = _require()
        s.ensure_fresh()
        start, end = ms_for_period(days)
        rep = s.spending_categories(account_id, start, end)
        cats = rep["categories"]

        # Digit grouping with spaces, as _money and every other tool here does. A
        # comma group («3,466,386.89») reads as a decimal comma in Russian, which is
        # the worst possible ambiguity to put next to a sum of money.
        def num(v, width=0):
            return f"{v:>{width},.2f}".replace(",", " ")

        lines = [
            f"Траты за {days} дн.: {num(rep['total_spent'])} {rep['currency']} "
            f"по {len(cats)} категориям (поступления {num(rep['total_earned'])})"
        ]
        for c in cats:
            lines.append(
                f"- {_cut(c['category'], 25):25} {num(c['amount'], 12)} {c['share_pct']:5.1f}%"
            )
        if not cats:
            lines.append("(категорий нет — за период не было расходных операций)")
        return "\n".join(lines)
    except Exception as e:
        return _err(e)


@mcp.tool()
def operations_histogram(
    account_id: str = "",
    days: int = 30,
    period: str = "day",
    group_by: str = "category",
    max_chars: int = 5000,
) -> str:
    """Траты, сгруппированные банком. Возвращает сырой JSON (дерево
    summary + intervals[].aggregated[]); для готовой разбивки по категориям
    бери spending_categories() — он это дерево уже разворачивает.

    Внутренние переводы (между своими счетами) ИСКЛЮЧЕНЫ: эндпоинт всегда
    вызывается с config=allNotInner, как в приложении. Полный список операций,
    включая внутренние, — list_operations().

    max_chars — предел размера ответа (0 = без предела). Шапка всегда называет,
    что урезано и на сколько.

    В захвате приложения этот эндпоинт вызывался 27 раз и КАЖДЫЙ раз с
    period=«day», group_by=«category» — только эта пара проверена. Любое другое
    значение (в том числе «month») ничем не подтверждено, а на неизвестный enum
    эндпоинт отвечает 400: пробуй осознанно и проверяй ответ."""
    try:
        s = _require()
        s.ensure_fresh()
        start, end = ms_for_period(days)
        # max_chars, not a literal 4000. The sibling get_data has exposed the same
        # knob all along (0 = no cap); here a 30-day request renders 3 of 31
        # intervals and the caller had no argument that could ask for the rest.
        return _json_out(
            s.operations_histogram(
                account_id or None, start, end, period=period, group_by=group_by
            ),
            max_chars,
        )
    except Exception as e:
        return _err(e)


@mcp.tool()
def get_data(section: str, arg: str = "", days: int = 30, max_chars: int = 5000) -> str:
    """Read a banking section; use section='help' for the list.

    Invoices and subscription_bills are separate sources of unpaid bills; check both.
    Statements/account_details/full_debt_amount/statement_exist need an account in arg.
    Providers needs comma-separated provider ids; requisites/sbp_me2me needs a phone.
    days controls the statement window. max_chars=0 returns the complete response.
    """
    if section == "help":
        return ", ".join(sorted(client.DATA_SECTIONS))
    try:
        s = _require()
        s.ensure_fresh()
        return _json_out(s.get_data(section, arg, days=days), max_chars)
    except Exception as e:
        return _err(e)


@mcp.tool()
def invest_accounts() -> str:
    """Инвест-счета: брокерские и InvestBox. brokerAccountId отсюда — единственный
    аргумент invest_portfolio/invest_operations/invest_securities."""
    try:
        s = _require()
        s.ensure_client_session()
        accs = s.invest_accounts()
        if not accs:
            return "нет инвест-счетов"

        def render(a):
            return (
                f"- {a.get('brokerAccountId') or a.get('id') or '?'} "
                f"| {a.get('brokerAccountType', '?')} "
                f"| {a.get('brokerAccountStatus', '?')} "
                f"| всего {_money(a.get('totalBalance'))} "
                f"| доступно {_money(a.get('authBalance'))} "
                f"| доход {_money(a.get('totalYield'))}"
                + (" | ЗАБЛОКИРОВАН" if a.get("isBlocked") else "")
            )

        return "\n".join(render(a) for a in accs)
    except Exception as e:
        return _err(e)


@mcp.tool()
def invest_portfolio(broker_account_id: str, days: int = 30) -> str:
    """Статистика портфеля (ввод/вывод, купоны, дивиденды, стоимость по месяцам) за
    период. broker_account_id — из invest_accounts()."""
    try:
        s = _require()
        s.ensure_client_session()
        # Этот эндпоинт хочет ДАТЫ, а не миллисекунды, как остальные чтения здесь.
        # Moscow, not the host: between 21:00 and 24:00 UTC «today» is already
        # tomorrow in Moscow, and the requested window silently excluded the
        # current Moscow trading day.
        today = datetime.now(MSK).date()
        data = s.invest_portfolio(
            broker_account_id,
            (today - timedelta(days=max(1, days))).isoformat(),
            today.isoformat(),
        )
        if isinstance(data, dict) and data.get("errorCode"):
            return (
                f"Банк отказал ({data.get('errorCode')}): "
                f"{redact_text(str(data.get('errorMessage')))[:160]}"
            )
        return _json_out(data, 4000)
    except Exception as e:
        return _err(e)


@mcp.tool()
def invest_operations(
    broker_account_id: str, operation_type: str = "", limit: int = 50
) -> str:
    """Брокерские операции, новые сверху. limit применяется и к запросу, и к
    выводу (0 = всё, что вернул банк).

    operation_type — фильтр по типу; пусто = все. Полного списка банк не публикует.
    Наблюдались: buy, sell, payIn, payOut, tax, taxBack (живой ответ) и outMulti
    (захват приложения). Список не полон — сначала вызови без фильтра и посмотри,
    какие типы реально пришли в ответе, потом фильтруй по ним."""
    try:
        s = _require()
        s.ensure_client_session()
        ops, has_next = s.invest_operations(
            broker_account_id, operation_type=operation_type, limit=limit
        )
        if not ops:
            return "нет операций"

        def render(o):
            # `payment`, not `amount`: the field never existed under that name, so
            # every row printed «?» for the one number that matters.
            return (
                f"- [{_msk_iso(o.get('date', ''))}] "
                f"{_money(o.get('payment') or o.get('paymentRub'))} "
                f"| {o.get('type', '')} | {_cut(o.get('description', ''), 40)} "
                f"| {o.get('status', '')}"
            )

        # limit was passed to the API AND then ignored here by a hardcoded [:50],
        # so invest_operations(limit=200) silently showed 50. When has_next is
        # True the bank confirms there IS more — len(ops) is then just how many
        # were fetched, not a real total, so it must NOT go through _rows_out's
        # "{total} всего" framing: claiming len(ops) as the complete count in the
        # same breath as "у банка есть ещё" is self-contradictory. When has_next
        # is False, len(ops) genuinely is everything, and _rows_out's usual
        # honest-truncation framing (plus its limit-slicing) applies normally.
        if has_next:
            shown = ops[:limit] if limit > 0 else ops
            head = (
                f"Брокерские операции: показано {len(shown)}, у банка есть "
                f"ещё — увеличь limit (сейчас {limit})"
            )
            return "\n".join([head] + [render(o) for o in shown])
        return _rows_out(
            ops,
            render,
            limit=limit,
            total=len(ops),
            order_note="новые сверху",
            header="Брокерские операции",
        )
    except Exception as e:
        return _err(e)


@mcp.tool()
def invest_securities(broker_account_id: str = "") -> str:
    """Бумаги в портфеле: тикер, количество, текущая цена, доля и доходность.
    broker_account_id — из invest_accounts(); пусто = все портфели.

    Учти: у брокерского счёта может быть НЕСКОЛЬКО портфелей (рублёвый, валютный),
    и brokerAccountId портфеля не совпадает с id счёта из invest_accounts() —
    поэтому пустой ответ на конкретный id ещё не значит «бумаг нет». Вызови без
    аргумента и посмотри, какие портфели есть."""
    try:
        s = _require()
        s.ensure_client_session()
        folios = s.invest_securities(broker_account_id)
        if not folios:
            return "Портфелей не найдено" + (
                f" для счёта {broker_account_id}. Вызови invest_securities() "
                f"без аргумента — id портфеля и id счёта различаются."
                if broker_account_id
                else "."
            )
        lines = []
        for p in folios:
            lines.append(
                f"[{p.get('name') or '?'} | brokerAccountId={p.get('brokerAccountId')}]"
            )
            for pos in p["positions"]:
                prices = pos.get("prices") or {}
                cur = prices.get("currentPrice") or {}
                y = (pos.get("yields") or {}).get("yield") or {}
                lines.append(
                    f"- {_cut(str(pos.get('ticker', '?')), 14):14} | "
                    f"{_cut(str(pos.get('securityType') or ''), 6):6} "
                    f"| {pos.get('currentBalance', '?')} шт "
                    f"| {_money(cur.get('value'), cur.get('currency', ''))} "
                    f"| {pos.get('portfolioPercent', '?')}% "
                    f"| доход {_money((y.get('absolute') or {}).get('value'), 'RUB')}"
                )
            if not p["positions"]:
                lines.append("  (пусто)")
        return "\n".join(lines)
    except Exception as e:
        return _err(e)


_ANON_SESSION_CODES = (
    "INTERNAL_ERROR",
    "AccessDenied",
    "SESSION_IS_ABSENT",
    "INSUFFICIENT_PRIVILEGES",
    "REQUEST_RATE_LIMIT_EXCEEDED",
    "OPERATION_REJECTED",
)


_ANON_HINT = (
    "\nПричина: этот эндпоинт проверяет уровень мобильной сессии, а не только "
    "токен, а окно CLIENT живёт ~11 минут. Тул уже пробовал перевыпустить сессию "
    "сам. Проверь keepalive() — accessLevel должен быть CLIENT; если там "
    "ANONYMOUS, выполни tbank-mcp-login в своём терминале и повтори.\n"
    "«Слишком много попыток» и «превышено количество обращений» в этом семействе "
    "НЕ значат перебор запросов: банк так отвечает анонимной сессии. Ждать "
    "бесполезно, помогает только перевыпуск."
)


def _err_session(e) -> str:
    """_err(), plus the ANONYMOUS-session explanation when that is the cause."""
    msg = _err(e)
    if any(c in msg for c in _ANON_SESSION_CODES):
        return msg + _ANON_HINT
    return msg


def _money(m, currency: str = "") -> str:
    """Render an amount readably: '1 000.00 RUB'.

    Accepts the bank's {'value': …, 'currency': {'name': …}} shape AND a bare number
    with the currency passed separately. It used to fall back to str(m) for anything
    that was not a dict, so every caller holding a plain float printed «1000.0» — no
    thousands separator, no currency, and easy to misread by a factor of ten."""
    if isinstance(m, dict):
        cur = m.get("currency") or {}
        currency = (
            cur.get("name", "") if isinstance(cur, dict) else str(cur)
        ) or currency
        m = m.get("value")
    if m is None or m == "":
        return "—"
    try:
        return f"{float(m):,.2f} {currency}".replace(",", " ").strip()
    except (TypeError, ValueError):
        return f"{m} {currency}".strip()


@mcp.tool()
def list_cards() -> str:
    """Все карты по всем счетам: id, ucid, баланс, тип.
    id — для card_operations, ucid — для card_limits.
    Карты, привязанные из ДРУГИХ банков, помечены «внешняя»: у них нет ucid, и
    card_limits по ним не работают."""
    try:
        s = _require()
        s.ensure_fresh()
        cards = s.cards()
        if not cards:
            return "Карт нет."

        def row(c):
            external = c.get("accountType") == "ExternalAccount" or not c.get("ucid")
            kind = (
                "внешняя"
                if external
                else "виртуальная"
                if c.get("isVirtual")
                else "пластик"
            )
            bal = _money(c.get("availableBalance"), c.get("currency") or "")
            # Full name, not cut — same reason as grocery names: a product/plan
            # name (e.g. "Black Edition для путешествий") can carry meaning
            # past 26 chars, and nothing else in the row is cut.
            return (
                f"- id={c.get('id', '?')} ucid={c.get('ucid') or '—'} "
                f"| счёт {c.get('account', '?')} | {kind} | {bal} "
                f"| {c.get('name') or c.get('accountName') or ''}"
            )

        return "\n".join(row(c) for c in cards)
    except Exception as e:
        return _err(e)


@mcp.tool()
def card_limits(ucid: str) -> str:
    """Лимиты по карте (на покупки, на снятие) и сколько уже израсходовано.
    ucid — из list_cards()."""
    try:
        s = _require()
        s.ensure_fresh()
        limits = s.card_limits(ucid)
        if not limits:
            return f"[ucid {ucid}] лимитов не возвращено."
        out = []
        for l in limits:
            cap, used = l.get("moneyAmount"), l.get("utilizedMoneyAmount")
            line = f"- {l.get('name') or l.get('id', '?')} ({l.get('interval', '')}): "
            line += f"израсходовано {_money(used)}"
            line += f" из {_money(cap)}" if cap else "  (лимит не задан)"
            out.append(line)
        return "\n".join(out)
    except Exception as e:
        return _err(e)


@mcp.tool()
def card_operations(
    card_id: str, days: int = 30, limit: int = 50, desc_len: int = 40
) -> str:
    """Операции по КОНКРЕТНОЙ карте. card_id — поле id из list_cards().
    У исходящих переводов после описания указан «Банк: …», если он известен.
    Серверного фильтра по карте нет (API умеет только excludeCardIds), поэтому
    берутся операции за период и фильтруются по полю card.
    limit=0 — показать все за период.
    desc_len — ширина колонки описания (0 = описание целиком, обрезка помечена «…»)."""
    try:
        s = _require()
        s.ensure_fresh()
        start, end = ms_for_period(days)
        ops = [
            o
            for o in s.list_operations(None, start, end)
            if str(o.get("card", "")) == str(card_id)
        ]
        if not ops:
            return f"[card {card_id}] операций за {days} дн. нет."

        def when(o):
            t = o.get("operationTime") or o.get("debitingTime") or {}
            ms = t.get("milliseconds") if isinstance(t, dict) else t
            return _msk(ms) if ms else "?"

        spent = sum(
            float((o.get("amount") or {}).get("value") or 0)
            for o in ops
            if o.get("type") == "Debit"
        )
        # The «списано» figure is over ALL operations, not over the rows printed —
        # said here because the header below also states how many are shown. The
        # digit grouping is applied to the NUMBER, not to the sentence: replacing
        # every comma in the whole string also ate the one after «дн.».
        head = (
            f"[card {card_id}] за {days} дн., "
            f"списано {f'{spent:,.0f}'.replace(',', ' ')} ₽ (по всем операциям)"
        )

        def render(o):
            return (
                f"- [{when(o)}] {'-' if o.get('type') == 'Debit' else '+'}"
                f"{(o.get('amount') or {}).get('value', '?')} "
                f"| {_operation_description(o, desc_len)}"
            )

        return _rows_out(
            ops,
            render,
            limit=limit,
            total=len(ops),
            header=head,
            order_note="новые сверху",
        )
    except Exception as e:
        return _err(e)


@mcp.tool()
def account_requisites(account_id: str, currencies: str = "RUB") -> str:
    """Реквизиты счёта для перевода извне: получатель, счёт, БИК, корсчёт, ИНН/КПП.
    account_id — из list_accounts(). currencies — через запятую (RUB,USD,EUR)."""
    try:
        s = _require()
        s.ensure_fresh()
        curs = tuple(c.strip().upper() for c in currencies.split(",") if c.strip())
        groups = s.account_requisites(account_id, curs or ("RUB",))
        out = []
        for g in groups:
            for r in g.get("requisites") or []:
                out.append(
                    f"[{r.get('currency', '?')}] {r.get('cardLine1', '')}\n"
                    f"  Получатель: {r.get('recipient', '?')}\n"
                    f"  Счёт: {r.get('recipientExternalAccount', '?')}\n"
                    f"  Банк: {r.get('beneficiaryBank', '?')}  БИК {r.get('bankBik', '?')}\n"
                    f"  Корсчёт: {r.get('correspondentAccountNumber', '?')}\n"
                    f"  ИНН {r.get('inn', '?')}  КПП {r.get('kpp', '?')}\n"
                    f"  Назначение: {r.get('beneficiaryInfo', '')}"
                )
        return "\n".join(out) or f"[account {account_id}] реквизитов нет."
    except Exception as e:
        return _err(e)


_DOC_TITLES = {
    "RusNationalID": "Паспорт РФ",
    "RusInternationalID": "Загранпаспорт",
    "RusDriversLic": "Водительское удостоверение",
    "RusSNILS": "СНИЛС",
    "RusINN": "ИНН",
    "RusOSAGO": "ОСАГО",
    "RusKASKO": "КАСКО",
    "RusPTS": "ПТС",
    "RusVehicleRegID": "СТС",
    "TravelInsurance": "Страховка путешественника",
    "RusBirthCert": "Свидетельство о рождении",
    "RusMilitaryCard": "Военный билет",
    "RusMedIns": "Полис ОМС",
}


def _doc_flat(node, prefix=""):
    """prefill wraps every leaf as {"value":…,"isEntered":bool}. Flatten to dotted
    paths, keeping only leaves the bank actually holds a value for.

    Lists ARE data here, not structure to skip: a licence's categories and an
    OSAGO's drivers arrive as {"isEntered": true, "value": [...]}, and the old
    dict-only recursion dropped exactly those — entered fields, gone without a
    trace. Scalars join into one readable value; dict elements recurse with an
    index in the path."""
    out = {}
    if isinstance(node, dict):
        if "isEntered" in node:
            v = node.get("value")
            if isinstance(v, dict):
                out.update(_doc_flat(v, prefix))
            elif isinstance(v, list):
                if node.get("isEntered"):
                    out.update(_doc_flat(v, prefix))
            elif node.get("isEntered"):
                out[prefix] = v
            return out
        for k, v in node.items():
            out.update(_doc_flat(v, f"{prefix}.{k}" if prefix else k))
    elif isinstance(node, list):
        scalars = [x for x in node if not isinstance(x, (dict, list))]
        if scalars and len(scalars) == len(node):
            out[prefix] = ", ".join(str(x) for x in scalars)
        else:
            for i, item in enumerate(node):
                out.update(_doc_flat(item, f"{prefix}[{i}]"))
    return out


@mcp.tool()
def documents(kind: str = "", include_others: bool = False) -> str:
    """Документы клиента: паспорт, загранпаспорт, ВУ, СНИЛС, ИНН, ОСАГО/КАСКО, ПТС/СТС.
    kind — фильтр по названию или коду (напр. "паспорт", "RusDriversLic"); пусто = все.
    В хранилище лежат и документы РОДСТВЕННИКОВ, которые клиент когда-то вводил —
    они отсеиваются по дате рождения; include_others=True покажет и их."""
    try:
        s = _require()
        s.ensure_client_session()
        docs = s.identity_documents()
        brief_failed = False
        try:
            own_bd = ((s.identity_brief().get("birthDate") or {}) or {}).get("value")
        except Exception:
            # The owner's birthDate is what separates their documents from a
            # relative's. If that lookup FAILS, own_bd is None and the filter below
            # (`own_bd is None or …`) passes EVERYTHING — silently showing a
            # relative's passport. Remember the failure so the answer can say the
            # filter could not run, instead of leaking it as if it were the client's.
            own_bd = None
            brief_failed = True
        want = kind.lower().strip()

        def _norm_doc_num(v):
            return re.sub(r"\s+", "", str(v)) if v else v

        out = []
        for code, entries in sorted(docs.items()):
            title = _DOC_TITLES.get(code, code)
            if want and want not in title.lower() and want not in code.lower():
                continue
            seen = {}
            for e in entries:
                f = _doc_flat(e.get("value") or {})
                bd = f.get("person.birthDate")
                mine = own_bd is None or bd is None or bd == own_bd
                if not mine and not include_others:
                    continue
                # the same document repeats across sources; MERGE the copies. The
                # old «richest copy wins» compared field counts, so a field present
                # only in the smaller copy was silently lost with it.
                # ИНН has no serial/number/serialAndNumber — its identifier lives in
                # `inn` — and formatting of the same real number can differ between
                # sources ("1234 567890" vs "1234567890"), so both are normalized
                # (whitespace stripped) before use. Once a document has a strong
                # numeric identifier (serial+number, serialAndNumber, or inn), that
                # alone is the key: a copy missing person.lastName/birthDate (as one
                # of the two ИНН copies did) must still merge with the copy that has
                # them, not read as a second document.
                ident = (
                    _norm_doc_num(f.get("serial")) if f.get("serial") else None,
                    _norm_doc_num(
                        f.get("number") or f.get("serialAndNumber") or f.get("inn")
                    ),
                )
                has_strong_ident = bool(ident[0] or ident[1])
                key = (
                    ident
                    if has_strong_ident
                    else (None, None, f.get("person.lastName"), bd)
                )
                cur = seen.setdefault(key, {"_mine": mine})
                for k, v in f.items():
                    cur.setdefault(k, v)
            for f in seen.values():
                who = "" if f.get("_mine") else "  ⚠ не ваш документ"
                num = " ".join(
                    str(f[k])
                    for k in ("serial", "number", "serialAndNumber", "inn")
                    if f.get(k)
                )
                head = f"{title}: {num or '—'}{who}"
                # `name` usually duplicates the catalogue title, but for a code
                # _DOC_TITLES does not know, the raw code IS the title — then the
                # dropped name was the only human-readable label.
                hide = {"serial", "number", "serialAndNumber", "inn", "_mine"}
                if str(f.get("name", "")) == title:
                    hide.add("name")
                rest = [f"    {k} = {v}" for k, v in sorted(f.items()) if k not in hide]
                out.append("\n".join([head] + rest))
        body = "\n".join(out) or f"Документов не найдено (kind={kind!r})."
        if brief_failed and not include_others:
            body = (
                "⚠️ Не удалось определить владельца (запрос даты рождения не "
                "прошёл) — документы родственников НЕ отфильтрованы, среди "
                "показанных могут быть чужие.\n" + body
            )
        return body
    except Exception as e:
        return _err_session(e)


@mcp.tool()
def bank_documents() -> str:
    """Справки, заказанные в банке (о движении средств, о доходах и т.п.)."""
    try:
        s = _require()
        s.ensure_fresh()
        docs = s.bank_documents()
        if not docs:
            return "Справок нет."
        return "\n".join(
            f"- {d.get('title', '?')} | {d.get('subtitleTop', '')} | {d.get('subtitleBottom', '')} "
            f"| {_msk(d.get('creationDate') or 0, '%d.%m.%Y')} "
            # v2 records put the uuid in tecmId; v1 records keep it in tecmUuid
            # and use tecmId for a (negative) internal int — prefer the uuid.
            f"| id={d.get('tecmUuid') or d.get('tecmId', '?')}"
            for d in docs
        )
    except Exception as e:
        return _err(e)


@mcp.tool()
def insurance_policies() -> str:
    """Действующие страховые полисы (ОСАГО/КАСКО/путешествия) с суммами и сроками."""
    try:
        s = _require()
        s.ensure_fresh()
        data = s.insurance_policies()
        pol = data.get("Payload") if isinstance(data, dict) else data
        if isinstance(pol, dict):
            # A PRESENT-but-empty Policies list means «нет полисов» and must stay
            # empty. `or [pol]` fell through on it and printed the ENVELOPE as one
            # fabricated policy — «- ? №? | | — | премия ?».
            if "Policies" in pol or "policies" in pol:
                pol = pol.get("Policies", pol.get("policies")) or []
            else:
                pol = [pol]
        if not pol:
            return "Действующих полисов нет."
        out = []
        for p in pol:
            if not isinstance(p, dict):
                continue
            out.append(
                f"- {p.get('Type', p.get('type', '?'))} №{p.get('PolicyNumber', p.get('policyNumber', '?'))} "
                f"| {p.get('Status', p.get('status', ''))} "
                f"| {str(p.get('FromDate', p.get('fromDate', '')))[:10]} — "
                f"{str(p.get('ToDate', p.get('toDate', '')))[:10]} "
                f"| премия {p.get('Bounty', p.get('bounty', '?'))}"
            )
        # _json_out, not dumps()[:2000]: the fallback fires exactly when the shape
        # is unknown, and a bare cut of an unknown shape is invisible data loss.
        return "\n".join(out) or _json_out(data, 2000)
    except Exception as e:
        return _err(e)


def main():
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
