"""Exercise the MCP and HTTP boundaries without connecting to a bank."""

import asyncio
import fcntl
import io
import json
import multiprocessing
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
TMP = tempfile.TemporaryDirectory(prefix="tbank-readonly-test-")
os.environ["TBANK_SESSION"] = str(Path(TMP.name) / "session.json")
os.environ["TBANK_CA_BUNDLE"] = str(Path(TMP.name) / "bundle.pem")

import requests
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from tbank_mcp import client, server
from tbank_mcp.endpoints import BUILTIN_ENDPOINTS
from tbank_mcp.readonly import ReadOnlySession, ReadOnlyViolation, validate_request


EXPECTED_TOOLS = {
    "session_status",
    "keepalive",
    "push_unread_count",
    "list_accounts",
    "list_operations",
    "spending_categories",
    "operations_histogram",
    "get_data",
    "invest_accounts",
    "invest_portfolio",
    "invest_operations",
    "invest_securities",
    "list_cards",
    "card_limits",
    "card_operations",
    "account_requisites",
    "documents",
    "bank_documents",
    "insurance_policies",
}
REMOVED_TOOLS = {
    "login",
    "confirm_otp",
    "confirm_password",
    "confirm_pin",
    "refresh_session",
    "transfer",
    "transfer_requisites",
    "pay_bill",
    "confirm_payment",
    "grocery_checkout",
    "grocery_add_to_cart",
    "grocery_set_cart",
    "grocery_order_cancel",
    "messenger_send",
    "train_book",
    "train_pay",
    "train_refund",
    "flight_book",
    "cinema_book",
    "ticket_pay",
    "ticket_cancel",
    "card_requisites",
    "payment_receipt",
    "travel_ticket_file",
}
BLOCKED_ROUTES = [
    ("POST", "https://api.t-bank-app.ru/v1/pay"),
    ("POST", "https://api.t-bank-app.ru/v1/group_pay"),
    ("POST", "https://api.t-bank-app.ru/v1/confirm"),
    ("POST", "https://api.t-bank-app.ru/pg-api/v1/payment-gate/payments"),
    ("GET", "https://api.t-bank-app.ru/v1/sign_out"),
    ("GET", "https://api.t-bank-app.ru/v1/card_credentials"),
    ("POST", "https://lifestyle.t-bank-app.ru/api/grocery/cart/set"),
    ("POST", "https://lifestyle.t-bank-app.ru/api/order/create/movie"),
    ("POST", "https://lifestyle.t-bank-app.ru/api/order/cancel"),
    ("POST", "https://www.tbank.ru/api/prefill/proxy/travel_pay"),
    ("POST", "https://trains.t-bank-app.ru/api/orders/create"),
    ("POST", "https://trains.t-bank-app.ru/api/orders/pay"),
    ("POST", "https://trains.t-bank-app.ru/api/orders/refund"),
    ("POST", "https://tm.t-bank-app.ru/app/bank/messenger/conversations/1/messages"),
    ("PUT", "https://tm.t-bank-app.ru/app/bank/messenger/conversations/unread"),
]


def response(request, payload=None, status=200, headers=None):
    result = requests.Response()
    result.status_code = status
    result.request = request
    result.url = request.url
    result.headers.update(headers or {})
    result._content = json.dumps(
        {"resultCode": "OK", "payload": payload or {}}
    ).encode()
    result.raw = io.BytesIO(result._content)
    return result


class BankAdapter(requests.adapters.BaseAdapter):
    def __init__(self):
        self.calls = []

    def send(self, request, **kwargs):
        validate_request(request.method, request.url)
        self.calls.append(request)
        path = urlsplit(request.url).path
        data = {
            "/v1/accounts_light": [
                {
                    "id": "account1",
                    "name": "Debit",
                    "accountType": "Current",
                    "moneyAmount": {"value": 100, "currency": {"name": "RUB"}},
                    "cards": [{"id": "card1", "ucid": "ucid1", "name": "Card"}],
                }
            ],
            "/v1/operations": [
                {
                    "type": "Debit",
                    "card": "card1",
                    "account": "account1",
                    "description": "Lunch",
                    "operationTime": {"milliseconds": 1700000000000},
                    "amount": {"value": 10, "currency": {"name": "RUB"}},
                }
            ],
            "/api/common/v1/session_status": {"accessLevel": "CLIENT"},
            "/v1/ping": {"accessLevel": "CLIENT"},
            "/api/prefill/profile/contact": {"contacts": [{"id": "contact1"}]},
            "/api/prefill/profile/contact/contact1/document/all": {"documents": {}},
            "/api/prefill/profile/contact/contact1/userinfo/brief": {
                "brief": {"birthDate": {"value": "2000-01-01"}}
            },
            "/v1/limits": [],
            "/v3/cx-evolution-api/documents/get-document-list": [],
            "/investbox/api/account/all": {
                "accounts": [{"brokerAccountId": "broker1", "name": "Broker"}]
            },
            "/ca-operations/api/v1/user/operations": {"items": [], "hasNext": False},
            "/invest-portfolio/portfolios/purchased-securities": {"portfolios": []},
        }.get(path, {})
        out = response(request)
        out._content = json.dumps({"resultCode": "OK", "payload": data}).encode()
        return out

    def close(self):
        pass


def fake_session():
    session = server._blank_session()
    session.mobile_sessionid = "synthetic-session"
    session.access_token = "synthetic-token"
    session._minted_at = time.time()
    adapter = BankAdapter()
    session._http.mount("https://", adapter)
    return session, adapter


class ReadOnlyTests(unittest.TestCase):
    def setUp(self):
        self.network = patch.object(
            requests.adapters.HTTPAdapter,
            "send",
            side_effect=AssertionError("Real network is forbidden in tests"),
        )
        self.network.start()
        self.addCleanup(self.network.stop)

    def test_exact_mcp_surface_and_annotations(self):
        tools = asyncio.run(server.mcp.list_tools())
        self.assertEqual({tool.name for tool in tools}, EXPECTED_TOOLS)
        for tool in tools:
            self.assertTrue(tool.annotations.readOnlyHint)
            self.assertFalse(tool.annotations.destructiveHint)
        self.assertFalse(asyncio.run(server.mcp.list_resources()))
        self.assertFalse(asyncio.run(server.mcp.list_prompts()))

    def test_unreviewed_tool_cannot_register(self):
        def unexpected():
            pass

        with self.assertRaises(RuntimeError):
            server.mcp.tool()(unexpected)

    def test_payment_implementations_are_absent(self):
        for name in REMOVED_TOOLS:
            self.assertFalse(hasattr(server, name), name)
        for name in {
            "pay",
            "_sign",
            "_call_signed",
            "transfer",
            "transfer_legal",
            "pay_bill",
            "confirm_payment",
            "tpay_pay",
            "flight_pay",
            "train_order_pay",
            "train_order_create",
            "train_refund",
            "messenger_send",
            "messenger_mark_read",
            "_messenger_write",
            "grocery_add_to_cart",
            "grocery_set_cart",
            "grocery_checkout",
        }:
            self.assertFalse(hasattr(client.MobileSession, name), name)

    def test_blocked_routes_never_reach_transport(self):
        session = ReadOnlySession()
        adapter = BankAdapter()
        session.mount("https://", adapter)
        for method, url in BLOCKED_ROUTES:
            with self.subTest(url=url), self.assertRaises(ReadOnlyViolation):
                session.request(method, url, json={})
        self.assertEqual(adapter.calls, [])

    def test_url_and_method_smuggling_is_blocked(self):
        urls = [
            "http://api.t-bank-app.ru/v1/accounts_light",
            "https://api.t-bank-app.ru.evil.test/v1/accounts_light",
            "https://evil.test/v1/accounts_light",
            "https://api.t-bank-app.ru:444/v1/accounts_light",
            "https://user@api.t-bank-app.ru/v1/accounts_light",
            "https://api.t-bank-app.ru/v1/accounts_light#fragment",
            "https://api.t-bank-app.ru/v1/accounts_light/../pay",
            "https://api.t-bank-app.ru/v1/%70ay",
            "https://api.t-bank-app.ru/api/prefill/profile/contact/../../v1/pay",
            "https://api.t-bank-app.ru/api/prefill/profile/contact/%2e%2e/document/all",
        ]
        session = ReadOnlySession()
        for url in urls:
            with self.subTest(url=url), self.assertRaises(ReadOnlyViolation):
                session.get(url)
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.subTest(method=method), self.assertRaises(ReadOnlyViolation):
                session.request(method, "https://api.t-bank-app.ru/v1/accounts_light")

    def test_prepared_request_cannot_bypass_policy(self):
        req = requests.Request("POST", BLOCKED_ROUTES[0][1]).prepare()
        with self.assertRaises(ReadOnlyViolation):
            ReadOnlySession().send(req)

    def test_redirect_is_not_followed(self):
        session = ReadOnlySession()
        adapter = BankAdapter()
        session.mount("https://", adapter)
        for status in (301, 302, 303, 307, 308):
            with patch.object(
                adapter,
                "send",
                side_effect=lambda req, status=status, **kw: response(
                    req, status=status, headers={"Location": BLOCKED_ROUTES[0][1]}
                ),
            ) as send:
                with self.assertRaises(ReadOnlyViolation):
                    session.get(
                        "https://api.t-bank-app.ru/v1/accounts_light",
                        allow_redirects=True,
                    )
                self.assertEqual(send.call_count, 1)

    def test_only_reviewed_post_reads_remain(self):
        self.assertEqual(
            {k for k, v in BUILTIN_ENDPOINTS.items() if v.get("method") == "POST"},
            {"ping", "contact_list", "promocodes"},
        )
        self.assertTrue(
            all(
                v.get("method", "GET") in {"GET", "POST"}
                for v in BUILTIN_ENDPOINTS.values()
            )
        )

    def test_all_approved_endpoints_dispatch(self):
        s, adapter = fake_session()
        for key in BUILTIN_ENDPOINTS:
            kwargs = {}
            if key == "prefill_documents":
                kwargs["path_override"] = (
                    "/api/prefill/profile/contact/contact1/document/all"
                )
            elif key == "prefill_userinfo_brief":
                kwargs["path_override"] = (
                    "/api/prefill/profile/contact/contact1/userinfo/brief"
                )
            with self.subTest(key=key):
                s._call_read(key, **kwargs)
        self.assertEqual(len(adapter.calls), len(BUILTIN_ENDPOINTS))

    def test_template_and_path_bypasses_are_blocked(self):
        s, adapter = fake_session()
        s.read_templates = {
            "evil": {
                "method": "POST",
                "host": "https://api.t-bank-app.ru",
                "path": "/v1/pay",
            }
        }
        for key in ("evil", "v1_pay", "grocery_cart_set", "order_cancel", "unknown"):
            with self.subTest(key=key), self.assertRaises(client.TbankApiError):
                s._call_read(key)
        for key, path in [
            ("accounts_light", "/v1/pay"),
            ("prefill_documents", "/v1/pay"),
            ("prefill_documents", "/api/prefill/profile/contact/../../v1/pay"),
            ("prefill_documents", "/api/prefill/profile/contact/a/document/all?x=1"),
        ]:
            with self.subTest(path=path), self.assertRaises(ReadOnlyViolation):
                s._call_read(key, path_override=path)
        self.assertEqual(adapter.calls, [])

    def test_unknown_data_section_never_sends(self):
        s, adapter = fake_session()
        for section in (
            "v1_pay",
            "grocery_cart_set",
            "order_cancel",
            "../pay",
            "train_order_pay",
        ):
            with self.assertRaises(client.TbankApiError):
                s.get_data(section)
        self.assertEqual(adapter.calls, [])

    def test_all_data_sections_use_approved_routes(self):
        s, adapter = fake_session()
        for section in client.DATA_SECTIONS:
            with self.subTest(section=section):
                s.get_data(section, arg="synthetic-id")
        self.assertGreaterEqual(len(adapter.calls), len(client.DATA_SECTIONS))

    def test_all_tools_execute_with_fake_bank(self):
        s, adapter = fake_session()
        arguments = {
            "list_operations": {"account_id": "account1"},
            "spending_categories": {"account_id": "account1"},
            "card_limits": {"ucid": "ucid1"},
            "card_operations": {"card_id": "card1"},
            "account_requisites": {"account_id": "account1"},
            "get_data": {"section": "loans"},
            "invest_portfolio": {"broker_account_id": "broker1"},
            "invest_operations": {"broker_account_id": "broker1"},
        }
        with patch.object(server, "_require", return_value=s):
            for name in EXPECTED_TOOLS:
                with self.subTest(tool=name):
                    result = getattr(server, name)(**arguments.get(name, {}))
                    self.assertIsInstance(result, str)
                    self.assertNotRegex(
                        result,
                        r"API error|NameError|AttributeError|TypeError|READ_ONLY",
                    )
        self.assertTrue(adapter.calls)

    def test_authentication_routes_are_explicit(self):
        for method, path in [
            ("GET", "/auth/authorize"),
            ("POST", "/auth/step"),
            ("POST", "/auth/token/mobile"),
        ]:
            validate_request(method, "https://id.t-bank-app.ru" + path)
        with self.assertRaises(ReadOnlyViolation):
            validate_request("POST", "https://id.t-bank-app.ru/auth/unknown")

    def test_session_cannot_redirect_token_refresh(self):
        s, adapter = fake_session()
        s.token_url = "https://evil.test/token"
        with self.assertRaises(ReadOnlyViolation):
            s.refresh()
        self.assertEqual(adapter.calls, [])

    def test_session_save_permissions_and_legacy_templates(self):
        s, _ = fake_session()
        path = Path(TMP.name) / "saved-session.json"
        with patch.object(server, "_SESSION_FILE", str(path)):
            self.assertTrue(server._save_session(s))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            data = json.loads(path.read_text())
            self.assertNotIn("_http", data)
            data["read_templates"] = {"evil": {"path": "/v1/pay"}}
            path.write_text(json.dumps(data))
            loaded = server._load_session()
            self.assertIsInstance(loaded._http, ReadOnlySession)
            self.assertFalse(hasattr(loaded, "read_templates"))
            with self.assertRaises(client.TbankApiError):
                loaded._call_read("evil")

    def test_mcp_lock_serializes_processes(self):
        ctx = multiprocessing.get_context("fork")
        ready, done = ctx.Event(), ctx.Event()

        def call_tool():
            ready.set()
            server.get_data("help")
            done.set()

        with open(server._SESSION_FILE + ".lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            process = ctx.Process(target=call_tool)
            process.start()
            try:
                self.assertTrue(ready.wait(5))
                self.assertFalse(done.wait(0.1))
                fcntl.flock(lock, fcntl.LOCK_UN)
                self.assertTrue(done.wait(5))
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
                process.join(5)
                if process.is_alive():
                    process.kill()
                    process.join()
            self.assertEqual(process.exitcode, 0)

    def test_real_stdio_lists_only_reads_and_rejects_writes(self):
        async def exercise():
            params = StdioServerParameters(
                command=str(ROOT / ".venv/bin/tbank-mcp"), env=dict(os.environ)
            )
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    self.assertEqual(
                        {tool.name for tool in tools.tools}, EXPECTED_TOOLS
                    )
                    for name in REMOVED_TOOLS:
                        result = await session.call_tool(name, {})
                        self.assertTrue(result.isError, name)
                    help_result = await session.call_tool(
                        "get_data", {"section": "help"}
                    )
                    self.assertFalse(help_result.isError)
                    self.assertIn("statements", help_result.content[0].text)
                    result = await session.call_tool("list_accounts", {})
                    self.assertIn("NO_SESSION", result.content[0].text)

        asyncio.run(asyncio.wait_for(exercise(), timeout=20))


if __name__ == "__main__":
    unittest.main()
