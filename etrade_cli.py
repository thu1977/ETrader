
import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import uuid
import urllib.parse
from datetime import datetime
from typing import Dict, Tuple, Optional, Any, List

import requests


# -----------------------------------------------------------------------------
# OAuth helper functions
#
# The following functions implement the minimum needed to sign an OAuth
# 1.0a request without relying on external libraries.  They follow the
# rules laid out in the official OAuth specification and E*TRADE's
# documentation【233839690333749†L176-L218】.


def _percent_encode(value: str) -> str:
    """Percent‑encode a string per OAuth rules."""
    return urllib.parse.quote(value, safe="~-._")


def _generate_signature(
    method: str,
    url: str,
    params: Dict[str, str],
    consumer_secret: str,
    token_secret: Optional[str] = None,
) -> str:
    """Generate an HMAC‑SHA1 signature for the given request.

    Args:
        method: HTTP method (e.g., 'GET' or 'POST').
        url: The request URL (without query string).
        params: All OAuth and query parameters (not percent‑encoded).
        consumer_secret: Your E*TRADE consumer secret.
        token_secret: The token secret (if any) for the request.

    Returns:
        Base64‑encoded signature string.
    """
    # Normalize and percent‑encode parameters
    encoded_params = [
        (_percent_encode(k), _percent_encode(v)) for k, v in params.items()
    ]
    # Sort by key then value
    encoded_params.sort()
    normalized = "&".join(f"{k}={v}" for k, v in encoded_params)

    base_string = "&".join(
        [
            method.upper(),
            _percent_encode(url),
            _percent_encode(normalized),
        ]
    )

    key = f"{_percent_encode(consumer_secret)}&{_percent_encode(token_secret or '')}"
    hashed = hmac.new(key.encode(), base_string.encode(), hashlib.sha1)
    signature = base64.b64encode(hashed.digest()).decode()
    return signature


def _build_oauth_header(params: Dict[str, str]) -> str:
    """Construct the OAuth Authorization header string from parameters."""
    header_params = ",".join(
        [f"{_percent_encode(k)}=\"{_percent_encode(v)}\"" for k, v in params.items()]
    )
    return f"OAuth {header_params}"


def _oauth_request(
    method: str,
    url: str,
    consumer_key: str,
    consumer_secret: str,
    token: Optional[str] = None,
    token_secret: Optional[str] = None,
    extra_params: Optional[Dict[str, str]] = None,
    callback: Optional[str] = None,
    verifier: Optional[str] = None,
    accept: Optional[str] = None,
) -> requests.Response:
    """Send an OAuth 1.0a signed HTTP request.

    This helper builds the OAuth parameters, computes the signature and
    executes the request.  It only supports sending parameters in the
    Authorization header, as recommended by E*TRADE【233839690333749†L176-L218】.

    Args:
        method: HTTP method ('GET' or 'POST').
        url: Full request URL without query parameters.
        consumer_key: Consumer key issued by E*TRADE.
        consumer_secret: Consumer secret.
        token: OAuth token (request or access token).
        token_secret: Corresponding token secret.
        extra_params: Additional query parameters to include in the request.
        callback: Callback URL (for request token requests; 'oob' for out‑of‑band).
        verifier: OAuth verifier returned by E*TRADE after user authorization.
        accept: Optional value for the Accept header.

    Returns:
        Response object from the ``requests`` library.
    """
    # Timestamp and nonce must be generated for each request
    timestamp = str(int(time.time()))
    nonce = uuid.uuid4().hex
    oauth_params: Dict[str, str] = {
        "oauth_consumer_key": consumer_key,
        "oauth_nonce": nonce,
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": timestamp,
        "oauth_version": "1.0",
    }
    if token:
        oauth_params["oauth_token"] = token
    if callback is not None:
        oauth_params["oauth_callback"] = callback
    if verifier is not None:
        oauth_params["oauth_verifier"] = verifier

    # Collect all parameters for signature (OAuth + query)
    signature_params = dict(oauth_params)
    if extra_params:
        signature_params.update(extra_params)

    signature = _generate_signature(
        method, url, signature_params, consumer_secret, token_secret
    )
    oauth_params["oauth_signature"] = signature

    headers = {"Authorization": _build_oauth_header(oauth_params)}
    if accept:
        headers["Accept"] = accept

    # Build final request URL with extra query parameters
    if extra_params:
        query_string = urllib.parse.urlencode(extra_params)
        full_url = f"{url}?{query_string}"
    else:
        full_url = url

    if method.upper() == "GET":
        response = requests.get(full_url, headers=headers)
    else:
        response = requests.post(full_url, headers=headers)
    return response


# -----------------------------------------------------------------------------
# Token storage utilities

TOKEN_FILE = os.path.join(os.path.expanduser("~"), ".etrade_tokens.json")


def load_tokens() -> Optional[Dict[str, str]]:
    """Load saved access tokens from disk if available."""
    if os.path.exists(TOKEN_FILE):
        try:
            with open(TOKEN_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
    return None


def save_tokens(token_data: Dict[str, str]) -> None:
    """Persist access tokens to disk."""
    with open(TOKEN_FILE, "w", encoding="utf-8") as f:
        json.dump(token_data, f)


# -----------------------------------------------------------------------------
# Core API functions


class EtradeClient:
    """Minimal wrapper around E*TRADE OAuth and REST endpoints."""

    def __init__(self, sandbox: bool = False) -> None:
        self.consumer_key = os.environ.get("ETRADE_CONSUMER_KEY")
        self.consumer_secret = os.environ.get("ETRADE_CONSUMER_SECRET")
        if not self.consumer_key or not self.consumer_secret:
            print(
                "Error: Please set ETRADE_CONSUMER_KEY and ETRADE_CONSUMER_SECRET in your environment.",
                file=sys.stderr,
            )
            sys.exit(1)
        # Choose base URL; sandbox endpoints have ``apisb`` rather than ``api``
        domain = "apisb.etrade.com" if sandbox else "api.etrade.com"
        self.base_url = f"https://{domain}"
        self.token_data = load_tokens() or {}

    def _get_request_token(self) -> Tuple[str, str]:
        """Request a temporary request token from E*TRADE."""
        url = f"{self.base_url}/oauth/request_token"
        # According to the docs, oauth_callback must always be 'oob'
        response = _oauth_request(
            "GET",
            url,
            consumer_key=self.consumer_key,
            consumer_secret=self.consumer_secret,
            callback="oob",
        )
        if response.status_code != 200:
            raise RuntimeError(
                f"Failed to obtain request token: {response.status_code} {response.text}"
            )
        # Response is URL‑encoded key/value pairs
        data = urllib.parse.parse_qs(response.text)
        request_token = data["oauth_token"][0]
        request_secret = data["oauth_token_secret"][0]
        return request_token, request_secret

    def _get_access_token(
        self, request_token: str, request_secret: str, verifier: str
    ) -> Tuple[str, str]:
        """Exchange a request token and verifier for an access token."""
        url = f"{self.base_url}/oauth/access_token"
        response = _oauth_request(
            "GET",
            url,
            consumer_key=self.consumer_key,
            consumer_secret=self.consumer_secret,
            token=request_token,
            token_secret=request_secret,
            verifier=verifier,
        )
        if response.status_code != 200:
            raise RuntimeError(
                f"Failed to obtain access token: {response.status_code} {response.text}"
            )
        data = urllib.parse.parse_qs(response.text)
        access_token = data["oauth_token"][0]
        access_secret = data["oauth_token_secret"][0]
        return access_token, access_secret

    def login(self) -> None:
        """Perform OAuth handshake and store tokens on disk."""
        # Step 1: get request token
        request_token, request_secret = self._get_request_token()
        # Step 2: ask user to authorize
        authorize_url = (
            f"https://us.etrade.com/e/t/etws/authorize?key={self.consumer_key}&token={request_token}"
        )
        print("Please open the following URL in your browser, login, and authorize the application:")
        print(authorize_url)
        print()
        print("After authorization, you will be given a verification code (oauth_verifier).")
        verifier = input("Enter the verification code: ").strip()
        # Step 3: exchange request token for access token
        access_token, access_secret = self._get_access_token(
            request_token, request_secret, verifier
        )
        self.token_data = {
            "access_token": access_token,
            "access_secret": access_secret,
        }
        save_tokens(self.token_data)
        print("Access token saved. You can now make API calls.")

    def _ensure_login(self) -> None:
        """Ensure access token is available; prompt login if not."""
        if not self.token_data or not self.token_data.get("access_token"):
            print("No stored access token found. Starting login flow…")
            self.login()

    def _make_api_call(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, str]] = None,
        accept: Optional[str] = "application/json",
    ) -> Any:
        """Make an authenticated API call and return parsed JSON or raw text."""
        self._ensure_login()
        url = f"{self.base_url}{path}"
        response = _oauth_request(
            method,
            url,
            consumer_key=self.consumer_key,
            consumer_secret=self.consumer_secret,
            token=self.token_data["access_token"],
            token_secret=self.token_data["access_secret"],
            extra_params=params,
            accept=accept,
        )
        # Token may be inactive; check for 401 and attempt renewal
        if response.status_code == 401 and "oauth_problem" in response.text:
            # Try to renew the token
            print("Access token appears inactive; attempting to renew…")
            renewed = self.renew_access_token()
            if renewed:
                # Retry the request
                response = _oauth_request(
                    method,
                    url,
                    consumer_key=self.consumer_key,
                    consumer_secret=self.consumer_secret,
                    token=self.token_data["access_token"],
                    token_secret=self.token_data["access_secret"],
                    extra_params=params,
                    accept=accept,
                )
        if response.status_code != 200:
            raise RuntimeError(
                f"API request failed: {response.status_code} {response.text}"
            )
        if accept == "application/json":
            try:
                return response.json()
            except Exception:
                return response.text
        return response.text

    def renew_access_token(self) -> bool:
        """Renew an inactive access token (valid only within same day)."""
        url = f"{self.base_url}/oauth/renew_access_token"
        response = _oauth_request(
            "GET",
            url,
            consumer_key=self.consumer_key,
            consumer_secret=self.consumer_secret,
            token=self.token_data.get("access_token"),
            token_secret=self.token_data.get("access_secret"),
        )
        if response.status_code == 200:
            print("Access token renewed successfully.")
            return True
        else:
            print(
                f"Failed to renew access token: {response.status_code} {response.text}",
                file=sys.stderr,
            )
            return False

    def list_accounts(self) -> List[Dict[str, Any]]:
        """Return a list of accounts for the authenticated user."""
        data = self._make_api_call("GET", "/v1/accounts/list.json")
        # The JSON structure contains 'AccountListResponse' -> 'Accounts' -> 'Account'
        try:
            accounts = data["AccountListResponse"]["Accounts"]["Account"]
        except Exception:
            raise RuntimeError("Unexpected response format when listing accounts.")
        # Ensure accounts is a list
        if isinstance(accounts, dict):
            accounts = [accounts]
        return accounts

    def view_portfolio(self, account_id_key: str) -> Dict[str, Any]:
        """Retrieve portfolio positions for a brokerage account."""
        path = f"/v1/accounts/{account_id_key}/portfolio.json"
        params = {
            "view": "COMPLETE",  # request detailed view of positions
        }
        return self._make_api_call("GET", path, params=params)

    def get_account_balances(self, account_id_key: str, inst_type: str = "BROKERAGE") -> Dict[str, Any]:
        """
        Retrieve balances for a specified account.

        According to the API documentation, the ``instType`` parameter should be set
        to ``BROKERAGE`` for brokerage accounts【584967079909977†L117-L123】.  E*TRADE does not
        publish balance endpoints for savings or checking accounts; those
        institution types are not supported through the public API.  If you pass
        a different ``inst_type`` the request may fail with a 400 error.

        Args:
            account_id_key: The unique account key returned from ``list_accounts``.
            inst_type: Institution type; defaults to ``BROKERAGE``.

        Returns:
            JSON dictionary representing the account balances.
        """
        path = f"/v1/accounts/{account_id_key}/balance.json"
        params = {
            "instType": inst_type,
            "realTimeNAV": "false",
        }
        return self._make_api_call("GET", path, params=params)

    def list_transactions(
        self,
        account_id_key: str,
        start_date: str,
        end_date: str,
        count: int = 50,
    ) -> List[Dict[str, Any]]:
        """Retrieve transactions for a brokerage account over a date range.

        Dates must be provided in MMDDYYYY format【346640051836540†L105-L107】.
        """
        path = f"/v1/accounts/{account_id_key}/transactions.json"
        params = {
            "startDate": start_date,
            "endDate": end_date,
            "sortOrder": "ASC",
            "count": str(count),
        }
        data = self._make_api_call("GET", path, params=params)
        try:
            txns = data["TransactionListResponse"]["Transactions"]["Transaction"]
        except Exception:
            return []
        if isinstance(txns, dict):
            txns = [txns]
        return txns


# -----------------------------------------------------------------------------
# Command‑line interface


def cmd_login(args: argparse.Namespace) -> None:
    client = EtradeClient(sandbox=args.sandbox)
    client.login()


def cmd_accounts(args: argparse.Namespace) -> None:
    client = EtradeClient(sandbox=args.sandbox)
    accounts = client.list_accounts()
    print("Accounts:")
    for acct in accounts:
        print(
            f"  {acct['accountIdKey']}: type={acct.get('accountType')}  desc={acct.get('accountDesc')}  institution={acct.get('institutionType')}"
        )


def cmd_portfolio(args: argparse.Namespace) -> None:
    client = EtradeClient(sandbox=args.sandbox)
    if not args.account:
        # List accounts and prompt user to select a brokerage account
        accounts = client.list_accounts()
        brokerage_accounts = [
            a for a in accounts if a.get("institutionType", "").upper() == "BROKERAGE"
        ]
        if not brokerage_accounts:
            print(
                "No brokerage accounts available. Cannot retrieve portfolio.",
                file=sys.stderr,
            )
            return
        print("Select a brokerage account:")
        for idx, acct in enumerate(brokerage_accounts):
            print(f"  {idx + 1}. {acct['accountIdKey']} ({acct.get('accountName')})")
        choice = input("Enter number: ").strip()
        try:
            sel = int(choice) - 1
            account_id_key = brokerage_accounts[sel]["accountIdKey"]
        except Exception:
            print("Invalid selection.", file=sys.stderr)
            return
    else:
        account_id_key = args.account
    portfolio = client.view_portfolio(account_id_key)
    positions = portfolio.get("PortfolioResponse", {}).get("AccountPortfolio", [])
    # Print positions summary
    print(f"\nPortfolio for {account_id_key}:")
    if not positions:
        print("  No positions found.")
        return
    if isinstance(positions, dict):
        positions = [positions]
    for pos in positions:
        try:
            symbol = pos["position"]["symbol"]
            quantity = pos["position"]["qty"]
            market_value = pos["position"]["marketValue"]
            print(f"  {symbol}: qty={quantity}, marketValue={market_value}")
        except Exception:
            # fallback raw printing
            print(pos)


def cmd_statement(args: argparse.Namespace) -> None:
    client = EtradeClient(sandbox=args.sandbox)
    account_id_key = args.account
    # Validate date format (MMDDYYYY)
    try:
        datetime.strptime(args.start_date, "%m%d%Y")
        datetime.strptime(args.end_date, "%m%d%Y")
    except ValueError:
        print(
            "Error: start and end dates must be in MMDDYYYY format.",
            file=sys.stderr,
        )
        return
    txns = client.list_transactions(
        account_id_key=account_id_key,
        start_date=args.start_date,
        end_date=args.end_date,
        count=args.count,
    )
    if not txns:
        print("No transactions returned.")
        return
    # Write CSV
    outfile = args.output or f"statement_{account_id_key}_{args.start_date}_{args.end_date}.csv"
    fields = set()
    for txn in txns:
        fields.update(txn.keys())
    fields = list(fields)
    with open(outfile, "w", encoding="utf-8") as f:
        f.write(",".join(fields) + "\n")
        for txn in txns:
            row = [str(txn.get(col, "")) for col in fields]
            f.write(",".join(row) + "\n")
    print(f"Statement saved to {outfile}")


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="Command‑line client for E*TRADE API (portfolio & statements)"
    )
    parser.add_argument(
        "--sandbox",
        action="store_true",
        help="Use E*TRADE sandbox endpoints instead of live trading endpoints",
    )
    subparsers = parser.add_subparsers(dest="command")
    # login
    parser_login = subparsers.add_parser(
        "login", help="Authenticate and store access token"
    )
    parser_login.set_defaults(func=cmd_login)
    # accounts
    parser_accounts = subparsers.add_parser(
        "accounts", help="List all accounts"
    )
    parser_accounts.set_defaults(func=cmd_accounts)
    # portfolio
    parser_portfolio = subparsers.add_parser(
        "portfolio", help="View positions for a brokerage account"
    )
    parser_portfolio.add_argument(
        "--account",
        help="AccountIdKey of the brokerage account (optional). If omitted, you will be prompted to select from available accounts.",
    )
    parser_portfolio.set_defaults(func=cmd_portfolio)
    # statement
    parser_statement = subparsers.add_parser(
        "statement", help="Download transaction statement for a brokerage account"
    )
    parser_statement.add_argument(
        "--account",
        required=True,
        help="AccountIdKey of the brokerage account",
    )
    parser_statement.add_argument(
        "--start-date",
        required=True,
        help="Start date (MMDDYYYY)",
    )
    parser_statement.add_argument(
        "--end-date",
        required=True,
        help="End date (MMDDYYYY)",
    )
    parser_statement.add_argument(
        "--count",
        type=int,
        default=50,
        help="Number of transactions to fetch (max 50 per call)",
    )
    parser_statement.add_argument(
        "--output",
        help="Output CSV file name",
    )
    parser_statement.set_defaults(func=cmd_statement)

    # balances
    parser_balances = subparsers.add_parser(
        "balances", help="List balances for all accounts"
    )
    parser_balances.set_defaults(func=cmd_balances)

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return
    args.func(args)


def cmd_balances(args: argparse.Namespace) -> None:
    """
    Display balance information for all accounts.

    Because the E*TRADE API only supports the balance endpoint for brokerage
    accounts【584967079909977†L117-L123】, balances for savings or checking accounts
    may not be returned.  This command will attempt to fetch balances for
    each account using its institution type.  Unsupported types will cause
    a graceful error message instead of halting the script.
    """
    client = EtradeClient(sandbox=args.sandbox)
    accounts = client.list_accounts()
    print("Balances:")
    for acct in accounts:
        acct_key = acct["accountIdKey"]
        inst_type = acct.get("institutionType", "").upper()
        desc = acct.get("accountDesc") or acct.get("accountName")
        # Attempt to fetch balance; catch and report errors
        try:
            bal = client.get_account_balances(acct_key, inst_type)
            # Extract cash balance if available
            bal_info = bal.get("BalanceResponse", {})
            # The API returns nested structures; show accountBalance
            cash = bal_info.get("accountBalance") or bal_info.get("cashAvailableForInvestment")
            print(f"  {acct_key} ({desc}): {cash if cash is not None else 'N/A'}")
        except Exception as e:
            print(f"  {acct_key} ({desc}): balance not available ({e})")



if __name__ == "__main__":
    main()