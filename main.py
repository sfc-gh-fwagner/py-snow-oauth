import base64
import datetime
import json
import os
from urllib.parse import urlencode

import requests
import snowflake.connector
from dotenv import load_dotenv
from rich import print
from snowflake.connector.errors import ProgrammingError

load_dotenv()

SNOWFLAKE_ACCOUNT = os.getenv("SNOWFLAKE_ACCOUNT")

# from SYSTEM$SHOW_OAUTH_CLIENT_SECRETS('MY_CUSTOM_OAUTH_CLIENT');
SNOWFLAKE_CLIENT_ID = os.getenv("SNOWFLAKE_CLIENT_ID")
SNOWFLAKE_CLIENT_SECRET = os.getenv("SNOWFLAKE_CLIENT_SECRET")

SNOWFLAKE_WAREHOUSE = os.getenv("SNOWFLAKE_WAREHOUSE")
SNOWFLAKE_DATABASE = os.getenv("SNOWFLAKE_DATABASE")
SNOWFLAKE_SCHEMA = os.getenv("SNOWFLAKE_SCHEMA")

OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "http://localhost")
OAUTH_REDIRECT_PORT = int(os.getenv("OAUTH_REDIRECT_PORT", 8000))

AUTH_CODE_FILE = ".auth_code"

SNOWFLAKE_AUTH_CODE = ""


TOKEN_ENDPOINT = (
    f"https://{SNOWFLAKE_ACCOUNT}.snowflakecomputing.com/oauth/token-request"
)

TOKEN_FILE = ".refresh_token.json"

ACCESS_TOKEN = {}


def update_auth_code():
    global SNOWFLAKE_AUTH_CODE

    SNOWFLAKE_AUTH_CODE = open(AUTH_CODE_FILE, "r").read()

    return SNOWFLAKE_AUTH_CODE


def get_token_from_code():
    global ACCESS_TOKEN

    update_auth_code()

    basic = base64.b64encode(
        f"{SNOWFLAKE_CLIENT_ID}:{SNOWFLAKE_CLIENT_SECRET}".encode("utf-8")
    ).decode("utf-8")

    response = requests.post(
        url=TOKEN_ENDPOINT,
        # auth=requests.auth.HTTPBasicAuth(SNOWFLAKE_CLIENT_ID, SNOWFLAKE_CLIENT_SECRET),
        data={
            "grant_type": "authorization_code",
            "redirect_uri": f"{OAUTH_REDIRECT_URI}:{OAUTH_REDIRECT_PORT}",
            "code": SNOWFLAKE_AUTH_CODE,
        },
        verify=False,
        headers={
            "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
            "Authorization": f"Basic {basic}",
        },
    )
    response.raise_for_status()

    token_data = response.json()
    token_data["created"] = int(datetime.datetime.now(datetime.UTC).timestamp())

    print(token_data)

    with open(TOKEN_FILE, "w") as fp:
        json.dump(token_data, fp, indent=2)

    ACCESS_TOKEN = token_data

    return token_data


def get_access_token_from_refresh() -> str:
    global ACCESS_TOKEN
    try:
        with open(TOKEN_FILE, "r") as fp:
            refresh_token = json.load(fp)
    except FileNotFoundError:
        refresh_token = get_token_from_code()

    print(f"now: {datetime.datetime.now().timestamp():,.0f}")
    print(f"created: {refresh_token['created']:,.0f}")
    print(
        f"left: {(datetime.datetime.now().timestamp() - refresh_token['created'] + refresh_token['refresh_token_expires_in']):,.0f}"
    )

    # HTTP Basic auth header with client_id:client_secret
    basic = base64.b64encode(
        f"{SNOWFLAKE_CLIENT_ID}:{SNOWFLAKE_CLIENT_SECRET}".encode("utf-8")
    ).decode("utf-8")

    headers = {
        "Authorization": f"Basic {basic}",
        "Content-Type": "application/x-www-form-urlencoded;charset=utf-8",
    }

    data = urlencode(
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token["refresh_token"],
            "redirect_uri": f"{OAUTH_REDIRECT_URI}:{OAUTH_REDIRECT_PORT}",
        }
    ).encode("ascii")

    resp = requests.post(TOKEN_ENDPOINT, headers=headers, data=data, verify=False)
    resp.raise_for_status()
    ACCESS_TOKEN = resp.json()
    ACCESS_TOKEN["created"] = int(datetime.datetime.now(datetime.UTC).timestamp())

    if "refresh_token" in ACCESS_TOKEN:
        with open(TOKEN_FILE, "w") as fp:
            json.dump(ACCESS_TOKEN, fp, indent=2)

    return ACCESS_TOKEN["access_token"]


def create_snowflake_connection():
    """Create a Snowflake connection using OAuth authentication."""
    token = get_access_token_from_refresh()

    connection = snowflake.connector.connect(
        account=SNOWFLAKE_ACCOUNT,
        authenticator="oauth",
        token=token,
        warehouse=SNOWFLAKE_WAREHOUSE,
        database=SNOWFLAKE_DATABASE,
        schema=SNOWFLAKE_SCHEMA,
    )
    return connection


def main():
    try:
        # Create connection
        conn = create_snowflake_connection()
        print("Successfully connected to Snowflake!")

        # Execute a test query
        cursor = conn.cursor()
        cursor.execute(
            "SELECT current_timestamp(), CURRENT_WAREHOUSE(), CURRENT_DATABASE(), CURRENT_SCHEMA()"
        )
        result = cursor.fetchone()
        print(f"Warehouse: {result[0]}, Database: {result[1]}, Schema: {result[2]}")

        cursor.close()
        conn.close()
        print("Connection closed.")

    except ProgrammingError as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    main()
