# PY-SNOW-OAUTH

## Getting started

1. configure the required objects in the snowflake account following the steps in `setup.sql`
2. copy `.env.sample` to `.env` and configure variables in `.env`
3. adjust auth code endpoint URL in `generate_auth_code.sh` file
4. using `uv`
  1. install `uv` if not present yet <https://docs.astral.sh/uv/getting-started/installation/>
  2. execute `uv sync` to create virtual environment
5. alternatively to 3., use another virtual environment management tool to install dependencies
6. activate virtual environment
7. launch callback listener using `fastapi run redirect_listener.py`
8. run `./generate_auth_code.sh`
9. with the `.auth_code` and `.refresh_token.json` files created (by step 7.)
10. `uv run main.py` will connect to your snowflake account, and execute your workload