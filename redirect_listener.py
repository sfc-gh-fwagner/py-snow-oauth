import uvicorn
from fastapi import FastAPI

from main import AUTH_CODE_FILE, OAUTH_REDIRECT_PORT, get_token_from_code

# AUTH_CODE_FILE = ".auth_code"

app = FastAPI()


@app.get("/")
def get(code: str = "dummy_code"):
    print(f"{code=}")
    with open(AUTH_CODE_FILE, "w") as fp:
        fp.write(code)

    get_token_from_code()
    return {"code": code}


if __name__ == "__main__":
    uvicorn.run(app=app, port=OAUTH_REDIRECT_PORT, host="0.0.0.0")
