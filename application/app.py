from flask import Flask, jsonify, request
import jwt
from jwt import PyJWKClient
from functools import wraps
import os

app = Flask(__name__)

KEYCLOAK_URL = os.environ.get(
    "KEYCLOAK_URL",
    "http://localhost:8080"
)

ISSUER = KEYCLOAK_URL + "/realms/IAM-LAB"

jwks_client = PyJWKClient(
    ISSUER + "/protocol/openid-connect/certs"
)


def check_role(required_role):

    def decorator(func):

        @wraps(func)
        def wrapper(*args, **kwargs):

            auth = request.headers.get("Authorization", "")

            if not auth.startswith("Bearer "):
                return jsonify({
                    "error": "Authentication required"
                }), 401

            token = auth.split(" ", 1)[1]

            try:
                key = jwks_client.get_signing_key_from_jwt(token)

                data = jwt.decode(
                    token,
                    key.key,
                    algorithms=["RS256"],
                    issuer=ISSUER,
                    options={"verify_aud": False}
                )

                roles = data.get(
                    "realm_access", {}
                ).get("roles", [])

                if required_role not in roles:
                    return jsonify({
                        "error": "Access Denied",
                        "required_role": required_role
                    }), 403

                return func(*args, **kwargs)

            except Exception:
                return jsonify({
                    "error": "Invalid or expired token"
                }), 401

        return wrapper

    return decorator


@app.route("/")
def home():
    return jsonify({
        "project": "IAM with Keycloak",
        "status": "Running",
        "resources": [
            "/public",
            "/user",
            "/manager",
            "/admin"
        ]
    })


@app.route("/public")
def public():
    return jsonify({
        "message": "Public access successful"
    })


@app.route("/user")
@check_role("USER")
def user():
    return jsonify({
        "message": "USER access granted"
    })


@app.route("/manager")
@check_role("MANAGER")
def manager():
    return jsonify({
        "message": "MANAGER access granted"
    })


@app.route("/admin")
@check_role("ADMIN")
def admin():
    return jsonify({
        "message": "ADMIN access granted"
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000))
    )
