"""One-time local operator tool to provision an issuer or terminal credential.

Run only in a trusted administrative environment. The bearer token is printed once;
deliver it through a secure channel and never commit or log it.
"""
import argparse
import secrets

from sqlalchemy import select

from app.db import Base, SessionLocal, engine
from app.main import digest_token
from app.models import Issuer, Terminal

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--issuer-id")
    parser.add_argument("--terminal-id")
    args = parser.parse_args()
    if bool(args.issuer_id) == bool(args.terminal_id):
        parser.error("Provide exactly one of --issuer-id or --terminal-id")

    Base.metadata.create_all(bind=engine)
    token = secrets.token_urlsafe(48)
    token_hash = digest_token(token)

    with SessionLocal() as db:
        if args.issuer_id:
            if db.get(Issuer, args.issuer_id):
                parser.error("Issuer already exists; do not silently rotate credentials")
            if db.scalar(select(Issuer).where(Issuer.token_sha256 == token_hash)):
                parser.error("Credential collision; retry")
            db.add(Issuer(issuer_id=args.issuer_id, token_sha256=token_hash, active=1))
            identity_type, identity = "issuer", args.issuer_id
        else:
            if db.get(Terminal, args.terminal_id):
                parser.error("Terminal already exists; do not silently rotate credentials")
            if db.scalar(select(Terminal).where(Terminal.token_sha256 == token_hash)):
                parser.error("Credential collision; retry")
            db.add(Terminal(terminal_id=args.terminal_id, token_sha256=token_hash, active=1))
            identity_type, identity = "terminal", args.terminal_id
        db.commit()

    print(f"Provisioned {identity_type}: {identity}")
    print("ONE-TIME BEARER TOKEN (store securely; it cannot be recovered):")
    print(token)

if __name__ == "__main__":
    main()
