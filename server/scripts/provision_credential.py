"""One-time local operator tool to provision an issuer or terminal credential.

Run only in a trusted administrative environment. The bearer token is printed once;
deliver it through a secure channel and never commit or log it.
"""
import argparse
import secrets

from sqlalchemy import select

from app.db import Base, SessionLocal, engine
from app.main import digest_token
from app.models import Issuer, IssuerKey, Terminal, TerminalIssuer

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--issuer-id")
    parser.add_argument("--terminal-id")
    parser.add_argument("--terminal-issuer-id", dest="terminal_issuer_id", help="Required issuer scope for a terminal")
    parser.add_argument("--issuer-key-id")
    parser.add_argument("--issuer-public-key-pem")
    args = parser.parse_args()
    if bool(args.issuer_id) == bool(args.terminal_id):
        parser.error("Provide exactly one of --issuer-id or --terminal-id")
    if args.issuer_id and (not args.issuer_key_id or not args.issuer_public_key_pem):
        parser.error("Issuer provisioning requires --issuer-key-id and --issuer-public-key-pem")
    if args.terminal_id and not args.terminal_issuer_id:
        parser.error("Terminal provisioning requires --issuer-id to bind it to one issuer")
    if args.terminal_id and (args.issuer_key_id or args.issuer_public_key_pem):
        parser.error("Issuer key options are not valid for terminal provisioning")

    Base.metadata.create_all(bind=engine)
    token = secrets.token_urlsafe(48)
    token_hash = digest_token(token)

    with SessionLocal() as db:
        if args.issuer_id:
            if db.get(Issuer, args.issuer_id):
                parser.error("Issuer already exists; do not silently rotate credentials")
            if db.scalar(select(Issuer).where(Issuer.token_sha256 == token_hash)):
                parser.error("Credential collision; retry")
            try:
                with open(args.issuer_public_key_pem, "r", encoding="ascii") as key_file:
                    public_key_pem = key_file.read()
                from cryptography.hazmat.primitives import serialization
                from cryptography.hazmat.primitives.asymmetric import ec
                public_key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
                if not isinstance(public_key, ec.EllipticCurvePublicKey):
                    parser.error("Issuer public key must be an EC public key")
            except (OSError, ValueError) as exc:
                parser.error(f"Cannot load issuer public key: {exc}")
            db.add(Issuer(issuer_id=args.issuer_id, token_sha256=token_hash, active=1))
            db.add(IssuerKey(issuer_id=args.issuer_id, key_id=args.issuer_key_id,
                             public_key_pem=public_key_pem, active=1))
            identity_type, identity = "issuer", args.issuer_id
        else:
            if db.get(Issuer, args.terminal_issuer_id) is None:
                parser.error("Terminal issuer scope does not identify an existing issuer")
            if db.get(Terminal, args.terminal_id):
                parser.error("Terminal already exists; do not silently rotate credentials")
            if db.scalar(select(Terminal).where(Terminal.token_sha256 == token_hash)):
                parser.error("Credential collision; retry")
            db.add(Terminal(terminal_id=args.terminal_id, token_sha256=token_hash, active=1))
            db.add(TerminalIssuer(terminal_id=args.terminal_id, issuer_id=args.terminal_issuer_id))
            identity_type, identity = "terminal", args.terminal_id
        db.commit()

    print(f"Provisioned {identity_type}: {identity}")
    print("ONE-TIME BEARER TOKEN (store securely; it cannot be recovered):")
    print(token)

if __name__ == "__main__":
    main()
