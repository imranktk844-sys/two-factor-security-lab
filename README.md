# 2FA Security Lab
An AI-assisted, educational defensive authentication lab for a fictional employee portal. Python standard library + SQLite; verified local execution. Not a production identity provider or a tool for accessing third-party accounts.

## Start
Python 3.10+ is sufficient; no external dependencies. Work entirely on the loopback interface.

```sh
python lab.py --init-demo
python lab.py
```

Choose a disposable dummy password, and enroll the one-time printed key in a local TOTP authenticator only. Open http://127.0.0.1:8765 and sign in as `demo.employee`. The browser requires the second factor; authenticated users can view the workspace and sign out. Never use a real account or real password in the lab.

## Controls
- Salted PBKDF2 password hashes; generated per-user TOTP secrets.
- Separate anonymous, pending and authenticated server-side session states; both factors required.
- TOTP current time window and atomic one-time use; per-account failed-attempt cooldown.
- Session rotation after each factor, five-minute expiry and server-side revocation on logout.
- CSRF tokens and defensive HTTP headers. HttpOnly and SameSite=Strict cookies.

## Verify
```sh
python -m unittest discover -s tests -v
```

**Local result: 18/18 tests passed.** Tests use disposable SQLite databases and fixed clocks where useful. A GitHub Actions matrix runs the same checks.

## Scope and limitations
This project binds to 127.0.0.1 and uses HTTP only for local training. It does not implement real-world TLS termination, encrypted authenticator-secret storage, account recovery, identity proofing, production-grade distributed throttling, or auditing. Do not expose it to a network or use real credentials. OTP verification is a defensive demonstration, not evidence that any third-party service was bypassed. This is a fresh implementation, distinct from earlier Flask experiments.

## Actual local browser screenshots

Password verified, workspace blocked until the second factor:

![Password-only access denied](media/password-only-denied.png)

Valid second factor grants protected workspace access:

![Authenticated workspace](media/authenticated-workspace.png)

Invalid factor and logout are also tested in the recorded local flow.
