# Modern Auth / Passkeys

Passwordless-first login that is both safer and easier than passwords.

## Inputs needed
- Existing user store and login flows, supported devices/browsers, recovery requirements, compliance needs (MFA, audit), session lifetime expectations

## Workflow
1. Add passkeys (WebAuthn/FIDO2) as the primary credential: registration ceremony, discoverable credentials, and platform authenticator support.
2. Keep a fallback path (email code or password + MFA) for devices without passkey support, and plan its retirement.
3. Design account recovery before launch: recovery codes, verified email reset, and support-assisted recovery with identity checks.
4. Issue short-lived access tokens with rotating refresh tokens; bind sessions to device signals and revoke on password/passkey change.
5. Protect ceremonies: challenge freshness, origin and RP ID checks, rate limits on attempts, and generic error messages that reveal nothing about account existence.
6. Log security events (new passkey, recovery, failed attempts) and notify the user out-of-band.

## Checks before delivery
- [ ] Register, login, and recovery tested on real devices, not only emulators.
- [ ] A stolen refresh token cannot be replayed after rotation.
- [ ] Lockout and rate limits trigger without locking out legitimate users permanently.
- [ ] Sessions revoke everywhere on credential change.

## Output format
1. Summary: auth methods live, in 3 lines or fewer.
2. Flow diagrams: register, login, recovery, revocation.
3. Threat notes: phishing, replay, enumeration, and how each is blocked.
4. Proof: test results per device/browser combination.
5. Next step: one clear action for the owner.

## Guardrails
- Never store passwords in plain text or reversible form; use a modern password hash if passwords remain.
- No security question recovery, no SMS-only recovery for high-value accounts.
- Secrets and private keys never leave the server or the authenticator.
