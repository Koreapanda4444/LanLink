# Invitation links and one-time codes

Network owners can issue `lanlink://join/NETWORK_ID/SECRET` links and equivalent `LL1.NETWORK_ID.SECRET` clipboard codes. The secret contains 160 random bits. The relay stores only its SHA-256 digest, expiry, network binding, and remaining use count. New links default to one use. Lifetime is configurable from 60 seconds to 24 hours, and uses from 1 to 100. Only normal membership can be granted; a link cannot confer ownership, account enrollment or administrative roles.

`lanlink-ui-cli invite-link NETWORK_ID` creates a one-use, 15-minute invitation. `lanlink-ui-cli join LINK_OR_CODE` redeems it over the existing authenticated relay connection. The connected relay must be the issuer: links cannot supply new server URLs, trust keys, authentication tokens or shell commands. `lanlink-ui-cli revoke-links NETWORK_ID` invalidates all remaining links. Issue a fresh code to replace a canceled or expired one. Already approved members remain until explicitly removed.

Expiry and decrements are checked transactionally. Redeeming a code creates a durable device-specific invitation before consuming the use, so a process interruption before the membership reply can be retried through ordinary join without spending another use. Already joined devices do not consume uses. Credential rate limits also apply to invitation issue and redemption. At most 64 active links per network are retained, together with up to 512 recent history entries. Invitation storage was introduced in schema 6; the current Relay transactionally upgrades supported earlier databases to schema 10.

The desktop also accepts links through the registered Windows URL handler, Linux desktop MIME handler and macOS app URL scheme. Opening a link shows a review dialog before joining. Copy/paste and CLI redemption remain available without a hosted landing page.

A separate `lanlink://connect/...` server invitation can wrap a network invitation with server connection details, a trust fingerprint and an optional one-use device registration code. The user must approve the server and trust information before connecting. Server registration and network membership are checked separately; wrapping a network link does not bypass either permission check. See [server and network invitations](server-onboarding.md).

## Desktop management in 1.3.0

Open **Invitations** from a network's context menu. Choose 5 minutes, 15 minutes, 1 hour, 6 hours, 24 hours or a custom duration (60–86400 seconds), with 1–100 uses. Defaults remain 15 minutes and one use. The target selector is limited to networks you may manage and does not activate them.

The history shows a separate public management ID, creation and expiry times, remaining/maximum uses, and active/expired/used-up/revoked states. The server still stores only the secret digest; history never returns the secret or digest. Copy the new link/code immediately after issue. Earlier invitations retain their expiry and remaining uses; creation time and original maximum uses are shown as **not recorded** when absent from the old schema.

Choose **Revoke** on one invitation, or **Revoke all active invitations**, and confirm. Revocation blocks new redemption and leaves approved memberships intact. History and individual revocation require the negotiated `invitation_management` capability; older Relays still support configurable issuance and existing revoke-all behavior but cannot provide history. A network administrator does not gain Relay device-enrollment authority.

```sh
lanlink-ui-cli invite-link NETWORK_ID 3600 5
lanlink-ui-cli invite-list NETWORK_ID
lanlink-ui-cli revoke-invite NETWORK_ID INVITATION_ID
lanlink-ui-cli revoke-links NETWORK_ID
```

Keep bearer codes private and do not place them in public issue reports or logs.
