# Central sign-in

This optional OpenID Connect provider signs existing users into one self-hosted
workspace. It never creates users, links by email, imports roles or connects
mailboxes. Existing sign-in and recovery methods remain available.

## Configuration

Register a confidential client with authorization code flow, S256 PKCE,
`client_secret_basic` and RS256 ID tokens. Register only the exact callback
`https://crm.example.com/auth/central/callback` on your canonical Twenty origin.
Disable implicit and password grants. The provider must advertise S256 in its
discovery document and return a signed ID token with one client audience,
`email`, boolean `email_verified` and a `groups` array of strings. For Keycloak,
add a Group Membership mapper to the ID token and enable full group paths.

Configure these server environment variables privately. Keep the same settings
on all replicas. Use HTTPS except for loopback development.

| Variable | Value |
| --- | --- |
| `SERVER_URL` | Public origin of the self-hosted instance |
| `CENTRAL_AUTH_ISSUER` | Exact issuer including the realm path |
| `CENTRAL_AUTH_CLIENT_ID` | Confidential client ID |
| `CENTRAL_AUTH_CLIENT_SECRET` | Client secret |
| `CENTRAL_AUTH_GROUP` | Exact required group, such as `/crm` |
| `CENTRAL_AUTH_WORKSPACE_ID` | Existing workspace UUID |
| `CENTRAL_AUTH_BINDINGS` | JSON object mapping each approved issuer subject to a unique existing Twenty user UUID |

Use the ID of the core user, distinct from the workspace member and membership
IDs. For example, `{"subject-1":"8cb26b13-1e87-4f20-8a8b-862a7908de4e"}`.
Verify each subject with the issuer administrator. Rebuild bindings if the
issuer or client changes. Both accounts must have matching verified email
addresses. Restrict changes to the email and group claims to trusted admins.

Restart the server after changing configuration. Missing or invalid settings
hide the button and disable both login routes. Exclude callback query strings
from ingress and application request logs.

## Acceptance and rollback

1. Verify the local recovery login in a separate browser. Confirm the new button
   appears on the sign-in page and stays hidden on invitations.
2. Use fresh browsers to sign in as an administrator and a regular member. Check
   the original user, workspace member, roles and ownership after reload. Test
   enrolled MFA and sign out. Confirm an unbound identity, missing grant,
   mismatched email and disabled local user all fail.
3. Remove a grant and repeat sign-in. Group membership is checked on new logins.
   Twenty sign-out ends the local session only. For immediate offboarding,
   revoke existing Twenty and provider sessions and disable local access too.
4. To roll back, remove the central settings, restart the server, revoke
   outstanding sessions and disable the client at the issuer. No provider
   schema migration or user conversion is required.
