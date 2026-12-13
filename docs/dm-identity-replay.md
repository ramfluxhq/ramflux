# Replaying an identity-refused direct message

A `conversation.send` refused with `identity_change_pending` remains refused
for that operation ID while its terminal record is retained. Accepting a
username identity change does not send or resume that message. Establish the
accepted peer's new conversation and submit a user-requested message with a
new operation ID.

With the account open, a matching refused retry returns the original saved
`contact` before network/head readiness or current conversation lookup. It
does not discover a new target, claim prepared attachments, queue or seal a
message, or renew the refusal/send-journal retention. Account ownership and
mailbox admission still apply. First attempts and operations without a saved
identity refusal follow normal discovery, authorization and reconciliation.

The generic operation fingerprint keeps its existing precedence for changed
method/body; final completed receipts keep their saved response. A cached MLS
establishment hold (creating, orderer_unreachable or awaiting_welcome, with no
message or deliveries) yields a later terminal identity refusal if one was
recorded. Without that refusal, its cached hold response and background retry
ownership are unchanged. A retained send
journal also keeps its independent body fingerprint, even when the generic
receipt is absent. Its existing invalid-argument or prepared-attachment
duplicate result still wins over a refusal on a changed payload. No journal
entry or missing fingerprint is fabricated during replay.

Direct messages still require an explicit operation ID; request-ID fallback
is only the existing call-invitation behavior. Other mutation methods are not
added to this early replay rule. The existing terminal cap, content retention
and pruning remain in force. A replay never releases a pending generic
receipt. After a refusal is pruned, the existing DM resume and authorization
rules apply; reading a retained refusal does not execute a send.
