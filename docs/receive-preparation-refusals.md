# Refusals from prepared receive sources

Asynchronous source preparation can reject an envelope before the actor stages
its ciphertext. The actor must first use its normal fenced receive admission to
create or select the durable receipt and work row. Only then may existing
failure policy hold or terminally settle that sequence. This preserves the
receipt requirement for cursor coverage and acknowledgement; an authenticated
pre-Welcome refusal cannot pin a later Welcome behind an unstaged sequence.

If admission selects an already covered receipt or retained canonical work, an
earlier error for the network copy is discarded. The normal receive path
re-prepares the durable input and checks current authentication and policy.
This does not accept rejected plaintext, weaken consent or epoch admission, or
change failure budgets. Normal source-success processing remains unchanged.
