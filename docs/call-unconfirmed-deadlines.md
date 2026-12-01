# Calls awaiting a gateway Answer decision

A signed peer Answer can select an active endpoint before the matching gateway
Answer decision is received. While that call remains media-held and has no
confirmed gateway Answer, it retains the original signed Start deadline. The
peer Answer timestamp does not extend that deadline or grant media permission.

A confirmed answered lifecycle remains exempt from the ringing deadline during
reconnect or a temporary media hold. Ordinary active media and ended calls keep
their existing behavior. Expiry uses the existing timeout transition and retains
terminal control delivery; it does not release media or recreate a Start.
