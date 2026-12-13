# Groups after restoring an account

A fresh content-backup import restores local account content. It does not authorize the new device or restore its group keys. The import result includes `networking`, `next_command`, and `restore_guidance`. Group commands preserve the service outcome and may add a local `guidance` object with `state`, `next`, and `message`.

| What you see | What to do |
|---|---|
| Content restored; authorization required | Follow the emitted `rf account recover --account=<id>` command. Confirm the fingerprint and enter the recovery phrase and local account code in the attended ceremony. Waiting or unlocking alone cannot authorize a fresh restore. |
| Networking pending | Check `rf account status`. An authorized device may still be connecting; a fresh content restore needs explicit recovery first. |
| No groups on this device / `not_member` | Ask an available group administrator for a fresh invitation. Recovering account authority does not restore group membership keys or discover the groups you previously joined. |
| Joining / awaiting approval | Submit the link with `rf group join`; an administrator approves the request if the group requires approval. Check pending joins, refresh, and wait for Joined before sending. |
| Joined | The device has a new membership. Check group info and a new message. Your previous role, owner authority and pre-join history are not recovered by an invitation. |
| Banned / full / invalid invitation | An administrator must unban the account, free capacity, or issue a fresh link, respectively. |

**Account recovery revokes every old active device.** If an old authorized device is still available, consider the existing attended device-pairing flow before choosing recovery. Pairing and account recovery are different operations; successful account recovery alone does not prove pairing or group access works.

A lost device's old group leaf may remain. An administrator's non-ban removal removes one selected leaf for that account; repeat if other leaves remain. A ban removes all leaves for the account and prevents re-entry until an administrator unbans it. Issue a fresh invitation after removal and key rotation. Re-entry must use the newly authorized device, without reusing old grants or device credentials.

**Losing the designated owner's group key does not grant ownership to another administrator.** Surviving administrators retain their permitted operations, but cannot take ownership, appoint new administrators or dissolve the group through an ownership bypass. Transfer ownership while the authorized owner device still works. If that authority is lost, recreate the group with the members' consent. Re-inviting the recovered owner account creates ordinary membership and does not restore ownership. Without a surviving administrator, administrative access can remain stranded.

Group-key backup and automatic owner succession are documented beta limits. Do not export keys in clear or bypass device authorization to work around them. If pairing reports `BindingRefused`, preserve the error for diagnosis; never disable security checks to make pairing succeed.
