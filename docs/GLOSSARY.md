# rMail

The words rMail's code, comments and documentation use for its own concepts. Terms the
mail and calendar standards already define keep their standard meaning and are listed only
where rMail narrows them.

## Language

### Calendar scheduling

**Calendar user**:
An account acting under its own address or under an alias that delivers only to it.
_Avoid_: principal, participant

**Organizer**:
The calendar user an event names as the one who runs it and whose changes the others follow.
_Avoid_: owner, host

**Attendee**:
A calendar user an event invites, who answers the organizer.
_Avoid_: guest, invitee

**Copy**:
One account's stored version of an event that several calendar users share.
_Avoid_: instance, replica

**Scheduling message**:
A request, cancellation, reply, proposal or declined proposal that one calendar user sends
another about an event.
_Avoid_: invite, notification, iTIP

**Schedule inbox**:
The collection where an account's received scheduling messages are kept; only the server
puts anything there.
_Avoid_: inbox (alone, which means the mail folder)

**Scheduling write**:
A change to an event that also sends the scheduling messages the change implies, once and
only if the change is stored.
_Avoid_: scheduled put, save with notify

**Scheduling delete**:
The removal of an event that also sends the cancellations or the decline it implies.

**Quiet change**:
A scheduling write or delete that is stored without telling anyone.
_Avoid_: silent, unscheduled

**Resource**:
A room or piece of equipment with a calendar of its own that answers invitations itself.
_Avoid_: room (when equipment is also meant), asset

### Mail

**Conversation**:
A message and the answers to it, as webmail groups them: messages that name each other in their
headers, about one subject. JMAP and IMAP **threads** go by the headers alone, and never change.
_Avoid_: thread (which is what JMAP and IMAP have)
