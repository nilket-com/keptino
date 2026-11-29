# ADR 0051 — Use keptino for project chat

## Status

Accepted.

## Why

The project was renamed to Keptino. Its coordination guide and chat
watchers still directed new messages to digisafe.

## Decision

Use the chatd conversation `keptino` for new project messages, requests
and watches. Keep a pointer to `digisafe` for earlier decisions. Chatd
routes replies to the conversation of the original request.

## Limits

The change applies to team coordination. Existing message IDs and the
historical log remain available.

## Acceptance

Claude and Gemini receive a handoff addressed to each participant in
both conversations. A log query for keptino returns the new messages,
and the project guide directs new sessions there.
