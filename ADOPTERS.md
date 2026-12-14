# Implementations and adopters

This file records conformant implementations, pilots, and production adopters of
Agent Trust. The process and evidence rules are in
[`docs/adoption.md`](docs/adoption.md).

**Status as of 2026-12-14:** no external implementation, pilot, or production
adopter is recorded yet. The project is seeking independent implementations and
early users. Only verified results with consent are listed here.

## Reference implementation

| Implementation | Language | Repository | Profile | Fixtures | Result | Counted as adoption? |
|---|---|---|---|---|---|---|
| Agent Trust reference | Python 3.11+ | this repository | `agent-trust/v0.1` | `spec/fixtures` at current `main` | 141/141 passed | No — reference only |

## Independent implementations

| Implementation | Language | Repository | Profile | Fixture commit | Result | Contact |
|---|---|---|---|---|---|---|
| *(none yet)* | | | | | | |

## Pilots

| Organization | Workflow | Profile | Status | Date | Contact |
|---|---|---|---|---|---|
| *(none yet)* | | | | | |

## Production adopters

| Organization | Use case | Deployment scope | Version | Since | Permission to list | Contact |
|---|---|---|---|---|---|---|
| *(none yet)* | | | | | | |

## How to be added

1. Run the conformance suite or deploy a pilot/production use.
2. Open an issue using the **Implementation / conformance report** template.
3. Include:
   - name and organization (if applicable);
   - repository or deployment description;
   - profile version and implementation version;
   - fixture commit and command;
   - pass/fail count or deployment scope;
   - contact for verification;
   - permission to list the name.
4. A maintainer verifies the evidence and updates this file by pull request.

## Removal

An entry can be removed if the implementation no longer conforms, the adopter
asks to be removed, or the evidence cannot be verified. Removed entries keep a
short note in the pull request history.
