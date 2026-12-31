---
name: code-comments
description: Apply Apex conventions when writing or reviewing comments, JSDoc, TODOs and file headers.
---

# Apex comments

- Try a clearer name or a smaller function first. Explain only what the code cannot show: an ordering constraint, surprising limit, platform quirk or reason an empty `catch` is safe.
- Put the reason beside the line it protects. Prefer one complete sentence. Skip narration, banners, session notes and commented-out code. Update stale comments with the behavior they describe; leave unrelated code alone.
- Reserve JSDoc for exported contracts the types cannot express. For example, explain why the [active span processor](../../../src/core/observability/active-spans.ts) must run first and what `forceFlush` cannot recover.
- A TODO says why the work can wait and what will resolve it.

Read the edit as a future maintainer. Would deleting the comment invite a plausible mistake? Keep it if so.
