---
description: Sign in to Wrenchit so Claude can use Access Manager (servers, Cloudflare, API secrets)
---
Call the `wam_whoami` tool. If it reports no sign-in, call `wam_login` (it opens the browser). If the browser has not returned when the tool comes back, show the user the sign-in URL from the tool result and, once they say they have signed in, call `wam_login` again. Finally confirm which account is signed in and run `wam_refs` to show what they can use.
