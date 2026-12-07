---
description: Sign in to Wrenchit so Claude can use Access Manager (servers, Cloudflare, API secrets)
---
Call the `wam_whoami` tool. If it reports no sign-in, call `wam_login` (it opens the browser). If the tool comes back with a link and steps instead of a finished sign-in (a server, an SSH session, or a browser that has not returned), show the user the link and the steps exactly as given. When they paste the address their browser ended on, call `wam_login` with it as `code`; if they say they signed in on this machine instead, call `wam_login` again. Finally confirm which account is signed in and run `wam_refs` to show what they can use.
