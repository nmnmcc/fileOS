---
default: minor
---

# Lists of nodes set by hand, always-on and requests sent on are gone

Apps will run on the authority, so three parts of the old way are gone. `fileos app nodes` and the routes `GET`, `PUT` and `DELETE /v0/apps/<app>/nodes/<kind>` are gone: people no longer set which nodes handle the events of an app. `fileos node always-on` and the routes `PUT` and `DELETE /v0/always-on` are gone. A node no longer sends an HTTP request for an app on to another node: when the app does not run on the node, the answer is `404`. Changes and schedules are still handled by one node of the person, the first online node in the order of their keys, with heartbeats, and the next node takes over when it does not finish. Old `.work/` and `.always-on/` files in a home space are not read any more.
