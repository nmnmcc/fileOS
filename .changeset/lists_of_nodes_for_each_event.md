---
default: minor
---

# Lists of nodes for each event, and requests sent between nodes

You can now say which of your nodes do the work of an app, for each kind of event: `fetch` (requests), `change` (files it watches) and `schedule`. Use `fileos app nodes <app> <kind> <node>…` to set the list, and `--default` to go back to the default. The first node in the list that is online does the work. When it does not finish, the next node takes over after a short wait, and a node that works on a long job tells the others to wait. With `fileos node always-on yes`, a node says it is always on, and by default it does changes and schedules first.

A request that comes to a node that is not in the list for `fetch` goes to the first online node in the list, and the answer comes back.

An app's address is now the ID in its manifest, the same on every node: `http://photos.localhost:7341/`, not `photos-<hash>.localhost`. When an ID is used by a different app than before, the next answer clears what the browser keeps for it. Schedules now run at the end of each period counted from 1970 in UTC, so all nodes of a person agree on the times, and only one of them runs each time.
