# DataFarm IAM

Decides which users may reach which IoT devices, and at what role, so every DataFarm service can ask the same question and get the same answer.

## Language

**DataFarm**:
The operating organization and the **Root node** of the whole hierarchy. Its members can see and manage everything below them.
_Avoid_: platform, admin org

**Vendor**:
A business that sells IoT hardware to its own clients and is onboarded under DataFarm. A convention of how nodes are used, not a separate kind of thing.

**Client**:
An organization (farm, feed factory, HOA, ...) that buys from a **Vendor** and maps its own structure beneath its node. Also a convention, not a separate kind of thing.

**Node**:
A point in the hierarchy. Every node has at most one parent. Nodes are the only building block for modelling organizations, sites, areas and teams-of-devices.
_Avoid_: org unit, group, folder

**Root node**:
A node with no parent. DataFarm's own node is the root of the hierarchy.

**Device**:
An IoT field unit. Sits at exactly one **Node**. A device with no node is reachable by nobody. May carry a human-readable name, a display label only; the device id stays its identity.
_Avoid_: station, field unit (those are vendor words for the same thing)

**User**:
A person who logs in. Identity (who they are, credentials, enabled or not) is owned by Keycloak. IAM knows only the user's Keycloak id and what they may reach.

**Home node**:
The **Node** a **User** belongs to. Determines the top of the user's world: they can hold **Grants** only at or below it.

**Grant**:
Gives one **User** one **Role** at one **Node**. Covers that node and everything below it, never above. Grants only ever add access; there are no denials.

**Role**:
A level of trust on a **Grant**: `admin`, `manager` or `member`, ranked in that order. IAM only records the role; each downstream service decides what it permits.

**Access flows downward**:
The defining rule of the hierarchy. The higher a user is placed, the more they can see; a grant never reaches upward or sideways.

**Organization**:
A **Node** that is a tenant boundary and has a matching organization in Keycloak. Keycloak keeps organizations flat, one per tenant; the node tree is what gives them depth. Vendors and clients are organizations; farms, blocks and similar structure beneath them are plain nodes.

**Organization account**:
A non-human **User** that holds **Grants** at an organization's node and exists so that organization-level automation has a stable identity that outlives any employee. Nobody logs in as it day to day. DataFarm has one (`datafarm-admin`), which the provisioning service acts as.

**Integration**:
A third-party app or agent (for example Probe Schedule, or an AI agent using an MCP server) that a **User** has connected to their own account through Keycloak, without sharing their password. It is registered in Keycloak as its own client and acts with the connecting user's identity and full access. IAM does not model integrations; downstream services tell them apart by the token's authorized party.
_Avoid_: service account, network user, API user

**Downstream service**:
Any DataFarm service (charting, sensor data API, alerting, ...) that asks IAM which devices a user can reach and at what role.

## Relationships

- A **Node** has at most one parent and many children.
- A **Device** belongs to exactly one **Node**.
- A **User** has one **Home node**.
- A **User** holds **Grants**; a **Grant** targets one **Node** and covers its subtree.
- An **Integration** is not a separate principal: its tokens carry the connecting **User**'s identity, so it reaches exactly what that user reaches.
- A **User** reaches a **Device** when they hold a **Grant** on the device's node or any ancestor of it.

## Flagged ambiguities

- "Team" and "area" exist today inside the charting and sensor-data services and have drifted apart. In IAM they are **Nodes**; there is no group-of-users concept. Client hierarchies are only expected to grow downward: new nodes are added beneath existing ones. Inserting a level in the middle or moving subtrees (for example after a business merger) is out of scope for now.
- "Network user" (a special account in the sensor-data service with access to a whole network's data) is being replaced by **Integrations**: the client connects the third party to their own account, so the third party always acts as that user and can never drift from them.
